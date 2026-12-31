#!/usr/bin/env python3
"""A STAND-IN OF FOUR CLOUD DNS APIS for the CLI scenarios: one process on
the loopback serving enough of Amazon Route 53, Azure DNS (with Entra ID's
token endpoint), Google Cloud DNS (with its OAuth 2.0 token endpoint) and
Cloudflare's API v4 for dnsm-cloud, the zones and their records in ONE JSON
state file (read and written on every call, so a scenario can look at it),
every call one line in a log (the service, the method, the path — never a
secret).

  cloud-apis.py --state FILE --port-file FILE --secrets DIR [--log FILE]

DIR holds the logins the stand-in takes (0600 files, as the fixture wrote
them): route53-access-key-id, route53-secret-access-key (every Route 53
request's SigV4 signature is checked — computed here independently with
hmac/hashlib), azure-client-id, azure-client-secret, google-sa.json (the
JWT's RS256 signature is checked with `openssl dgst -verify` against the
key's public half), cloudflare-api-token.

The state file:
  {"zones": {"<zone>": {"service": "route53|azure|google|cloudflare",
                        "records": [{"name": "www.<zone>.", "type": "A", "ttl": 300,
                                     "data": "<presentation form>", "id": "<32 hex>"}],
                        "steered": [{"name": …, "type": …, "ttl": …, "set": "<identifier>", "rule": "<the policy's
                                     elements>", "health": "<health check or empty>", "data": [<values>]}]}},
   "next": 1}
"steered" (Route 53 only): the sets of a routing policy; a weighted one is deleted and
created in one batch, and only when it is named exactly as it is.
Paths: /2013-04-01/… (Route 53), /<tenant>/oauth2/v2.0/token and
/subscriptions/… (Azure), /google/token and /dns/v1/… (Google),
/client/v4/… (Cloudflare).
"""
import argparse, base64, datetime, hashlib, hmac, json, os, subprocess, sys, tempfile, threading, urllib.parse, uuid
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

a = argparse.ArgumentParser()
a.add_argument("--state", required=True)
a.add_argument("--port-file", required=True)
a.add_argument("--secrets", required=True)
a.add_argument("--log", default="")
args = a.parse_args()


def secret(name):
    with open(os.path.join(args.secrets, name)) as f:
        return f.read().strip()


LOCK = threading.Lock()
TOKENS = {}  # bearer token -> service
R53 = "https://route53.amazonaws.com/doc/2013-04-01/"


def load():
    with open(args.state) as f:
        return json.load(f)


def save(s):
    tmp = args.state + ".new"
    with open(tmp, "w") as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, args.state)


def zones_of(s, service):
    return {z: v for z, v in s["zones"].items() if v["service"] == service}


def sets_of(recs):
    """[(name, type, ttl, [data])] sorted."""
    out = {}
    for r in recs:
        k = (r["name"], r["type"])
        out.setdefault(k, {"ttl": r["ttl"], "data": []})
        out[k]["data"].append(r["data"])
    return [(n, t, v["ttl"], v["data"]) for (n, t), v in sorted(out.items())]


def put_set(zone, name, rtype, ttl, datas):
    """Replace a set (datas empty: delete it)."""
    keep = [r for r in zone["records"] if not (r["name"] == name and r["type"] == rtype)]
    for d in datas:
        keep.append({"name": name, "type": rtype, "ttl": ttl, "data": d, "id": uuid.uuid4().hex})
    zone["records"] = keep


def steered_xml(x):
    """A set of a routing policy as Route 53 writes it (`rule`: the policy's own elements)."""
    hc = f"<HealthCheckId>{x['health']}</HealthCheckId>" if x.get("health") else ""
    rrs = "".join(f"<ResourceRecord><Value>{esc(d)}</Value></ResourceRecord>" for d in x["data"])
    return f"<ResourceRecordSet><Name>{x['name']}</Name><Type>{x['type']}</Type><SetIdentifier>{x['set']}</SetIdentifier>{x['rule']}<TTL>{x['ttl']}</TTL><ResourceRecords>{rrs}</ResourceRecords>{hc}</ResourceRecordSet>"


def flat(e):
    """An element as (name, text, children), the namespace and the blanks left out: two are the same set or not."""
    return (e.tag.rsplit("}", 1)[-1], (e.text or "").strip(), [flat(k) for k in e])


def zid(zone):
    return "Z" + hashlib.sha256(zone.encode()).hexdigest()[:12].upper()


def cfid(zone):
    return hashlib.md5(zone.encode()).hexdigest()


def mz(zone):
    return zone.replace(".", "-")


def nodot(h):
    return h[:-1] if h.endswith(".") and h != "." else h


def dot(h):
    return h if h.endswith(".") else h + "."


def txt_join(p):
    """The text of a presentation TXT (quoted strings)."""
    out, inside, i = "", False, 0
    while i < len(p):
        c = p[i]
        if c == '"':
            inside = not inside
        elif c == "\\" and inside and i + 1 < len(p):
            i += 1
            out += p[i]
        elif inside:
            out += c
        i += 1
    return out if p.strip().startswith('"') else p


def txt_quote(t):
    parts = [t[i:i + 255] for i in range(0, len(t), 255)] or [""]
    return " ".join('"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"' for x in parts)


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, status, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log(self, service):
        if args.log:
            with open(args.log, "a") as f:
                f.write(f"{service} {self.command} {urllib.parse.urlsplit(self.path).path}\n")

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(n) if n else b""
        u = urllib.parse.urlsplit(self.path)
        self.p, self.q = u.path, dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        with LOCK:
            try:
                if self.p.startswith("/2013-04-01/"):
                    self.log("route53"); return self.route53()
                if self.p.endswith("/oauth2/v2.0/token"):
                    self.log("azure"); return self.azure_token()
                if self.p.startswith("/subscriptions/"):
                    self.log("azure"); return self.azure()
                if self.p == "/google/token":
                    self.log("google"); return self.google_token()
                if self.p.startswith("/dns/v1/"):
                    self.log("google"); return self.google()
                if self.p.startswith("/client/v4/"):
                    self.log("cloudflare"); return self.cloudflare()
                self.send(404, {"error": "no such path"})
            except Exception as e:  # a stand-in's own fault: said, not hidden
                self.send(500, {"error": f"stand-in: {e!r}"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    def bearer(self, service):
        h = self.headers.get("Authorization", "")
        return h.startswith("Bearer ") and TOKENS.get(h[7:]) == service

    # ---------------------------------------------------------------- Route 53
    def r53_error(self, status, code, msg):
        self.send(status, f'<?xml version="1.0"?>\n<ErrorResponse xmlns="{R53}"><Error><Type>Sender</Type><Code>{code}</Code><Message>{msg}</Message></Error><RequestId>standin</RequestId></ErrorResponse>', "text/xml")

    def r53_signed(self):
        """SigV4 checked independently: the canonical request rebuilt from what arrived."""
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 "):
            return "MissingAuthenticationToken"
        f = dict(x.strip().split("=", 1) for x in auth[len("AWS4-HMAC-SHA256 "):].split(","))
        akid, date, region, service, _ = f["Credential"].split("/")
        if akid != secret("route53-access-key-id"):
            return "InvalidClientTokenId"
        signed = f["SignedHeaders"].split(";")
        amz = self.headers.get("x-amz-date", "")
        enc = lambda s: urllib.parse.quote(s, safe="-_.~")
        cq = "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)))
        ch = "".join(f"{h}:{' '.join(self.headers.get(h, '').split())}\n" for h in signed)
        creq = "\n".join([self.command, urllib.parse.quote(self.p, safe="/-_.~"), cq, ch, ";".join(signed), hashlib.sha256(self.body).hexdigest()])
        sts = "\n".join(["AWS4-HMAC-SHA256", amz, f"{date}/{region}/{service}/aws4_request", hashlib.sha256(creq.encode()).hexdigest()])
        k = ("AWS4" + secret("route53-secret-access-key")).encode()
        for part in (date, region, service, "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        want = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        return None if hmac.compare_digest(want, f["Signature"]) and service == "route53" else "SignatureDoesNotMatch"

    def route53(self):
        bad = self.r53_signed()
        if bad == "SignatureDoesNotMatch":
            return self.r53_error(403, bad, "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method.")
        if bad:
            return self.r53_error(403, bad, "The security token included in the request is invalid.")
        s = load()
        zs = zones_of(s, "route53")
        by_id = {zid(z): z for z in zs}
        parts = self.p.split("/")[2:]
        hz = lambda z: f"<HostedZone><Id>/hostedzone/{zid(z)}</Id><Name>{z}.</Name><CallerReference>standin</CallerReference><Config><PrivateZone>false</PrivateZone></Config><ResourceRecordSetCount>{len(sets_of(zs[z]['records']))}</ResourceRecordSetCount></HostedZone>"
        if parts == ["hostedzone"] and self.command == "GET":
            body = "".join(hz(z) for z in sorted(zs))
            return self.send(200, f'<?xml version="1.0"?>\n<ListHostedZonesResponse xmlns="{R53}"><HostedZones>{body}</HostedZones><IsTruncated>false</IsTruncated><MaxItems>100</MaxItems></ListHostedZonesResponse>', "text/xml")
        if len(parts) >= 2 and parts[0] == "hostedzone":
            z = by_id.get(parts[1])
            if not z:
                return self.r53_error(404, "NoSuchHostedZone", f"No hosted zone found with ID: {parts[1]}")
            if len(parts) == 2:
                return self.send(200, f'<?xml version="1.0"?>\n<GetHostedZoneResponse xmlns="{R53}">{hz(z)}</GetHostedZoneResponse>', "text/xml")
            if parts[2] == "rrset" and self.command == "GET":
                sets = sets_of(zs[z]["records"])
                if "name" in self.q:
                    start = (self.q["name"].lower(), self.q.get("type", ""))
                    sets = [x for x in sets if (x[0], x[1]) >= start]
                maxi = int(self.q.get("maxitems", "300"))
                page, more = sets[:maxi], sets[maxi:]
                rr = lambda x: f"<ResourceRecordSet><Name>{x[0]}</Name><Type>{x[1]}</Type><TTL>{x[2]}</TTL><ResourceRecords>" + "".join(f"<ResourceRecord><Value>{esc(d)}</Value></ResourceRecord>" for d in x[3]) + "</ResourceRecords></ResourceRecordSet>"
                tail = f"<IsTruncated>true</IsTruncated><NextRecordName>{more[0][0]}</NextRecordName><NextRecordType>{more[0][1]}</NextRecordType>" if more else "<IsTruncated>false</IsTruncated>"
                return self.send(200, f'<?xml version="1.0"?>\n<ListResourceRecordSetsResponse xmlns="{R53}"><ResourceRecordSets>{"".join(rr(x) for x in page)}{"" if more else "".join(steered_xml(x) for x in zs[z].get("steered", []) if "name" not in self.q or (x["name"], x["type"]) >= start)}</ResourceRecordSets>{tail}<MaxItems>{maxi}</MaxItems></ListResourceRecordSetsResponse>', "text/xml")
            if parts[2] == "rrset" and self.command == "POST":
                doc = ET.fromstring(self.body)
                ns = {"r": R53}
                for ch in doc.findall(".//r:Change", ns):
                    act = ch.findtext("r:Action", namespaces=ns)
                    rs = ch.find("r:ResourceRecordSet", ns)
                    sid = rs.findtext("r:SetIdentifier", namespaces=ns)
                    if sid:
                        # a set of a routing policy: DELETE names it exactly as it is, else the whole batch is refused
                        n, t = rs.findtext("r:Name", namespaces=ns).lower(), rs.findtext("r:Type", namespaces=ns)
                        st = zs[z].setdefault("steered", [])
                        cur = next((x for x in st if (x["name"], x["type"], x["set"]) == (n, t, sid)), None)
                        no = lambda why: self.send(400, f'<?xml version="1.0"?>\n<InvalidChangeBatch xmlns="{R53}"><Messages><Message>{why} [name=\'{n}\', type=\'{t}\', set identifier=\'{sid}\']</Message></Messages></InvalidChangeBatch>', "text/xml")
                        if act == "DELETE":
                            if not cur or flat(ET.fromstring(steered_xml(cur))) != flat(rs):
                                return no("Tried to delete resource record set, but the values provided do not match the current values")
                            st.remove(cur)
                        elif act == "CREATE" and not cur:
                            w = rs.findtext("r:Weight", namespaces=ns)
                            if w is None or not 0 <= int(w) <= 255:
                                return no("The stand-in takes a weighted set with a weight of 0 to 255")
                            st.append({"name": n, "type": t, "set": sid, "rule": f"<Weight>{w}</Weight>", "ttl": int(rs.findtext("r:TTL", namespaces=ns)), "health": rs.findtext("r:HealthCheckId", default="", namespaces=ns), "data": [v.text for v in rs.findall(".//r:Value", ns)]})
                            st.sort(key=lambda x: (x["name"], x["type"], x["set"]))
                        else:
                            return no("Tried to create resource record set, but it already exists")
                        continue
                    name, t, ttl = rs.findtext("r:Name", namespaces=ns).lower(), rs.findtext("r:Type", namespaces=ns), int(rs.findtext("r:TTL", namespaces=ns))
                    vals = [v.text for v in rs.findall(".//r:Value", ns)]
                    cur = [x for x in sets_of(zs[z]["records"]) if x[0] == name and x[1] == t]
                    if act == "DELETE":
                        if not cur or cur[0][2] != ttl or sorted(cur[0][3]) != sorted(vals):
                            return self.send(400, f'<?xml version="1.0"?>\n<InvalidChangeBatch xmlns="{R53}"><Messages><Message>Tried to delete resource record set [name=\'{name}\', type=\'{t}\'] but the values provided do not match the current values</Message></Messages></InvalidChangeBatch>', "text/xml")
                        put_set(zs[z], name, t, ttl, [])
                    elif act == "CREATE":
                        if cur:
                            return self.send(400, f'<?xml version="1.0"?>\n<InvalidChangeBatch xmlns="{R53}"><Messages><Message>Tried to create resource record set [name=\'{name}\', type=\'{t}\'] but it already exists</Message></Messages></InvalidChangeBatch>', "text/xml")
                        put_set(zs[z], name, t, ttl, vals)
                    elif act == "UPSERT":
                        put_set(zs[z], name, t, ttl, vals)
                    else:
                        return self.r53_error(400, "InvalidInput", f"no action {act}")
                s["next"] = s.get("next", 1) + 1
                save(s)
                return self.send(200, f'<?xml version="1.0"?>\n<ChangeResourceRecordSetsResponse xmlns="{R53}"><ChangeInfo><Id>/change/C{s["next"]:012d}</Id><Status>PENDING</Status><SubmittedAt>2026-12-23T00:00:00Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>', "text/xml")
        if len(parts) == 2 and parts[0] == "change":
            return self.send(200, f'<?xml version="1.0"?>\n<GetChangeResponse xmlns="{R53}"><ChangeInfo><Id>/change/{parts[1]}</Id><Status>INSYNC</Status><SubmittedAt>2026-12-23T00:00:00Z</SubmittedAt></ChangeInfo></GetChangeResponse>', "text/xml")
        return self.r53_error(400, "InvalidInput", "not in the stand-in")

    # ------------------------------------------------------------------- Azure
    AZ = {"A": ("ARecords", "ipv4Address"), "AAAA": ("AAAARecords", "ipv6Address"), "NS": ("NSRecords", "nsdname"), "PTR": ("PTRRecords", "ptrdname")}

    def azure_token(self):
        f = dict(urllib.parse.parse_qsl(self.body.decode()))
        if f.get("grant_type") != "client_credentials" or f.get("scope") != "https://management.azure.com/.default":
            return self.send(400, {"error": "invalid_request", "error_description": "AADSTS900144: The request body must contain the parameter 'grant_type'."})
        if f.get("client_id") != secret("azure-client-id") or f.get("client_secret") != secret("azure-client-secret"):
            return self.send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID, for a secret added to app '" + f.get("client_id", "") + "'.\r\nTrace ID: standin", "error_codes": [7000215]})
        t = "az-" + uuid.uuid4().hex
        TOKENS[t] = "azure"
        return self.send(200, {"token_type": "Bearer", "expires_in": 3599, "access_token": t})

    def az_json(self, zone, name, t, ttl, datas):
        rel = "@" if name == zone + "." else name[: -len(zone) - 2]
        p = {"TTL": ttl}
        if t in self.AZ:
            k, f = self.AZ[t]
            p[k] = [{f: nodot(d)} for d in datas]
        elif t == "CNAME":
            p["CNAMERecord"] = {"cname": nodot(datas[0])}
        elif t == "MX":
            p["MXRecords"] = [{"preference": int(d.split()[0]), "exchange": nodot(d.split()[1])} for d in datas]
        elif t == "SRV":
            p["SRVRecords"] = [dict(zip(("priority", "weight", "port"), map(int, d.split()[:3])), target=nodot(d.split()[3])) for d in datas]
        elif t == "CAA":
            p["caaRecords"] = [{"flags": int(d.split(" ", 2)[0]), "tag": d.split(" ", 2)[1], "value": d.split(" ", 2)[2].strip('"')} for d in datas]
        elif t == "TXT":
            p["TXTRecords"] = [{"value": [txt_join(d)[i:i + 255] for i in range(0, max(len(txt_join(d)), 1), 255)]} for d in datas]
        elif t == "SOA":
            p["SOARecord"] = {"host": "ns1-01.azure-dns.com.", "email": "azuredns-hostmaster.microsoft.com"}
        return {"id": self.p.split("?")[0], "name": rel, "type": f"Microsoft.Network/dnszones/{t}", "etag": "standin", "properties": p}

    def az_datas(self, t, p):
        if t in self.AZ:
            k, f = self.AZ[t]
            return [(dot(r[f]) if t in ("NS", "PTR") else r[f]) for r in p.get(k, [])]
        if t == "CNAME":
            return [dot(p["CNAMERecord"]["cname"])]
        if t == "MX":
            return [f'{r["preference"]} {dot(r["exchange"])}' for r in p.get("MXRecords", [])]
        if t == "SRV":
            return [f'{r["priority"]} {r["weight"]} {r["port"]} {dot(r["target"])}' for r in p.get("SRVRecords", [])]
        if t == "CAA":
            return [f'{r["flags"]} {r["tag"]} "{r["value"]}"' for r in p.get("caaRecords", [])]
        if t == "TXT":
            return [txt_quote("".join(r["value"])) for r in p.get("TXTRecords", [])]
        return []

    def azure(self):
        if not self.bearer("azure"):
            return self.send(401, {"error": {"code": "InvalidAuthenticationToken", "message": "The access token is invalid."}})
        if self.q.get("api-version") != "2018-05-01":
            return self.send(400, {"error": {"code": "InvalidApiVersionParameter", "message": "The api-version is invalid."}})
        parts = self.p.split("/")[1:]
        # subscriptions/<s>/resourceGroups/<g>/providers/Microsoft.Network/dnsZones[/<zone>[/recordsets | /<TYPE>/<name>]]
        if len(parts) < 7 or parts[2] != "resourceGroups" or parts[3] != "rg-dns":
            return self.send(404, {"error": {"code": "ResourceGroupNotFound", "message": f"Resource group '{parts[3] if len(parts) > 3 else ''}' could not be found."}})
        s = load()
        zs = zones_of(s, "azure")
        rest = parts[7:]
        if not rest:
            return self.send(200, {"value": [{"name": z, "type": "Microsoft.Network/dnszones", "properties": {"zoneType": "Public", "numberOfRecordSets": len(sets_of(zs[z]["records"]))}} for z in sorted(zs)]})
        z = rest[0]
        if z not in zs:
            return self.send(404, {"error": {"code": "ParentResourceNotFound", "message": f"Can not perform requested operation on nested resource. Parent resource '{z}' not found."}})
        if rest[1:] == ["recordsets"]:
            return self.send(200, {"value": [self.az_json(z, *x) for x in sets_of(zs[z]["records"])]})
        if len(rest) == 3:
            t, rel = rest[1], urllib.parse.unquote(rest[2])
            name = z + "." if rel == "@" else f"{rel}.{z}."
            cur = [x for x in sets_of(zs[z]["records"]) if x[0] == name and x[1] == t]
            if self.command == "GET":
                return self.send(200, self.az_json(z, *cur[0])) if cur else self.send(404, {"error": {"code": "NotFound", "message": f"The resource record '{rel}' does not exist in resource group 'rg-dns'."}})
            if self.command == "PUT":
                p = json.loads(self.body)["properties"]
                put_set(zs[z], name, t, int(p["TTL"]), self.az_datas(t, p))
                save(s)
                return self.send(201 if not cur else 200, self.az_json(z, name, t, int(p["TTL"]), self.az_datas(t, p)))
            if self.command == "DELETE":
                put_set(zs[z], name, t, 0, [])
                save(s)
                return self.send(200 if cur else 204, b"")
        return self.send(400, {"error": {"code": "BadRequest", "message": "not in the stand-in"}})

    # ------------------------------------------------------------------ Google
    def google_token(self):
        f = dict(urllib.parse.parse_qsl(self.body.decode()))
        jwt = f.get("assertion", "")
        sa = json.loads(secret("google-sa.json"))
        try:
            h, c, sig = jwt.split(".")
            pad = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
            claims = json.loads(pad(c))
            with tempfile.TemporaryDirectory() as d:
                open(os.path.join(d, "k.pem"), "w").write(sa["private_key"])
                subprocess.run(["openssl", "pkey", "-in", os.path.join(d, "k.pem"), "-pubout", "-out", os.path.join(d, "p.pem")], check=True, capture_output=True)
                open(os.path.join(d, "s"), "wb").write(pad(sig))
                open(os.path.join(d, "m"), "wb").write(f"{h}.{c}".encode())
                ok = subprocess.run(["openssl", "dgst", "-sha256", "-verify", os.path.join(d, "p.pem"), "-signature", os.path.join(d, "s"), os.path.join(d, "m")], capture_output=True).returncode == 0
            ok = ok and claims["iss"] == sa["client_email"] and claims["aud"] == sa["token_uri"] and "ndev.clouddns.readwrite" in claims["scope"]
        except Exception:
            ok = False
        if f.get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" or not ok:
            return self.send(400, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
        t = "ya29." + uuid.uuid4().hex
        TOKENS[t] = "google"
        return self.send(200, {"access_token": t, "expires_in": 3599, "token_type": "Bearer"})

    def google(self):
        if not self.bearer("google"):
            return self.send(401, {"error": {"code": 401, "message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED", "errors": [{"reason": "authError", "message": "Invalid Credentials"}]}})
        parts = self.p.split("/")[3:]  # projects/<p>/managedZones[/<mz>[/rrsets | /changes[/<id>]]]
        if parts[:2] != ["projects", "ao-lab"]:
            return self.send(403, {"error": {"code": 403, "message": "Forbidden", "errors": [{"reason": "forbidden"}]}})
        s = load()
        zs = zones_of(s, "google")
        by = {mz(z): z for z in zs}
        info = lambda z: {"kind": "dns#managedZone", "name": mz(z), "dnsName": z + ".", "visibility": "public", "id": str(abs(hash(z)) % 10**12)}
        rest = parts[3:]
        if not rest:
            want = self.q.get("dnsName", "")
            return self.send(200, {"managedZones": [info(z) for z in sorted(zs) if not want or want == z + "."]})
        z = by.get(rest[0])
        if not z:
            return self.send(404, {"error": {"code": 404, "message": f"The 'parameters.managedZone' resource named '{rest[0]}' does not exist.", "errors": [{"reason": "notFound"}]}})
        if len(rest) == 1:
            return self.send(200, info(z))
        if rest[1] == "rrsets":
            sets = [x for x in sets_of(zs[z]["records"]) if (not self.q.get("name") or x[0] == self.q["name"]) and (not self.q.get("type") or x[1] == self.q["type"])]
            return self.send(200, {"kind": "dns#resourceRecordSetsListResponse", "rrsets": [{"kind": "dns#resourceRecordSet", "name": n, "type": t, "ttl": ttl, "rrdatas": d} for n, t, ttl, d in sets]})
        if rest[1] == "changes" and self.command == "POST":
            ch = json.loads(self.body)
            for d in ch.get("deletions", []):
                cur = [x for x in sets_of(zs[z]["records"]) if x[0] == d["name"] and x[1] == d["type"]]
                if not cur or cur[0][2] != d["ttl"] or sorted(cur[0][3]) != sorted(d["rrdatas"]):
                    return self.send(412, {"error": {"code": 412, "message": f"Precondition not met for 'entity.change.deletions[{d['name']}][{d['type']}]'", "errors": [{"reason": "conditionNotMet"}]}})
                put_set(zs[z], d["name"], d["type"], 0, [])
            for d in ch.get("additions", []):
                if any(x[0] == d["name"] and x[1] == d["type"] for x in sets_of(zs[z]["records"])):
                    return self.send(409, {"error": {"code": 409, "message": f"The resource 'entity.change.additions[{d['name']}][{d['type']}]' named '{d['name']} ({d['type']})' already exists", "errors": [{"reason": "alreadyExists"}]}})
                put_set(zs[z], d["name"], d["type"], d["ttl"], d["rrdatas"])
            s["next"] = s.get("next", 1) + 1
            save(s)
            return self.send(200, {"kind": "dns#change", "id": str(s["next"]), "status": "pending", **ch})
        if rest[1] == "changes" and len(rest) == 3:
            return self.send(200, {"kind": "dns#change", "id": rest[2], "status": "done"})
        return self.send(400, {"error": {"code": 400, "message": "not in the stand-in", "errors": [{"reason": "invalid"}]}})

    # -------------------------------------------------------------- Cloudflare
    def cf(self, status, result=None, errors=(), info=None):
        b = {"success": not errors, "errors": [{"code": c, "message": m} for c, m in errors], "messages": [], "result": result}
        if info:
            b["result_info"] = info
        return self.send(status, b)

    def cf_rec(self, zone, r):
        t, d = r["type"], r["data"]
        o = {"id": r["id"], "zone_id": cfid(zone), "zone_name": zone, "name": nodot(r["name"]), "type": t, "ttl": r["ttl"], "proxied": r.get("proxied", False), "proxiable": t in ("A", "AAAA", "CNAME")}
        if t == "MX":
            o["priority"], o["content"] = int(d.split()[0]), nodot(d.split()[1])
        elif t == "SRV":
            p = d.split()
            o["data"] = {"priority": int(p[0]), "weight": int(p[1]), "port": int(p[2]), "target": nodot(p[3])}
            o["content"], o["priority"] = f"{p[1]} {p[2]} {nodot(p[3])}", int(p[0])
        elif t == "CAA":
            f, tag, v = d.split(" ", 2)
            o["data"] = {"flags": int(f), "tag": tag, "value": v.strip('"')}
            o["content"] = d
        elif t in ("CNAME", "NS", "PTR"):
            o["content"] = nodot(d)
        else:
            o["content"] = d
        return o

    def cf_data(self, b):
        t = b["type"]
        if t == "MX":
            return f'{b["priority"]} {dot(b["content"])}'
        if t == "SRV":
            x = b["data"]
            return f'{x["priority"]} {x["weight"]} {x["port"]} {dot(x["target"])}'
        if t == "CAA":
            x = b["data"]
            return f'{x["flags"]} {x["tag"]} "{x["value"]}"'
        if t in ("CNAME", "NS", "PTR"):
            return dot(b["content"])
        if t == "TXT":
            return txt_quote(txt_join(b["content"]))
        return b["content"]

    def cloudflare(self):
        if self.headers.get("Authorization", "") != "Bearer " + secret("cloudflare-api-token"):
            return self.cf(400, None, [(9109, "Invalid access token")])
        s = load()
        zs = zones_of(s, "cloudflare")
        by = {cfid(z): z for z in zs}
        parts = self.p.split("/")[3:]
        page, per = int(self.q.get("page", "1")), int(self.q.get("per_page", "20"))
        paged = lambda rows: (rows[(page - 1) * per: page * per], {"page": page, "per_page": per, "count": len(rows[(page - 1) * per: page * per]), "total_count": len(rows), "total_pages": max(1, -(-len(rows) // per))})
        if parts == ["zones"]:
            rows = [{"id": cfid(z), "name": z, "status": "active", "type": "full"} for z in sorted(zs) if not self.q.get("name") or self.q["name"] == z]
            res, info = paged(rows)
            return self.cf(200, res, info=info)
        z = by.get(parts[1]) if len(parts) > 1 else None
        if not z:
            return self.cf(404, None, [(7003, "Could not route to /zones/x, perhaps your object identifier is invalid?")])
        if len(parts) == 2:
            return self.cf(200, {"id": cfid(z), "name": z, "status": "active", "type": "full"})
        recs = zs[z]["records"]
        if len(parts) == 3 and self.command == "GET":
            res, info = paged([self.cf_rec(z, r) for r in sorted(recs, key=lambda r: (r["name"], r["type"], r["data"])) if r["type"] != "SOA"])
            return self.cf(200, res, info=info)
        if len(parts) == 3 and self.command == "POST":
            b = json.loads(self.body)
            ttl = b.get("ttl", 1)
            if ttl != 1 and not 60 <= ttl <= 86400:
                return self.cf(400, None, [(9021, "Invalid TTL. Must be between 60 and 86400 seconds, or 1 for Automatic.")])
            r = {"name": dot(b["name"]), "type": b["type"], "ttl": ttl, "data": self.cf_data(b), "id": uuid.uuid4().hex, "proxied": bool(b.get("proxied", False))}
            if any(x["name"] == r["name"] and x["type"] == r["type"] and x["data"] == r["data"] for x in recs):
                return self.cf(400, None, [(81058, "An identical record already exists.")])
            recs.append(r)
            save(s)
            return self.cf(200, self.cf_rec(z, r))
        if len(parts) == 4:
            r = next((x for x in recs if x["id"] == parts[3]), None)
            if not r:
                return self.cf(404, None, [(81044, "Record does not exist.")])
            if self.command == "DELETE":
                recs.remove(r)
                save(s)
                return self.cf(200, {"id": r["id"]})
            if self.command == "PATCH":
                b = json.loads(self.body)
                if "ttl" in b and not r.get("proxied"):
                    r["ttl"] = b["ttl"]
                save(s)
                return self.cf(200, self.cf_rec(z, r))
        return self.cf(400, None, [(1000, "not in the stand-in")])


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
with open(args.port_file + ".new", "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(args.port_file + ".new", args.port_file)
srv.serve_forever()
