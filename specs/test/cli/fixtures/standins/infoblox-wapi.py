#!/usr/bin/env python3
"""A STAND-IN OF THE INFOBLOX WAPI for the CLI scenarios: one process on the
loopback, the view's zones and their record objects in a JSON state file
(read and written on every call, so a scenario can look at it), every call
one line in a log (the method and the object — never the login).

  infoblox-wapi.py --state FILE --port-file FILE --user NAME --password-file FILE [--log FILE] [--version v2.12]

Speaks what dnsm-infoblox calls, with the WAPI's shapes, under
/wapi/<version>/:
  GET zone_auth?view=&fqdn=&_return_fields=   the view's authoritative zones
  GET record:<type>?zone=&view=&_return_fields=&_paging=1&_return_as_object=1&_max_results=N[&_page_id=]
                                              a zone's records, paged
  POST record:<type>                          a record added; its _ref answered
  PUT record:<type>/<id>:<name>/<view>        ttl and use_ttl changed; its _ref
  DELETE record:<type>/<id>:<name>/<view>     a record removed; its _ref
Basic authentication on every call: a wrong login is 401 with the
appliance's HTML page. A record that is there already is refused with
Client.Ibap.Data.Conflict; an unknown object with Client.Ibap.Proto. The
state file:
  {"next": 1, "zones": {"<zone>": {"view": "default", "soa_default_ttl": 3600,
    "records": {"<ref>": {"_ref", "type", "name", <value fields>, "ttl", "use_ttl"}}}}}
"""
import argparse, base64, json, os, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIELDS = {
    "record:a": ["ipv4addr"], "record:aaaa": ["ipv6addr"], "record:cname": ["canonical"], "record:txt": ["text"],
    "record:mx": ["preference", "mail_exchanger"], "record:caa": ["ca_flag", "ca_tag", "ca_value"],
    "record:srv": ["priority", "weight", "port", "target"], "record:ns": ["nameserver"], "record:ptr": ["ptrdname"],
}
a = argparse.ArgumentParser()
a.add_argument("--state", required=True)
a.add_argument("--port-file", required=True)
a.add_argument("--user", required=True)
a.add_argument("--password-file", required=True)
a.add_argument("--log", default="")
a.add_argument("--version", default="v2.12")
args = a.parse_args()
PASSWORD = open(args.password_file).read().strip()
PREFIX = f"/wapi/{args.version}/"


def load():
    with open(args.state) as f:
        return json.load(f)


def save(s):
    tmp = args.state + ".new"
    with open(tmp, "w") as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, args.state)


def refusal(code, text):
    return {"Error": f"AdmConDataError: None ({text})", "code": code, "text": text}


def zone_of(state, name, view):
    best = None
    for z, d in state["zones"].items():
        if d.get("view", "default") == view and (name == z or name.endswith("." + z)) and (best is None or len(z) > len(best)):
            best = z
    return best


class H(BaseHTTPRequestHandler):
    def end_headers(self):
        # HTTP/1.0 without it: the caller may use the connection again before it sees the close
        self.send_header("Connection", "close")
        super().end_headers()

    def log_message(self, *a):
        pass

    def answer(self, status, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorised(self):
        want = "Basic " + base64.b64encode(f"{args.user}:{PASSWORD}".encode()).decode()
        if self.headers.get("Authorization", "") == want:
            return True
        self.answer(401, "<html><head><title>401 Authorization Required</title></head><body>Authorization Required</body></html>", "text/html")
        return False

    def note(self, obj):
        if args.log:
            with open(args.log, "a") as f:
                f.write(f"{self.command} {obj}\n")

    def route(self):
        u = urllib.parse.urlsplit(self.path)
        if not u.path.startswith(PREFIX):
            self.answer(400, refusal("Client.Ibap.Proto", f"Unknown WAPI version or path {u.path}"))
            return None, None
        return urllib.parse.unquote(u.path[len(PREFIX):]), dict(urllib.parse.parse_qsl(u.query))

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        if not self.authorised():
            return
        obj, q = self.route()
        if obj is None:
            return
        self.note(obj)
        s = load()
        view = q.get("view", "default")
        if obj == "zone_auth":
            rows = [{"_ref": f"zone_auth/Wm9uZQ:{z}/{d.get('view', 'default')}", "fqdn": z, "view": d.get("view", "default"), "zone_format": "FORWARD", "soa_default_ttl": d.get("soa_default_ttl", 28800)}
                    for z, d in sorted(s["zones"].items()) if d.get("view", "default") == view and ("fqdn" not in q or q["fqdn"] == z)]
        elif obj in FIELDS:
            if obj == "record:caa" and args.version < "v2.10":
                self.answer(400, refusal("Client.Ibap.Proto", f"Unknown object type ({obj})"))
                return
            z = q.get("zone", "")
            if z not in s["zones"] or s["zones"][z].get("view", "default") != view:
                rows = []
            else:
                rows = []
                for r in s["zones"][z]["records"].values():
                    if r["type"] == obj:
                        row = {k: v for k, v in r.items() if k != "type"}
                        if not row.get("use_ttl"):
                            row.pop("ttl", None)
                        rows.append(row)
        else:
            self.answer(400, refusal("Client.Ibap.Proto", f"Unknown object type ({obj})"))
            return
        if q.get("_paging") == "1" or "_page_id" in q:
            size = int(q.get("_max_results", "1000"))
            start = int(q.get("_page_id", "0").split(":")[-1] or 0)
            page = rows[start:start + size]
            out = {"result": page}
            if start + size < len(rows):
                out["next_page_id"] = f"789c:{start + size}"
            self.answer(200, out)
        else:
            self.answer(200, rows)

    def do_POST(self):
        if not self.authorised():
            return
        obj, _ = self.route()
        if obj is None:
            return
        self.note(obj)
        if obj not in FIELDS:
            self.answer(400, refusal("Client.Ibap.Proto", f"Unknown object type ({obj})"))
            return
        b = self.body()
        s = load()
        view = b.get("view", "default")
        z = zone_of(s, b.get("name", ""), view)
        if z is None:
            self.answer(400, refusal("Client.Ibap.Data", f"The action is not allowed. A parent was not found."))
            return
        rec = {"name": b["name"], "view": view, "ttl": b.get("ttl"), "use_ttl": bool(b.get("use_ttl"))}
        for f in FIELDS[obj]:
            if f not in b:
                self.answer(400, refusal("Client.Ibap.Proto", f"Field is not writable or missing: {f}"))
                return
            rec[f] = b[f]
        for r in s["zones"][z]["records"].values():
            if r["type"] == obj and all(r.get(k) == rec.get(k) for k in ["name"] + FIELDS[obj]):
                self.answer(400, refusal("Client.Ibap.Data.Conflict", f"IB.Data.Conflict:The record '{b['name']}' already exists."))
                return
            if obj == "record:cname" and r["name"] == b["name"] or r["type"] == "record:cname" and r["name"] == b["name"]:
                self.answer(400, refusal("Client.Ibap.Data.Conflict", f"IB.Data.Conflict:The record '{b['name']}' already exists."))
                return
        ref = f"{obj}/ZG5zLmJpbmQk{s['next']}:{b['name']}/{view}"
        s["next"] += 1
        rec["_ref"] = ref
        rec["type"] = obj
        s["zones"][z]["records"][ref] = rec
        save(s)
        self.answer(201, json.dumps(ref))

    def find(self, s, ref):
        for z, d in s["zones"].items():
            if ref in d["records"]:
                return z
        return None

    def do_PUT(self):
        if not self.authorised():
            return
        ref, _ = self.route()
        if ref is None:
            return
        self.note(ref.split("/")[0])
        b = self.body()
        s = load()
        z = self.find(s, ref)
        if z is None:
            self.answer(404, refusal("Client.Ibap.Data.NotFound", f"Reference {ref} not found"))
            return
        r = s["zones"][z]["records"][ref]
        for k in ("ttl", "use_ttl"):
            if k in b:
                r[k] = b[k]
        save(s)
        self.answer(200, json.dumps(ref))

    def do_DELETE(self):
        if not self.authorised():
            return
        ref, _ = self.route()
        if ref is None:
            return
        self.note(ref.split("/")[0])
        s = load()
        z = self.find(s, ref)
        if z is None:
            self.answer(404, refusal("Client.Ibap.Data.NotFound", f"Reference {ref} not found"))
            return
        del s["zones"][z]["records"][ref]
        save(s)
        self.answer(200, json.dumps(ref))


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
with open(args.port_file + ".new", "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(args.port_file + ".new", args.port_file)
srv.serve_forever()
