//! THE HTTP OF THE CLOUD PROVIDERS: one blocking agent (TLS on the AO
//! provider, the system's roots, no redirect followed, every request
//! bounded), the endpoint rule (https, plain http only on the loopback), the
//! rate limit waited out, and every secret struck from what is said.

use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

/// https, or http on the loopback only: a login never crosses a network in
/// the clear. The value is not repeated (a login may stand in it).
pub fn check_url(what: &str, url: &str) -> Result<(), String> {
    let loopback = ["http://127.0.0.1:", "http://[::1]:", "http://localhost:"].iter().any(|p| url.starts_with(p));
    if (url.starts_with("https://") && url.len() > 8 || loopback) && !url.contains(char::is_whitespace) && !url.contains(['?', '#', '@']) {
        Ok(())
    } else {
        Err(format!("{what}: an https:// URL without a login, query or fragment in it (plain http only on the loopback — 127.0.0.1, [::1], localhost — for a stand-in)"))
    }
}

/// `scheme://authority` of a URL.
pub fn origin(url: &str) -> &str {
    let rest = url.find("://").map(|i| i + 3).unwrap_or(0);
    match url[rest..].find('/') {
        Some(i) => &url[..rest + i],
        None => url,
    }
}

/// The authority (`host[:port]`) of a URL, as the Host header carries it.
pub fn authority(url: &str) -> &str {
    let o = origin(url);
    o.find("://").map(|i| &o[i + 3..]).unwrap_or(o)
}

/// Whether `link` (a next page a service names) lies under `base`'s origin:
/// a token is never sent anywhere else.
pub fn same_origin(base: &str, link: &str) -> bool {
    let o = origin(base);
    link.starts_with(o) && link[o.len()..].starts_with('/')
}

/// `application/x-www-form-urlencoded` of one value.
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A form body of `pairs`.
pub fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs.iter().map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v))).collect::<Vec<_>>().join("&").into_bytes()
}

/// A URL path segment or query value, percent-encoded.
pub fn enc(s: &str) -> String {
    fndn_prim::sigv4::uri_encode(s, true)
}

/// One request.
pub struct Req {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn new(method: &'static str, url: String) -> Req {
        Req { method, url, headers: Vec::new(), body: Vec::new() }
    }
    pub fn header(mut self, k: &str, v: &str) -> Req {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }
    pub fn json(mut self, v: &serde_json::Value) -> Req {
        self.body = serde_json::to_vec(v).unwrap_or_default();
        self.header("content-type", "application/json")
    }
}

/// One answer.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    /// How often it was asked (more than once: the rate limit).
    pub asked: u32,
    retry_after: Option<Duration>,
}

impl Reply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    /// ` (asked N times)` after a refusal that was asked again.
    pub fn tries(&self) -> String {
        if self.asked > 1 {
            format!(" (asked {} times)", self.asked)
        } else {
            String::new()
        }
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

/// The longest pause a service's Retry-After is followed for.
const MAX_PAUSE: Duration = Duration::from_secs(30);

/// The agent of one provider, the secrets it must never say.
pub struct Http {
    agent: ureq::Agent,
    kind: &'static str,
    pub retries: u32,
    pub retry_pause: Duration,
    secrets: Mutex<Vec<Zeroizing<String>>>,
}

impl Http {
    pub fn new(kind: &'static str, timeout_secs: u64, retries: u32) -> Result<Http, String> {
        fndn_tls::trust::named()?;
        let roots: Vec<ureq::tls::Certificate<'static>> = rustls_native_certs::load_native_certs().unwrap_or_default().iter().map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned()).collect();
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(fndn_tls::provider())
            .root_certs(ureq::tls::RootCerts::Specific(std::sync::Arc::new(roots)))
            .build();
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(timeout_secs.max(1))))
            .user_agent("ao-dnsm")
            .http_status_as_error(false)
            .max_redirects(0)
            .tls_config(tls)
            .build()
            .new_agent();
        Ok(Http { agent, kind, retries, retry_pause: Duration::from_secs(2), secrets: Mutex::new(Vec::new()) })
    }

    /// `s` is a secret: struck from every text said from now on.
    pub fn hide(&self, s: &str) {
        if s.len() >= 4 {
            self.secrets.lock().unwrap_or_else(|e| e.into_inner()).push(Zeroizing::new(s.to_string()));
        }
    }

    /// `text` with every secret struck.
    pub fn without_secrets(&self, text: &str) -> String {
        let mut t = text.to_string();
        for s in self.secrets.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if t.contains(s.as_str()) {
                t = t.replace(s.as_str(), "<secret>");
            }
        }
        t
    }

    fn once(&self, r: &Req) -> Result<Reply, String> {
        let mut b = ureq::http::Request::builder().method(r.method).uri(&r.url);
        for (k, v) in &r.headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let rsp = if r.body.is_empty() && matches!(r.method, "GET" | "DELETE") {
            b.body(()).map_err(|e| e.to_string()).and_then(|q| self.agent.run(q).map_err(|e| e.to_string()))
        } else {
            b.body(r.body.clone()).map_err(|e| e.to_string()).and_then(|q| self.agent.run(q).map_err(|e| e.to_string()))
        };
        let mut rsp = rsp?;
        let status = rsp.status().as_u16();
        let retry_after = rsp.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs);
        let body = rsp.body_mut().with_config().limit(32 * 1024 * 1024).read_to_string().map_err(|e| e.to_string())?;
        Ok(Reply { status, body, asked: 1, retry_after })
    }

    /// The request `make` makes (anew for each attempt: a signature is of
    /// its time), asked again while `limited` says the answer is the rate
    /// limit — after the service's Retry-After or 2 s, 4 s, 8 s … — at most
    /// `retries` times. A failure to reach the service names `what`, never a
    /// secret.
    pub fn call(&self, what: &str, make: &dyn Fn() -> Result<Req, String>, limited: &dyn Fn(&Reply) -> bool) -> Result<Reply, String> {
        let mut pause = self.retry_pause;
        let mut attempt = 0;
        loop {
            let req = make()?;
            let mut rep = self.once(&req).map_err(|e| self.without_secrets(&format!("{} {what}: {e}", self.kind)))?;
            if limited(&rep) && attempt < self.retries {
                attempt += 1;
                std::thread::sleep(rep.retry_after.map(|d| d.max(pause)).unwrap_or(pause).min(MAX_PAUSE));
                pause *= 2;
                continue;
            }
            rep.asked = attempt + 1;
            return Ok(rep);
        }
    }

    /// A refusal said: `<kind> <what>: HTTP <status> <words> — <meaning>`,
    /// every secret struck.
    pub fn refused(&self, what: &str, rep: &Reply, words: &str, meaning: Option<String>) -> String {
        let words = words.trim();
        let mut s = format!("{} {what}: HTTP {}", self.kind, rep.status);
        if !words.is_empty() {
            s.push(' ');
            s.push_str(&words.chars().take(400).collect::<String>());
        }
        if let Some(m) = meaning {
            s.push_str(" — ");
            s.push_str(&m);
        }
        s.push_str(&rep.tries());
        self.without_secrets(&s)
    }
}

/// What an HTTP status means for the estate when the service's words do
/// not say more: the login (401), the rights (403), the zone (404), the rate
/// limit (429), the service itself (5xx).
pub fn status_meaning(status: u16, login: &str, rights: &str) -> Option<String> {
    match status {
        401 => Some(format!("the login was refused — check {login}")),
        403 => Some(format!("the login has no rights to this zone — {rights}")),
        404 => Some("the service knows no such zone or record set — check the zone's name and the entry's ids".into()),
        429 => Some("the service's rate limit was reached".into()),
        500..=599 => Some("the service failed — ask again later".into()),
        _ => None,
    }
}
