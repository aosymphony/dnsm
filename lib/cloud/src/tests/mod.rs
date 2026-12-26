//! The four providers against FAKE APIS on the loopback: each request (its
//! line, its headers, its body) is kept and answered with the next answer
//! given (a status and a body, the shapes of each service's documentation).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

mod azure;
mod cloudflare;
mod google;
mod route53;
mod sets;

/// One request seen: the request line, the headers (lower case names), the body.
#[derive(Debug, Clone)]
pub struct Seen {
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Seen {
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
}

pub type Log = Arc<Mutex<Vec<Seen>>>;

/// A fake API answering `answers` in turn: `(status, body)`; `{URL}` in a
/// body stands for the fake's own address.
pub fn api(answers: Vec<(u16, String)>) -> (String, Log) {
    let sock = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", sock.local_addr().unwrap().port());
    let seen: Log = Arc::default();
    let kept = seen.clone();
    let me = url.clone();
    std::thread::spawn(move || {
        for (status, answer) in answers {
            let Ok((mut c, _)) = sock.accept() else { return };
            let (mut buf, mut head_end) = (Vec::new(), None);
            let mut chunk = [0u8; 8192];
            loop {
                let n = c.read(&mut chunk).unwrap_or(0);
                buf.extend(&chunk[..n]);
                if head_end.is_none() {
                    head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
                }
                if let Some(h) = head_end {
                    let head = String::from_utf8_lossy(&buf[..h]).to_ascii_lowercase();
                    let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                    if buf.len() >= h + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let h = head_end.unwrap_or(buf.len());
            let head = String::from_utf8_lossy(&buf[..h]).into_owned();
            let mut lines = head.lines();
            let line = lines.next().unwrap_or("").to_string();
            let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
            kept.lock().unwrap().push(Seen { line, headers, body: String::from_utf8_lossy(&buf[h..]).into_owned() });
            let answer = answer.replace("{URL}", &me);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                204 => "No Content",
                400 => "Bad Request",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                429 => "Too Many Requests",
                _ => "Status",
            };
            let _ = c.write_all(format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).as_bytes());
        }
    });
    (url, seen)
}

/// `(200, body)` answers.
pub fn ok(bodies: &[&str]) -> Vec<(u16, String)> {
    bodies.iter().map(|b| (200, b.to_string())).collect()
}

/// A 0600 file holding `value`, its reference.
pub fn secret(dir: &std::path::Path, name: &str, value: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, format!("{value}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    format!("file:{}", p.display())
}

/// The YAML mapping of `y`.
pub fn yaml(y: &str) -> serde_yaml::Mapping {
    serde_yaml::from_str(y).unwrap()
}
