//! THE CHECK AGAINST THE AUTHORITATIVE SERVERS: what each name server of a
//! zone answers for a name and a type, asked directly (no recursion, no
//! cache between), compared with what should be there — and the WAIT until
//! every one of them answers it (a change is published when its zone's
//! servers all answer it, not when the provider took it).
//!
//! The servers are the zone's NS records, asked of this host's resolvers
//! (`/etc/resolv.conf`), or the ones given (`host` or `host:port`).

use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::model::{fqdn, RType};
use crate::wire;

/// `host` or `host:port` (port 53) to its addresses.
pub fn resolve(server: &str) -> Result<Vec<SocketAddr>, String> {
    let with_port = if server.parse::<std::net::IpAddr>().is_ok() || !server.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
        (server.trim_matches(['[', ']']), 53).to_socket_addrs()
    } else {
        server.to_socket_addrs()
    };
    let addrs: Vec<SocketAddr> = with_port.map_err(|e| format!("name server {server}: {e}"))?.collect();
    if addrs.is_empty() {
        return Err(format!("name server {server}: no address"));
    }
    Ok(addrs)
}

/// The resolvers of this host (`/etc/resolv.conf`).
pub fn system_resolvers() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|a| a.trim().parse::<std::net::IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// The name servers of `zone`: its NS records, asked of `resolvers`.
pub fn zone_nameservers(zone: &str, resolvers: &[SocketAddr], timeout: Duration) -> Result<Vec<String>, String> {
    let mut last = format!("no resolver to ask for the name servers of {zone} (/etc/resolv.conf names none)");
    for r in resolvers {
        match wire::question(zone, wire::TYPE_NS, true).and_then(|q| wire::ask(*r, &q, timeout)) {
            Ok(a) if a.rcode == 0 => {
                let mut ns: Vec<String> = a.answers.iter().filter(|x| x.rtype == wire::TYPE_NS).filter_map(|x| x.text.clone()).collect();
                ns.sort();
                ns.dedup();
                if !ns.is_empty() {
                    return Ok(ns);
                }
                last = format!("the resolver {r} names no name server for the zone {zone}");
            }
            Ok(a) => last = format!("the resolver {r} answers {} for the zone {zone}", wire::rcode_word(a.rcode)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The servers to ask: `given` (comma-separated `host[:port]`), else the
/// zone's own; each with its first address.
pub fn servers(zone: &str, given: &str, timeout: Duration) -> Result<Vec<(String, SocketAddr)>, String> {
    let names: Vec<String> =
        if given.trim().is_empty() { zone_nameservers(zone, &system_resolvers(), timeout)? } else { given.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect() };
    let mut out = Vec::new();
    for n in names {
        if n.contains(char::is_whitespace) || n.contains('/') {
            return Err(format!("name server `{n}`: a host or host:port"));
        }
        out.push((n.clone(), resolve(&n)?[0]));
    }
    Ok(out)
}

/// What one server answers for a name and a type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    pub server: String,
    /// The values it answers, canonical, sorted.
    pub values: Vec<String>,
    /// `NOERROR`, `NXDOMAIN`, … or the reason it was not reached.
    pub status: String,
    /// Whether it answers exactly what is expected.
    pub matches: bool,
}

/// ASKS `server` for `name`'s records of `rtype` (`name` relative to
/// `zone`, `@` the zone), not recursively.
pub fn ask(server: SocketAddr, zone: &str, name: &str, rtype: RType, timeout: Duration) -> Result<(u8, Vec<String>), String> {
    if !rtype.on_wire() {
        return Err(format!("{rtype} is a provider's type — a name server answers the A and AAAA of its target; check those"));
    }
    let q = wire::question(&fqdn(zone, name), rtype.code(), false)?;
    let a = wire::ask(server, &q, timeout)?;
    let mut v: Vec<String> = a.answers.iter().filter(|r| r.rtype == rtype.code()).filter_map(|r| r.text.clone()).collect();
    v.sort();
    v.dedup();
    Ok((a.rcode, v))
}

/// ONE LOOK at every server: what each answers, and whether it is
/// `expected` (sorted canonical values; empty = the name must have none of
/// the type).
pub fn look(servers: &[(String, SocketAddr)], zone: &str, name: &str, rtype: RType, expected: &[String], timeout: Duration) -> Vec<Answer> {
    let mut want = expected.to_vec();
    want.sort();
    want.dedup();
    servers
        .iter()
        .map(|(n, a)| match ask(*a, zone, name, rtype, timeout) {
            Ok((rcode, values)) => {
                let status = wire::rcode_word(rcode).split(' ').next().unwrap_or("").to_string();
                let matches = (rcode == 0 || rcode == 3) && values == want;
                Answer { server: n.clone(), values, status, matches }
            }
            Err(e) => Answer { server: n.clone(), values: Vec::new(), status: format!("not reached: {e}"), matches: false },
        })
        .collect()
}

/// WAITS until every server answers `expected`, asked again after 1 s, then
/// 2 s, … up to 10 s apart, at most `wait`: the last look and whether it
/// matched everywhere.
pub fn wait(servers: &[(String, SocketAddr)], zone: &str, name: &str, rtype: RType, expected: &[String], wait: Duration, timeout: Duration) -> (Vec<Answer>, bool, Duration) {
    let start = Instant::now();
    let mut pause = Duration::from_secs(1);
    loop {
        let answers = look(servers, zone, name, rtype, expected, timeout);
        let all = !answers.is_empty() && answers.iter().all(|a| a.matches);
        if all || start.elapsed() + pause > wait {
            return (answers, all, start.elapsed());
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_secs(10));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A name server of one thread: it answers A questions with `a` once it
    /// has been asked `after` times, NS questions with `ns`.
    pub(crate) fn name_server(a: Vec<&'static str>, ns: Vec<&'static str>, after: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let seen = asked.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let q = &buf[..n];
                let qtype = u16::from_be_bytes([q[n - 4], q[n - 3]]);
                let count = seen.fetch_add(1, Ordering::SeqCst) + 1;
                let rdatas: Vec<Vec<u8>> = match qtype {
                    1 if count > after => a.iter().map(|v| v.parse::<std::net::Ipv4Addr>().unwrap().octets().to_vec()).collect(),
                    wire::TYPE_NS => ns.iter().map(|n| wire::name_wire(n).unwrap()).collect(),
                    _ => Vec::new(),
                };
                let mut out = q.to_vec();
                out[2] |= 0x84;
                out[6..8].copy_from_slice(&(rdatas.len() as u16).to_be_bytes());
                for r in rdatas {
                    out.extend([0xc0, 12]);
                    out.extend(qtype.to_be_bytes());
                    out.extend([0, 1, 0, 0, 0, 60]);
                    out.extend((r.len() as u16).to_be_bytes());
                    out.extend(r);
                }
                let _ = sock.send_to(&out, from);
            }
        });
        (addr, asked)
    }

    // tests: check record
    // tests: check zone
    #[test]
    fn every_server_is_asked_and_compared() {
        let (now, _) = name_server(vec!["192.0.2.1"], vec![], 0);
        let (later, asked) = name_server(vec!["192.0.2.1"], vec![], 2);
        let s = servers("example.net", &format!("{now}, {later}"), Duration::from_secs(2)).unwrap();
        let want = vec!["192.0.2.1".to_string()];
        let first = look(&s, "example.net", "www", RType::A, &want, Duration::from_secs(2));
        assert_eq!(first.iter().map(|a| a.matches).collect::<Vec<_>>(), [true, false]);
        assert_eq!(first[1].status, "NOERROR");
        let (answers, all, took) = wait(&s, "example.net", "www", RType::A, &want, Duration::from_secs(20), Duration::from_secs(2));
        assert!(all && took >= Duration::from_secs(1), "{answers:?}");
        assert!(asked.load(Ordering::SeqCst) >= 2);
    }

    // tests: check record
    // tests: check zone
    #[test]
    fn the_wait_has_a_ceiling() {
        let (never, _) = name_server(vec!["192.0.2.9"], vec![], 0);
        let s = servers("example.net", &never.to_string(), Duration::from_secs(2)).unwrap();
        let start = Instant::now();
        let (answers, all, _) = wait(&s, "example.net", "www", RType::A, &["192.0.2.1".to_string()], Duration::from_secs(2), Duration::from_secs(2));
        assert!(!all && start.elapsed() < Duration::from_secs(4));
        assert_eq!(answers[0].values, ["192.0.2.9"]);
        // a server not listening: not reached, said
        let dead = servers("example.net", "127.0.0.1:9", Duration::from_secs(1)).unwrap();
        let a = look(&dead, "example.net", "www", RType::A, &[], Duration::from_secs(1));
        assert!(a[0].status.starts_with("not reached") && !a[0].matches);
    }

    #[test]
    fn the_zones_own_name_servers_are_found_by_its_ns_records() {
        let (resolver, _) = name_server(vec![], vec!["pns32.cloudns.net", "pns31.cloudns.net"], 0);
        assert_eq!(zone_nameservers("aomation.net", &[resolver], Duration::from_secs(2)).unwrap(), vec!["pns31.cloudns.net", "pns32.cloudns.net"]);
        let (empty, _) = name_server(vec![], vec![], 0);
        assert!(zone_nameservers("aomation.net", &[empty], Duration::from_secs(2)).unwrap_err().contains("names no name server"));
        assert_eq!(resolve("127.0.0.1").unwrap()[0].port(), 53);
        assert_eq!(resolve("127.0.0.1:8053").unwrap()[0].port(), 8053);
        assert!(servers("x.net", "a b", Duration::from_secs(1)).is_err());
    }
}
