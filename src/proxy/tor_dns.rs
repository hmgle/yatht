//! Answers DNS queries with Tor's SOCKS5 RESOLVE and RESOLVE_PTR commands
//! (<https://spec.torproject.org/socks-extensions.html>), so that names are
//! looked up by a Tor exit and no DNS server is needed.
//!
//! Tor returns at most one address or name per request. A and AAAA queries use
//! RESOLVE, PTR queries use RESOLVE_PTR, and every other type gets an empty
//! answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{bail, Context, Result};

use super::{socks5_lookup, Deadline, Socks5Host};
use crate::config::ProxyConfig;

const SOCKS_RESOLVE: u8 = 0xf0;
const SOCKS_RESOLVE_PTR: u8 = 0xf1;
/// Tor reports every failed lookup as "host unreachable".
const SOCKS_HOST_UNREACHABLE: u8 = 0x04;

const HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const NOERROR: u8 = 0;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
/// Tor does not report a TTL.
const TTL_SECONDS: u32 = 60;

struct Question<'a> {
    query: &'a [u8],
    /// Dotted name without the trailing dot.
    name: String,
    qtype: u16,
    qclass: u16,
    /// Offset of the first byte after the question section.
    end: usize,
}

impl<'a> Question<'a> {
    fn parse(query: &'a [u8]) -> Result<Self> {
        // Only a standard query (QR and opcode zero) with one question.
        if query.len() < HEADER_LEN || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
            bail!("unsupported DNS query");
        }
        let mut labels = Vec::new();
        let mut end = HEADER_LEN;
        loop {
            let len = usize::from(*query.get(end).context("truncated DNS name")?);
            end += 1;
            if len == 0 {
                break;
            }
            // A larger length byte would be a compression pointer.
            if len > 63 {
                bail!("invalid DNS label");
            }
            let label = query.get(end..end + len).context("truncated DNS name")?;
            if !label.iter().all(u8::is_ascii_graphic) {
                bail!("unsupported byte in DNS name");
            }
            labels.push(std::str::from_utf8(label)?);
            end += len;
        }
        let name = labels.join(".");
        let tail = query.get(end..end + 4).context("truncated DNS question")?;
        if name.len() > usize::from(u8::MAX) {
            bail!("DNS name is too long");
        }
        Ok(Self {
            query,
            name,
            qtype: u16::from_be_bytes([tail[0], tail[1]]),
            qclass: u16::from_be_bytes([tail[2], tail[3]]),
            end: end + 4,
        })
    }

    /// A response that repeats the question and carries at most one record of
    /// the queried type.
    fn reply(&self, rcode: u8, data: Option<&[u8]>) -> Vec<u8> {
        let mut out = self.query[..2].to_vec();
        out.push(0x80 | (self.query[2] & 0x01)); // response, recursion desired
        out.push(0x80 | rcode); // recursion available
        out.extend_from_slice(&[0, 1, 0, u8::from(data.is_some()), 0, 0, 0, 0]);
        out.extend_from_slice(&self.query[HEADER_LEN..self.end]);
        if let Some(data) = data {
            out.extend_from_slice(&[0xc0, HEADER_LEN as u8]); // name: the question's
            out.extend_from_slice(&self.qtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL_SECONDS.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }
}

/// Resolves `query` through Tor and returns the DNS response. On `Err` the
/// caller can still answer promptly with [`servfail`].
pub fn answer(proxy: &ProxyConfig, query: &[u8], deadline: Deadline) -> Result<Vec<u8>> {
    let question = Question::parse(query)?;
    let request = match (question.qtype, question.qclass) {
        (TYPE_A | TYPE_AAAA, CLASS_IN) => {
            Some((SOCKS_RESOLVE, Socks5Host::Domain(question.name.clone())))
        }
        (TYPE_PTR, CLASS_IN) => {
            reverse_ip(&question.name).map(|ip| (SOCKS_RESOLVE_PTR, Socks5Host::Ip(ip)))
        }
        _ => None,
    };
    let Some((command, host)) = request else {
        return Ok(question.reply(NOERROR, None));
    };

    Ok(match socks5_lookup(proxy, command, &host, deadline)? {
        Ok(Socks5Host::Ip(IpAddr::V4(ip))) if question.qtype == TYPE_A => {
            question.reply(NOERROR, Some(&ip.octets()))
        }
        Ok(Socks5Host::Ip(IpAddr::V6(ip))) if question.qtype == TYPE_AAAA => {
            question.reply(NOERROR, Some(&ip.octets()))
        }
        Ok(Socks5Host::Domain(name)) if question.qtype == TYPE_PTR => {
            question.reply(NOERROR, Some(&encode_name(&name)?))
        }
        // Tor chose the other address family: the name exists, without a
        // record of the queried type.
        Ok(_) => question.reply(NOERROR, None),
        Err(SOCKS_HOST_UNREACHABLE) => question.reply(NXDOMAIN, None),
        Err(code) => bail!("Tor lookup failed with SOCKS5 reply code {code:#x}"),
    })
}

pub fn servfail(query: &[u8]) -> Result<Vec<u8>> {
    Ok(Question::parse(query)?.reply(SERVFAIL, None))
}

/// The address named by an `in-addr.arpa` or `ip6.arpa` PTR query.
fn reverse_ip(name: &str) -> Option<IpAddr> {
    let name = name.to_ascii_lowercase();
    if let Some(reversed) = name.strip_suffix(".in-addr.arpa") {
        let octets: Vec<&str> = reversed.rsplit('.').collect();
        return octets.join(".").parse::<Ipv4Addr>().ok().map(IpAddr::V4);
    }
    let nibbles: Vec<&str> = name.strip_suffix(".ip6.arpa")?.rsplit('.').collect();
    if nibbles.len() != 32 || nibbles.iter().any(|nibble| nibble.len() != 1) {
        return None;
    }
    let bits = u128::from_str_radix(&nibbles.concat(), 16).ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(bits)))
}

fn encode_name(name: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("Tor returned an invalid host name");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::Duration;

    use tempfile::tempdir;

    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&CLASS_IN.to_be_bytes());
        query
    }

    /// Answers `query` through a proxy that expects `request` and sends `reply`.
    fn ask(query: &[u8], request: &[u8], reply: &[u8]) -> Vec<u8> {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tor.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (mut received, reply) = (vec![0; request.len()], reply.to_vec());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0; 3]).unwrap(); // greeting
            stream.write_all(&[5, 0]).unwrap();
            stream.read_exact(&mut received).unwrap();
            stream.write_all(&reply).unwrap();
            received
        });
        let proxy = ProxyConfig::parse(&format!("unix+socks5://{}", path.display())).unwrap();
        let response = answer(&proxy, query, Deadline::after(Duration::from_secs(5))).unwrap();
        assert_eq!(server.join().unwrap(), request);
        response
    }

    #[test]
    fn a_query_uses_resolve() {
        let query = query("ex.com", TYPE_A);
        let request = b"\x05\xf0\x00\x03\x06ex.com\x00\x00";

        let found = ask(&query, request, &[5, 0, 0, 1, 93, 184, 216, 34, 0, 0]);
        assert_eq!(found[..8], [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1]);
        assert!(found.ends_with(&[0, 4, 93, 184, 216, 34]));

        // Tor's failure reply ends in zeroes, not in an address.
        let missing = ask(&query, request, &[5, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(missing[3] & 0x0f, NXDOMAIN);
        assert_eq!(missing.len(), query.len());
    }

    #[test]
    fn ptr_query_uses_resolve_ptr() {
        let response = ask(
            &query("4.3.2.1.in-addr.arpa", TYPE_PTR),
            &[5, 0xf1, 0, 1, 1, 2, 3, 4, 0, 0],
            b"\x05\x00\x00\x03\x06ex.com\x00\x00",
        );
        assert!(response.ends_with(b"\x00\x08\x02ex\x03com\x00"));
    }

    #[test]
    fn other_query_types_get_an_empty_answer_without_tor() {
        let proxy = ProxyConfig::parse("unix+socks5:///nonexistent").unwrap();
        let deadline = Deadline::after(Duration::from_secs(1));
        let mx = query("ex.com", 15);

        let response = answer(&proxy, &mx, deadline).unwrap();

        assert_eq!(response[3] & 0x0f, NOERROR);
        assert_eq!(response[6..8], [0, 0]);
        assert_eq!(response[HEADER_LEN..], mx[HEADER_LEN..]);
    }

    #[test]
    fn reads_addresses_from_reverse_names() {
        let v6 = format!("1.{}8.B.D.0.1.0.0.2.IP6.ARPA", "0.".repeat(23));
        assert_eq!(reverse_ip(&v6), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(reverse_ip("1.2.in-addr.arpa"), None);
        assert_eq!(reverse_ip("example.com"), None);
    }
}
