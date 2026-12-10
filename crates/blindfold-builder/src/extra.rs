//! `extra`: merges public lists of full host names into one ranked list of
//! extra names for layer 1 and layer 2.
//!
//! The Tranco part covers only a registered domain and `www.` plus it. Pages
//! load many other host names (`fonts.gstatic.com`, `api.` and `cdn.` of the
//! sites themselves), and those went to layer 3. The sources here are public
//! lists of whole host names:
//!
//! - Cisco Umbrella top 1 million, `place,name`: host names from real DNS
//!   queries. The place is the rank.
//! - The Chrome UX Report top list of origins (`zakird/crux-top-lists`),
//!   `origin,rank` with a header line. The origin becomes a host name (the
//!   scheme and any port dropped), and the rank step of the list (1000, 5000,
//!   10000 and so on) is the rank.
//!
//! Selection, in this order for every line:
//!
//! 1. Refused, by cause: longer than 253 bytes; with a wildcard (`*`); not a
//!    name the CSV can carry ([`checked_name`]); without a dot; an IP
//!    address written as a name (the last label all digits, which no top
//!    level domain is); under a special-use suffix ([`SPECIAL_SUFFIXES`]);
//!    under a zone of Cisco's and OpenDNS's own services
//!    ([`SERVICE_ZONES`]).
//! 2. Removed as covered by the Tranco part: the domain or `www.` plus it
//!    for places 1 to `tranco_to`.
//! 3. Merged: a name in both lists, or twice in one (the CrUX list has
//!    `http://` and `https://` origins and ports), is kept once with its best
//!    rank.
//!
//! Nothing is filtered on content or subject: the list mirrors what is
//! looked up, not what anyone thinks of it.
//!
//! Order: best rank in any source, then the best rank in the other source
//! (a name in both comes first), then the first 8 bytes of SHA-256 of the
//! name, then the name. Within one CrUX rank step the order is thus fixed
//! but does not favour the start of the alphabet when the list is cut.
//!
//! Output: the Tranco format `place,name`, places from 1 in order, so that
//! `tranco --names-only` looks the names up and the nightly build can cut
//! the list into a part for layer 1 and seven slices for layer 2.
//!
//! Privacy: nothing here prints a name; the summary holds counts only.

use crate::tranco::checked_name;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

/// Suffixes that never name anything in the public DNS: reverse lookups
/// (`arpa`, which also covers `home.arpa`) and the names of local networks.
pub const SPECIAL_SUFFIXES: [&str; 6] = ["arpa", "home.arpa", "local", "localhost", "internal", "lan"];

/// Zones of Cisco's and OpenDNS's own services in the Umbrella list. Only
/// zones whose purpose is plain are listed; each with its reason.
pub const SERVICE_ZONES: [(&str, &str); 5] = [
    // The proxies of Umbrella's secure web gateway (sseproxy, sigproxy,
    // swg-url-proxy-https-sse and so on): reached only by the traffic that
    // Umbrella customers forward to Cisco.
    ("qq.opendns.com", "Umbrellas proxyer för kundernas trafik"),
    // Resolver probes: OpenDNS's resolvers answer them about the asker or
    // about the resolver itself. An answer the builder looks up would
    // describe Mullvad's exit, not the user.
    ("myip.opendns.com", "svarar med frågarens adress hos OpenDNS"),
    ("debug.opendns.com", "svarar om OpenDNS egen resolver"),
    ("which.opendns.com", "svarar om OpenDNS egen resolver"),
    // The label says it.
    ("internal.umbrella.com", "Ciscos interna tjänster"),
];

/// Why a name from a source is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    TooLong,
    Wildcard,
    Invalid,
    NoDot,
    IpAddress,
    Special,
    Service,
}

fn under(name: &str, zone: &str) -> bool {
    name == zone || (name.len() > zone.len() && name.ends_with(zone) && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
}

/// The normalized name, or why it is refused (step 1 of the selection).
pub fn classify(raw: &str) -> Result<String, Refused> {
    let raw = raw.trim();
    let bare = raw.strip_suffix('.').unwrap_or(raw);
    if bare.len() > 253 {
        return Err(Refused::TooLong);
    }
    if bare.contains('*') {
        return Err(Refused::Wildcard);
    }
    let n = checked_name(bare).ok_or(Refused::Invalid)?;
    let Some((_, last)) = n.rsplit_once('.') else {
        return Err(Refused::NoDot);
    };
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refused::IpAddress);
    }
    if SPECIAL_SUFFIXES.iter().any(|s| under(&n, s)) {
        return Err(Refused::Special);
    }
    if SERVICE_ZONES.iter().any(|(z, _)| under(&n, z)) {
        return Err(Refused::Service);
    }
    Ok(n)
}

/// The host name of a CrUX origin: `https://host` or `http://host:port`.
pub fn origin_host(origin: &str) -> Option<&str> {
    let rest = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
    if rest.contains('/') || rest.starts_with('[') {
        return None;
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => Some(host),
        Some(_) => None,
        None => Some(rest),
    }
}

/// Counts of one merge. Never names.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExtraSummary {
    /// Names (domain and `www.`) the Tranco part covers.
    pub tranco_names: u64,
    pub umbrella_lines: u64,
    pub crux_lines: u64,
    /// Lines without a readable place or rank.
    pub bad_lines: u64,
    pub too_long: u64,
    pub wildcard: u64,
    pub invalid: u64,
    pub no_dot: u64,
    pub ip_address: u64,
    pub special: u64,
    pub service: u64,
    pub covered: u64,
    /// Lines whose name was already kept from an earlier line.
    pub merged: u64,
    /// Names kept, in both lists.
    pub in_both: u64,
    /// Names kept after the selection.
    pub names: u64,
    /// Names written (at most `max`).
    pub written: u64,
}

impl ExtraSummary {
    fn refuse(&mut self, r: Refused) {
        match r {
            Refused::TooLong => self.too_long += 1,
            Refused::Wildcard => self.wildcard += 1,
            Refused::Invalid => self.invalid += 1,
            Refused::NoDot => self.no_dot += 1,
            Refused::IpAddress => self.ip_address += 1,
            Refused::Special => self.special += 1,
            Refused::Service => self.service += 1,
        }
    }

    /// The summary for stderr, in Swedish, counts only.
    pub fn report(&self) -> String {
        let rows: [(&str, u64); 16] = [
            ("namn som Tranco-delen täcker", self.tranco_names),
            ("rader ur Umbrella", self.umbrella_lines),
            ("rader ur CrUX", self.crux_lines),
            ("felaktiga rader", self.bad_lines),
            ("för långa", self.too_long),
            ("med jokertecken", self.wildcard),
            ("ogiltiga", self.invalid),
            ("utan punkt", self.no_dot),
            ("IP-adresser", self.ip_address),
            ("lokala och omvända", self.special),
            ("Ciscos och OpenDNS egna tjänster", self.service),
            ("täcks av Tranco", self.covered),
            ("sammanslagna", self.merged),
            ("i båda listorna", self.in_both),
            ("namn efter urvalet", self.names),
            ("skrivna", self.written),
        ];
        let mut s = String::from("extra: sammanslagning av listorna\n");
        for (label, n) in rows {
            s.push_str(&format!("  {label}: {n}\n"));
        }
        s
    }
}

/// Best rank per source of one kept name.
#[derive(Debug, Clone, Copy, Default)]
struct Ranks {
    umbrella: Option<u64>,
    crux: Option<u64>,
}

impl Ranks {
    fn key(&self) -> (u64, u64) {
        let (a, b) = (self.umbrella.unwrap_or(u64::MAX), self.crux.unwrap_or(u64::MAX));
        (a.min(b), a.max(b))
    }
}

/// The merge in memory: feed the Tranco list first, then the sources, then
/// [`Merge::finish`].
#[derive(Default)]
pub struct Merge {
    covered: HashSet<String>,
    kept: HashMap<String, Ranks>,
    pub summary: ExtraSummary,
}

impl Merge {
    pub fn new() -> Merge {
        Merge::default()
    }

    /// Reads a Tranco list (`place,domain`, sorted by place) up to place `to`.
    pub fn tranco(&mut self, r: impl BufRead, to: u64) -> std::io::Result<()> {
        for line in r.split(b'\n') {
            let line = line?;
            let Ok(line) = std::str::from_utf8(&line) else { continue };
            let Some((p, domain)) = line.trim().split_once(',') else { continue };
            let Ok(place) = p.trim().parse::<u64>() else { continue };
            if place > to {
                break;
            }
            for n in crate::tranco::place_names(domain.trim(), false).into_iter().flatten() {
                if self.covered.insert(n) {
                    self.summary.tranco_names += 1;
                }
            }
        }
        Ok(())
    }

    fn offer(&mut self, raw: &str, rank: u64, crux: bool) {
        let name = match classify(raw) {
            Ok(n) => n,
            Err(r) => return self.summary.refuse(r),
        };
        if self.covered.contains(&name) {
            self.summary.covered += 1;
            return;
        }
        let e = self.kept.entry(name).or_default();
        let had = e.umbrella.is_some() || e.crux.is_some();
        let slot = if crux { &mut e.crux } else { &mut e.umbrella };
        *slot = Some(slot.map_or(rank, |r| r.min(rank)));
        if had {
            self.summary.merged += 1;
        }
    }

    /// Reads the Umbrella list: `place,name`.
    pub fn umbrella(&mut self, r: impl BufRead) -> std::io::Result<()> {
        for line in r.split(b'\n') {
            let line = line?;
            let line = String::from_utf8_lossy(&line);
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            self.summary.umbrella_lines += 1;
            match line.split_once(',').map(|(p, n)| (p.trim().parse::<u64>(), n)) {
                Some((Ok(place), name)) if place > 0 => self.offer(name, place, false),
                _ => self.summary.bad_lines += 1,
            }
        }
        Ok(())
    }

    /// Reads the CrUX list: the header `origin,rank`, then `origin,rank`.
    pub fn crux(&mut self, r: impl BufRead) -> std::io::Result<()> {
        let mut first = true;
        for line in r.split(b'\n') {
            let line = line?;
            let line = String::from_utf8_lossy(&line);
            let line = line.trim();
            if std::mem::take(&mut first) && line == "origin,rank" {
                continue;
            }
            if line.is_empty() {
                continue;
            }
            self.summary.crux_lines += 1;
            let Some((origin, rank)) = line.rsplit_once(',') else {
                self.summary.bad_lines += 1;
                continue;
            };
            let Ok(rank) = rank.trim().parse::<u64>() else {
                self.summary.bad_lines += 1;
                continue;
            };
            match origin_host(origin.trim()) {
                Some(host) if rank > 0 => self.offer(host, rank, true),
                Some(_) => self.summary.bad_lines += 1,
                None => self.summary.invalid += 1,
            }
        }
        Ok(())
    }

    /// The kept names in rank order, at most `max`.
    pub fn finish(mut self, max: Option<u64>) -> (Vec<String>, ExtraSummary) {
        let mut v: Vec<((u64, u64), [u8; 8], String)> = self
            .kept
            .drain()
            .map(|(n, r)| {
                let h: [u8; 8] = Sha256::digest(n.as_bytes())[..8].try_into().expect("8 bytes");
                (r.key(), h, n)
            })
            .collect();
        self.summary.names = v.len() as u64;
        self.summary.in_both = v.iter().filter(|(k, _, _)| k.1 != u64::MAX).count() as u64;
        v.sort_unstable();
        if let Some(m) = max {
            v.truncate(m.min(usize::MAX as u64) as usize);
        }
        self.summary.written = v.len() as u64;
        (v.into_iter().map(|(_, _, n)| n).collect(), self.summary)
    }
}

/// `place,name` lines, places from 1.
pub fn to_list(names: &[String]) -> String {
    let mut s = String::with_capacity(names.len() * 24);
    for (i, n) in names.iter().enumerate() {
        s.push_str(&format!("{},{n}\n", i + 1));
    }
    s
}

pub struct ExtraConfig {
    pub tranco: PathBuf,
    pub tranco_to: u64,
    pub umbrella: Option<PathBuf>,
    pub crux: Option<PathBuf>,
    pub max: Option<u64>,
    pub out: PathBuf,
}

fn open(p: &Path, what: &str) -> Result<BufReader<File>, String> {
    File::open(p).map(BufReader::new).map_err(|e| format!("kan inte öppna {what} {}: {e}", p.display()))
}

/// Runs the merge and writes `out` atomically.
pub fn run_extra(cfg: &ExtraConfig) -> Result<ExtraSummary, String> {
    if cfg.umbrella.is_none() && cfg.crux.is_none() {
        return Err("ange minst en av --umbrella och --crux".into());
    }
    let mut m = Merge::new();
    m.tranco(open(&cfg.tranco, "Tranco-listan")?, cfg.tranco_to)
        .map_err(|e| format!("kan inte läsa Tranco-listan: {e}"))?;
    if let Some(p) = &cfg.umbrella {
        m.umbrella(open(p, "Umbrella-listan")?).map_err(|e| format!("kan inte läsa Umbrella-listan: {e}"))?;
    }
    if let Some(p) = &cfg.crux {
        m.crux(open(p, "CrUX-listan")?).map_err(|e| format!("kan inte läsa CrUX-listan: {e}"))?;
    }
    let (names, sum) = m.finish(cfg.max);
    let dir = match cfg.out.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let file = cfg.out.file_name().and_then(|n| n.to_str()).ok_or("ogiltig sökväg för utfilen")?;
    crate::write_atomic(&dir, file, to_list(&names).as_bytes())
        .map_err(|e| format!("kan inte skriva {}: {e}", cfg.out.display()))?;
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merge(tranco: &str, to: u64, umbrella: &str, crux: &str) -> (Vec<String>, ExtraSummary) {
        let mut m = Merge::new();
        m.tranco(tranco.as_bytes(), to).unwrap();
        m.umbrella(umbrella.as_bytes()).unwrap();
        m.crux(crux.as_bytes()).unwrap();
        m.finish(None)
    }

    #[test]
    fn classify_refuses_by_cause() {
        assert_eq!(classify("API.Example.com."), Ok("api.example.com".into()));
        assert_eq!(classify("_dns.example.com"), Ok("_dns.example.com".into()));
        let long = format!("{0}.{0}.{0}.{0}", "a".repeat(63));
        assert_eq!(classify(&long), Err(Refused::TooLong));
        assert_eq!(classify("*.example.com"), Err(Refused::Wildcard));
        assert_eq!(classify("a*b.example.com"), Err(Refused::Wildcard));
        for bad in ["\"ssl-images-amazon.com", "a b.example.com", "smaato\\.json.example.net", "a..b.com", "", "räka.se"] {
            assert_eq!(classify(bad), Err(Refused::Invalid), "{bad:?}");
        }
        assert_eq!(classify("localhost"), Err(Refused::NoDot));
        assert_eq!(classify("wpad"), Err(Refused::NoDot));
        assert_eq!(classify("192.168.1.10"), Err(Refused::IpAddress));
        assert_eq!(classify("10.0.0"), Err(Refused::IpAddress));
        for special in [
            "1.0.168.192.in-addr.arpa",
            "_dns.resolver.arpa",
            "printer.home.arpa",
            "nas.local",
            "x.localhost",
            "db.internal",
            "router.lan",
            "arpa.example.com.local",
        ] {
            assert_eq!(classify(special), Err(Refused::Special), "{special}");
        }
        for svc in ["sseproxy.qq.opendns.com", "qq.opendns.com", "myip.opendns.com", "a.internal.umbrella.com"] {
            assert_eq!(classify(svc), Err(Refused::Service), "{svc}");
        }
        // Only those zones: the rest of OpenDNS and Cisco stays, and a name
        // that merely ends in the same letters is not under the zone.
        for ok in ["doh.opendns.com", "opendns.com", "www.cisco.com", "xqq.opendns.com", "lan.example.com", "local.example.org"] {
            assert!(classify(ok).is_ok(), "{ok}");
        }
        // A digit label that is not the last one is a name.
        assert!(classify("1.2.3.example.com").is_ok());
        assert!(classify("123.com").is_ok());
    }

    #[test]
    fn origin_host_drops_scheme_and_port() {
        assert_eq!(origin_host("https://www.example.com"), Some("www.example.com"));
        assert_eq!(origin_host("http://hris.example.com:8686"), Some("hris.example.com"));
        assert_eq!(origin_host("ftp://example.com"), None);
        assert_eq!(origin_host("example.com"), None);
        assert_eq!(origin_host("https://example.com/path"), None);
        assert_eq!(origin_host("https://example.com:"), None);
        assert_eq!(origin_host("https://[2001:db8::1]:443"), None);
    }

    #[test]
    fn merge_ranks_by_best_rank_and_removes_tranco() {
        let tranco = "1,example.com\n2,example.org\n3,beyond.example\n";
        // CRLF as the lists come.
        let umbrella = "1,cdn.example.net\r\n2,example.com\r\n3,www.example.org\r\n4,api.example.com\r\n5,fonts.example.net\r\n6,beyond.example\r\n";
        let crux = "origin,rank\nhttps://www.example.com,1000\nhttps://shop.example.se,1000\nhttp://api.example.com:8080,1000\nhttps://img.example.se,5000\nhttps://fonts.example.net,1000\n";
        let (names, s) = merge(tranco, 2, umbrella, crux);
        assert_eq!(
            names,
            [
                "cdn.example.net",   // Umbrella 1
                "api.example.com",   // Umbrella 4, also CrUX 1000
                "fonts.example.net", // Umbrella 5, also CrUX 1000
                "beyond.example",    // Umbrella 6: place 3 of Tranco is past --tranco-to
                "shop.example.se",   // CrUX 1000 only
                "img.example.se",    // CrUX 5000
            ]
        );
        assert_eq!(s.tranco_names, 4);
        // example.com, www.example.org, www.example.com.
        assert_eq!(s.covered, 3);
        assert_eq!((s.merged, s.in_both, s.names, s.written), (2, 2, 6, 6));
        assert_eq!((s.umbrella_lines, s.crux_lines, s.bad_lines), (6, 5, 0));
    }

    #[test]
    fn ties_are_broken_by_the_other_list_then_a_fixed_hash() {
        let crux = "origin,rank\nhttps://b.example,1000\nhttps://a.example,1000\nhttps://c.example,1000\nhttps://d.example,1000\n";
        let (one, _) = merge("", 0, "", crux);
        let rev = "origin,rank\nhttps://d.example,1000\nhttps://c.example,1000\nhttps://a.example,1000\nhttps://b.example,1000\n";
        let (two, _) = merge("", 0, "", rev);
        assert_eq!(one, two, "the input order does not matter");
        // A name in both lists goes first within the step.
        let (both, _) = merge("", 0, "1000,c.example\n", crux);
        assert_eq!(both[0], "c.example");
        // The same rank in one list twice is merged, not doubled.
        let (dup, s) = merge("", 0, "", "origin,rank\nhttps://a.example,1000\nhttp://a.example,5000\nhttps://a.example:8443,1000\n");
        assert_eq!(dup, ["a.example"]);
        assert_eq!((s.merged, s.in_both), (2, 0));
    }

    #[test]
    fn merge_counts_every_refusal() {
        let umbrella = "1,*.googleapis.com\n2,\"ssl-images-amazon.com,m.media-amazon.com\"\n3,https://www.apple.com\n4,wpad\n5,10.1.2.3\n6,4.3.2.1.in-addr.arpa\n7,nas.local\n8,sigproxy.qq.opendns.com\nx,bad.example\n9\n10,ok.example\n";
        let crux = "origin,rank\nhttps://ok2.example,notanumber\nftp://x.example,1000\nhttps://ok2.example,5000\n";
        let (names, s) = merge("", 0, umbrella, crux);
        assert_eq!(names, ["ok.example", "ok2.example"]);
        assert_eq!(s.wildcard, 1);
        // The quoted line, the URL in the Umbrella list, the ftp origin.
        assert_eq!(s.invalid, 3);
        assert_eq!((s.no_dot, s.ip_address, s.special, s.service), (1, 1, 2, 1));
        // "x,bad.example", "9", the rank that is no number.
        assert_eq!(s.bad_lines, 3);
    }

    #[test]
    fn max_cuts_after_the_order_and_the_list_has_places_in_order() {
        let umbrella = "1,a.example\n2,b.example\n3,c.example\n";
        let mut m = Merge::new();
        m.umbrella(umbrella.as_bytes()).unwrap();
        let (names, s) = m.finish(Some(2));
        assert_eq!(names, ["a.example", "b.example"]);
        assert_eq!((s.names, s.written), (3, 2));
        assert_eq!(to_list(&names), "1,a.example\n2,b.example\n");
    }

    #[test]
    fn report_has_counts_only() {
        let (_, s) = merge("1,example.com\n", 1, "1,secret-name.example\n", "");
        let r = s.report();
        assert!(!r.contains("secret"), "{r}");
        assert!(r.contains("  skrivna: 1\n"), "{r}");
    }
}
