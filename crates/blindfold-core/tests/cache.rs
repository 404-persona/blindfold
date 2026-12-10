use blindfold_core::{Cache, CachedAnswer, DnssecStatus, Freshness, Layer, MAX_STALE_SECS, OS_TTL_STALE};

fn ans(layer: Layer, stored: u64, ttl: u32) -> CachedAnswer {
    CachedAnswer {
        a: vec![[192, 0, 2, 7]],
        aaaa: vec![[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]],
        layer,
        dnssec: DnssecStatus::Unsigned,
        stored_unix: stored,
        ttl,
        negative: false,
        nxdomain: false,
        cname_a: Vec::new(),
        cname_aaaa: Vec::new(),
    }
}

#[test]
fn fresh_entry_returns_remaining_ttl() {
    let mut c = Cache::new(8);
    c.put("example.se", ans(Layer::Layer2, 1000, 300));
    let (a, f, ttl) = c.get("example.se", 1100).unwrap();
    assert_eq!(f, Freshness::Fresh);
    assert_eq!(ttl, 200);
    assert_eq!(a.a, vec![[192, 0, 2, 7]]);
    // A clock that went backwards counts as age 0.
    let (_, f, ttl) = c.get("example.se", 900).unwrap();
    assert_eq!((f, ttl), (Freshness::Fresh, 300));
}

#[test]
fn layer1_and_2_entries_are_served_stale_with_30s() {
    for layer in [Layer::Layer1, Layer::Layer2] {
        let mut c = Cache::new(8);
        c.put("example.se", ans(layer, 1000, 300));
        let (_, f, ttl) = c.get("example.se", 1300).unwrap();
        assert_eq!((f, ttl), (Freshness::Stale, OS_TTL_STALE));
        assert_eq!(OS_TTL_STALE, 30);
        // Up to six hours past the TTL.
        let (_, f, ttl) = c.get("example.se", 1300 + MAX_STALE_SECS - 1).unwrap();
        assert_eq!((f, ttl), (Freshness::Stale, 30));
    }
}

#[test]
fn stale_entries_older_than_six_hours_past_ttl_are_dropped() {
    assert_eq!(MAX_STALE_SECS, 6 * 3600);
    for layer in [Layer::Layer1, Layer::Layer2] {
        let mut c = Cache::new(8);
        c.put("example.se", ans(layer, 1000, 300));
        assert!(c.get("example.se", 1300 + MAX_STALE_SECS).is_none());
        assert!(c.is_empty());
    }
}

#[test]
fn remove_and_remove_layer() {
    let mut c = Cache::new(8);
    c.put("a.example.se", ans(Layer::Layer2, 1000, 300));
    c.put("b.example.se", ans(Layer::Layer2, 1000, 300));
    c.put("c.example.se", ans(Layer::Layer3, 1000, 300));
    c.remove("A.example.se.");
    assert!(c.get("a.example.se", 1001).is_none());
    c.remove_layer(Layer::Layer2);
    assert!(c.get("b.example.se", 1001).is_none());
    assert!(c.get("c.example.se", 1001).is_some());
    assert_eq!(c.len(), 1);
}

#[test]
fn negative_layer3_entries_expire_and_keep_their_flags() {
    let mut c = Cache::new(8);
    let mut n = ans(Layer::Layer3, 1000, 30);
    (n.a, n.aaaa, n.negative, n.nxdomain) = (vec![], vec![], true, true);
    c.put("nx.example.se", n);
    let (got, f, ttl) = c.get("nx.example.se", 1010).unwrap();
    assert!(got.negative && got.nxdomain);
    assert_eq!((f, ttl), (Freshness::Fresh, 20));
    assert!(c.get("nx.example.se", 1030).is_none());
}

#[test]
fn layer3_entries_are_never_served_stale() {
    let mut c = Cache::new(8);
    c.put("example.se", ans(Layer::Layer3, 1000, 300));
    assert!(c.get("example.se", 1299).is_some());
    assert!(c.get("example.se", 1300).is_none());
}

#[test]
fn evicts_oldest_beyond_max_entries() {
    let mut c = Cache::new(2);
    c.put("a.se", ans(Layer::Layer2, 1, 300));
    c.put("b.se", ans(Layer::Layer2, 2, 300));
    c.put("c.se", ans(Layer::Layer2, 3, 300));
    assert!(c.get("a.se", 10).is_none());
    assert!(c.get("b.se", 10).is_some());
    assert!(c.get("c.se", 10).is_some());
    // Re-putting b makes it the newest, so d evicts c.
    c.put("b.se", ans(Layer::Layer2, 4, 300));
    c.put("d.se", ans(Layer::Layer2, 5, 300));
    assert!(c.get("c.se", 10).is_none());
    assert!(c.get("b.se", 10).is_some());
    assert!(c.get("d.se", 10).is_some());
    assert_eq!(c.len(), 2);
    let mut z = Cache::new(0);
    z.put("a.se", ans(Layer::Layer2, 1, 300));
    assert!(z.get("a.se", 2).is_none());
}

#[test]
fn debug_output_has_no_names_or_addresses() {
    let mut c = Cache::new(8);
    c.put("secret-name.example.se", ans(Layer::Layer2, 1000, 300));
    let a = ans(Layer::Layer2, 1000, 300);
    let d = format!("{c:?} {a:?}");
    assert!(!d.contains("secret"));
    assert!(!d.contains("example"));
    assert!(!d.contains("192"));
    assert!(!d.contains("[0, 0"));
    assert!(!d.contains("32, 1"));
}

#[test]
fn keys_are_normalized() {
    let mut c = Cache::new(8);
    c.put("WWW.Example.SE.", ans(Layer::Layer2, 1000, 300));
    assert!(c.get("www.example.se", 1001).is_some());
    c.put("www.example.se", ans(Layer::Layer2, 1000, 300));
    assert_eq!(c.len(), 1);
    // Invalid names are never cached.
    c.put("exämple.se", ans(Layer::Layer2, 1000, 300));
    assert!(c.get("exämple.se", 1001).is_none());
    assert_eq!(c.len(), 1);
}
