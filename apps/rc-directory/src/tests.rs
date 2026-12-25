use super::*;
use ed25519_dalek::{Signer, SigningKey};

const NOW: u64 = 1_800_000_000;
const RELAY: &str = "https://relay.example";

fn dir() -> (tempfile::TempDir, Arc<Directory>) {
    let t = tempfile::tempdir().unwrap();
    let d = Directory::open(&t.path().join("dir.sqlite3")).unwrap();
    (t, d)
}

fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}

fn body(key: &SigningKey, relay: &str, ts: u64) -> Vec<u8> {
    let id = DeviceId(key.verifying_key().to_bytes());
    let sig = key.sign(&register_message(&id, relay, ts)).to_bytes();
    serde_json::to_vec(&RegisterRequest {
        device_id: to_hex(&id.0),
        relay_url: relay.into(),
        ts,
        sig: to_hex(&sig),
    })
    .unwrap()
}

fn short_of(r: &Reply) -> u32 {
    assert_eq!(r.0, 200, "{}", r.1);
    serde_json::from_str::<RegisterResponse>(&r.1)
        .unwrap()
        .short_id
}

#[test]
fn register_is_stable_and_lookup_finds_it() {
    let (_t, d) = dir();
    let k = SigningKey::from_bytes(&[1; 32]);
    let s = short_of(&d.register(ip(1), &body(&k, RELAY, NOW), NOW));
    assert!(ShortId::new(s).is_some());
    // re-register (heartbeat) keeps the id and updates the relay
    let s2 = short_of(&d.register(ip(1), &body(&k, "https://r2", NOW + 60), NOW + 60));
    assert_eq!(s, s2);
    let r = d.lookup(ip(2), &s.to_string(), NOW + 60);
    assert_eq!(r.0, 200);
    let l: LookupResponse = serde_json::from_str(&r.1).unwrap();
    assert_eq!(l.device_id, to_hex(&k.verifying_key().to_bytes()));
    assert_eq!(l.relay_url, "https://r2");
    // another device gets another id
    let k2 = SigningKey::from_bytes(&[2; 32]);
    assert_ne!(short_of(&d.register(ip(1), &body(&k2, RELAY, NOW), NOW)), s);
}

#[test]
fn bad_signature_stale_ts_and_bad_input_are_refused() {
    let (_t, d) = dir();
    let k = SigningKey::from_bytes(&[1; 32]);
    // signature over a different relay_url
    let mut req: RegisterRequest = serde_json::from_slice(&body(&k, RELAY, NOW)).unwrap();
    req.relay_url = "https://evil.example".into();
    let r = d.register(ip(1), &serde_json::to_vec(&req).unwrap(), NOW);
    assert_eq!(r, err(401, "bad_signature"));
    // signed by another key
    let mut req: RegisterRequest = serde_json::from_slice(&body(&k, RELAY, NOW)).unwrap();
    req.device_id = to_hex(&SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes());
    let r = d.register(ip(1), &serde_json::to_vec(&req).unwrap(), NOW);
    assert_eq!(r, err(401, "bad_signature"));
    // ts outside ±120 s, both directions; the edge is accepted
    assert_eq!(
        d.register(ip(1), &body(&k, RELAY, NOW - 121), NOW),
        err(401, "stale_ts")
    );
    assert_eq!(
        d.register(ip(1), &body(&k, RELAY, NOW + 121), NOW),
        err(401, "stale_ts")
    );
    assert_eq!(d.register(ip(1), &body(&k, RELAY, NOW - 120), NOW).0, 200);
    assert_eq!(d.register(ip(1), b"{", NOW), err(400, "bad_request"));
    assert_eq!(
        d.register(ip(1), &body(&k, "ftp://x", NOW), NOW),
        err(400, "bad_request")
    );
    assert_eq!(d.lookup(ip(1), "12345", NOW), err(400, "bad_request"));
}

#[test]
fn unknown_and_offline_look_the_same() {
    let (_t, d) = dir();
    let k = SigningKey::from_bytes(&[1; 32]);
    let s = short_of(&d.register(ip(1), &body(&k, RELAY, NOW), NOW)).to_string();
    let ttl = ONLINE_TTL.as_secs();
    assert_eq!(d.lookup(ip(2), &s, NOW + ttl).0, 200);
    let offline = d.lookup(ip(2), &s, NOW + ttl + 1);
    let unknown_id = if s == "100000000" {
        "100000001"
    } else {
        "100000000"
    };
    let unknown = d.lookup(ip(2), unknown_id, NOW + ttl + 1);
    assert_eq!(offline, err(404, "not_found"));
    assert_eq!(offline, unknown);
}

#[test]
fn rate_limits_per_ip_and_per_id() {
    let (_t, d) = dir();
    let k = SigningKey::from_bytes(&[1; 32]);
    let b = body(&k, RELAY, NOW);
    for _ in 0..REGISTER_PER_DEVICE {
        assert_eq!(d.register(ip(1), &b, NOW).0, 200);
    }
    // per device, even from a new IP
    assert_eq!(d.register(ip(9), &b, NOW), err(429, "rate_limited"));
    // the next minute resets
    assert_eq!(
        d.register(ip(1), &body(&k, RELAY, NOW + 60), NOW + 60).0,
        200
    );

    // per IP: junk counts too
    let (_t, d) = dir();
    for _ in 0..REGISTER_PER_IP {
        assert_eq!(d.register(ip(1), b"{", NOW).0, 400);
    }
    assert_eq!(d.register(ip(1), &b, NOW), err(429, "rate_limited"));
    assert_eq!(d.register(ip(2), &b, NOW).0, 200);

    // lookups: misses per client are capped (enumeration); no per-ShortId counter anyone could drain
    let (_t, d) = dir();
    for _ in 0..LOOKUP_MISSES_PER_IP {
        assert_eq!(d.lookup(ip(1), "123456789", NOW).0, 404);
    }
    assert_eq!(d.lookup(ip(1), "987654321", NOW), err(429, "rate_limited"));
    assert_eq!(
        d.lookup(ip(1), "987654321", NOW + 60).0,
        404,
        "budget is per minute"
    );
    for n in 0..40u8 {
        assert_eq!(
            d.lookup(ip(10 + n), "555555555", NOW).0,
            404,
            "one ID can't be locked out"
        );
    }
    // IPv6 shares a budget per /64
    let v6 = |last: u16| IpAddr::from([0x2001, 0xdb8, 0, 1, 0, 0, 0, last]);
    for n in 0..LOOKUP_MISSES_PER_IP {
        assert_eq!(d.lookup(v6(n as u16), "111111111", NOW + 60).0, 404);
    }
    assert_eq!(
        d.lookup(v6(999), "222222222", NOW + 60),
        err(429, "rate_limited")
    );
}

#[test]
fn forwarded_for_only_from_loopback_when_trusted() {
    let mut h = hyper::HeaderMap::new();
    h.insert(
        "x-forwarded-for",
        "198.51.100.1, 203.0.113.7".parse().unwrap(),
    );
    let lo: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let ext: SocketAddr = "192.0.2.5:5000".parse().unwrap();
    assert_eq!(
        client_ip(lo, &h, true),
        "203.0.113.7".parse::<IpAddr>().unwrap()
    );
    h.append("x-forwarded-for", "192.0.2.7".parse().unwrap());
    assert_eq!(
        client_ip(lo, &h, true),
        "192.0.2.7".parse::<IpAddr>().unwrap()
    );
    assert_eq!(client_ip(ext, &h, true), ext.ip());
    // SEC-NET-4: off by default, a local process cannot choose its rate-limit key
    assert_eq!(client_ip(lo, &h, false), lo.ip());
}

#[test]
fn full_key_table_evicts_furthest_from_limit_of_the_heaviest_network() {
    let mut l = Limiter::default();
    // in one network: a device at its register limit (4/4), then a flood of keys with higher
    // raw counts but further from their limit (10/100)
    for _ in 0..REGISTER_PER_DEVICE {
        assert!(l.allow(NOW, "busy".into(), REGISTER_PER_DEVICE, "A"));
    }
    for n in 0..MAX_KEYS - 1 {
        for _ in 0..10 {
            l.allow(NOW, format!("k{n}"), 100, "A");
        }
    }
    assert_eq!(l.counts.len(), MAX_KEYS);
    assert!(l.allow(NOW, "new".into(), 1, "B"), "a new key gets room");
    assert!(l.counts.len() < MAX_KEYS);
    assert!(
        !l.allow(NOW, "busy".into(), REGISTER_PER_DEVICE, "A"),
        "the at-limit key survives"
    );
}

#[test]
fn one_network_filling_the_table_cannot_lock_out_another() {
    let mut l = Limiter::default();
    let light: Vec<String> = (0..10).map(|n| format!("light{n}")).collect();
    for k in &light {
        assert!(l.allow(NOW, k.clone(), 1, "B")); // at their limit too
    }
    let mut n = 0;
    let mut fill = |l: &mut Limiter| {
        while l.counts.len() < MAX_KEYS {
            l.allow(NOW, format!("k{n}"), 1, "A"); // every key at its limit
            n += 1;
        }
    };
    fill(&mut l);
    // the heavy network is over its quota: its new keys are refused, another network's are not
    assert!(!l.allow(NOW, "a-new".into(), 30, "A"));
    for c in ["B", "C"] {
        assert!(l.allow(NOW, format!("{c}-new"), 30, c), "{c}");
        fill(&mut l);
    }
    // room was made from the heavy network only: the light one's enforced limits stay
    for k in &light {
        assert!(!l.allow(NOW, k.clone(), 1, "B"), "{k}");
    }
    assert!(
        l.allow(NOW + 60, "a-new".into(), 30, "A"),
        "next minute starts empty"
    );
}

#[test]
fn rotating_64s_share_a_miss_ceiling_per_48() {
    let (_t, d) = dir();
    let v6 = |site: u16, net: u16| IpAddr::from([0x2001, 0xdb8, site, net, 0, 0, 0, 1]);
    let nets = (LOOKUP_MISSES_PER_SITE / LOOKUP_MISSES_PER_IP) as u16;
    for net in 0..nets {
        for _ in 0..LOOKUP_MISSES_PER_IP {
            assert_eq!(d.lookup(v6(1, net), "123456789", NOW).0, 404);
        }
    }
    assert_eq!(
        d.lookup(v6(1, nets), "123456789", NOW),
        err(429, "rate_limited")
    );
    assert_eq!(d.lookup(v6(2, 0), "123456789", NOW).0, 404, "other /48s");
}

#[test]
fn one_64_cannot_lock_out_its_48() {
    let (_t, d) = dir();
    let v6 = |site: u16, net: u16| IpAddr::from([0x2001, 0xdb8, site, net, 0, 0, 0, 1]);
    // an ID that is found: no misses, so only the request budgets apply
    let k = SigningKey::from_bytes(&[1; 32]);
    let id = short_of(&d.register(ip(1), &body(&k, RELAY, NOW), NOW)).to_string();
    // one tenant hammering: only its own /64 budget is spent
    for _ in 0..3000 {
        d.lookup(v6(1, 0), &id, NOW);
    }
    assert_eq!(d.lookup(v6(1, 1), &id, NOW).0, 200);
    // the /48 backstop counts distinct /64s
    for n in 2..NETS_PER_SITE {
        assert_eq!(d.lookup(v6(1, n as u16), &id, NOW).0, 200);
    }
    assert_eq!(
        d.lookup(v6(1, NETS_PER_SITE as u16), &id, NOW),
        err(429, "rate_limited")
    );
    assert_eq!(d.lookup(v6(1, 1), &id, NOW).0, 200, "seen /64s go on");
    assert_eq!(d.lookup(v6(2, 0), &id, NOW).0, 200, "other /48s too");
}

#[test]
fn new_ids_are_capped_per_64_and_48_and_old_rows_pruned() {
    let (_t, d) = dir();
    let v6 = |net: u16| IpAddr::from([0x2001, 0xdb8, 7, net, 0, 0, 0, 1]);
    let key = |n: u16| {
        let mut b = [9u8; 32];
        b[..2].copy_from_slice(&n.to_le_bytes());
        SigningKey::from_bytes(&b)
    };
    let mut k = 0u16;
    let mut new = |net: u16| {
        k += 1;
        d.register(v6(net), &body(&key(k), RELAY, NOW), NOW)
    };
    // per /64: one tenant gets NEW_IDS_PER_NET, and that does not stop its neighbours
    for _ in 0..NEW_IDS_PER_NET {
        short_of(&new(0));
    }
    assert_eq!(new(0), err(429, "rate_limited"));
    // the loose /48 ceiling, filled by many /64s
    for net in 1..=(NEW_IDS_PER_SITE - NEW_IDS_PER_NET) as u16 {
        short_of(&new(net));
    }
    assert_eq!(new(999), err(429, "rate_limited"));
    // known devices still refresh
    short_of(&d.register(v6(999), &body(&key(1), RELAY, NOW), NOW));
    let rows = || -> i64 {
        let db = d.db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(rows(), i64::from(NEW_IDS_PER_SITE));
    // long after: the next new device's insert deletes every row not seen within PRUNE_AFTER
    let later = NOW + PRUNE_AFTER.as_secs() + 1;
    short_of(&d.register(v6(0), &body(&key(9999), RELAY, later), later));
    assert_eq!(rows(), 1);
}

#[test]
fn one_client_holds_at_most_its_share_of_connections() {
    let m = Arc::new(Mutex::new(HashMap::new()));
    let k = || Some(ip_key("2001:db8::1".parse().unwrap()));
    let held: Vec<_> = (0..MAX_CONNS_PER_PEER)
        .map(|_| PeerConn::take(&m, k()).unwrap())
        .collect();
    assert!(PeerConn::take(&m, k()).is_none(), "its share is full");
    assert!(
        PeerConn::take(&m, Some(ip_key("2001:db8::2".parse().unwrap()))).is_none(),
        "same /64"
    );
    assert!(
        PeerConn::take(&m, Some(ip_key(ip(1)))).is_some(),
        "another client"
    );
    assert!(
        PeerConn::take(&m, None).is_some(),
        "the proxy is not counted"
    );
    drop(held);
    assert!(m.lock().unwrap().is_empty());
    assert!(PeerConn::take(&m, k()).is_some());
}
