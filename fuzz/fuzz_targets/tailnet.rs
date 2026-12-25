#![no_main]
//! Tailscale LocalAPI answers: the HTTP envelope, `/status` and `/whois` JSON.
use libfuzzer_sys::fuzz_target;
use rc_core::TailnetState;
use std::net::IpAddr;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let _ = rc_tailnet::body(rest.to_vec(), 1 << 10);
    if let Ok(s) = rc_tailnet::parse_status(rest)
        && s.state == TailnetState::Running
    {
        assert!(s.self_ips.iter().all(|ip| rc_tailnet::is_tailnet_ip(*ip)));
        for p in &s.peers {
            assert!(!p.ips.is_empty() && p.ips.iter().all(|ip| rc_tailnet::is_tailnet_ip(*ip)));
            assert!(!p.name.chars().any(char::is_control));
        }
    }
    let ip: IpAddr = if sel & 1 == 0 {
        [100, 64, 0, sel].into()
    } else {
        "fd7a:115c:a1e0::1".parse().unwrap()
    };
    if let Ok(id) = rc_tailnet::parse_whois(rest, ip) {
        assert!(!id.login_name.is_empty() && !id.node_name.is_empty());
        assert!(!id.login_name.chars().any(char::is_control));
    }
});
