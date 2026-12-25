#![no_main]
//! Windows service ⇄ agent and admin ⇄ service pipe framing (rc-platform ipc.rs), both directions.
use libfuzzer_sys::fuzz_target;
use rc_platform::ipc::{self, FromAgent, ToAgent, from_agent};
use std::sync::OnceLock;
use std::time::Instant;

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    rt().block_on(async {
        // service side: what an agent (or whoever owns the pipe) sends
        let mut r = data;
        while let Ok(Some(m)) = ipc::recv::<_, FromAgent>(&mut r, ipc::MAX_MSG).await {
            match m.msg {
                Some(from_agent::Msg::Packet(p)) => {
                    if let Some(e) = ipc::packet_from_wire(p.clone()) {
                        assert_eq!(ipc::packet_to_wire(&e), p);
                    }
                }
                Some(from_agent::Msg::Error(e)) => drop(ipc::error_from_wire(&e)),
                Some(from_agent::Msg::Cursor(c)) => drop(rc_proto::cursor_to_core(&c, None)),
                Some(from_agent::Msg::Displays(d)) => d
                    .displays
                    .iter()
                    .for_each(|d| drop(rc_proto::display_to_core(d))),
                _ => {}
            }
        }
        // agent side
        let mut r = data;
        while let Ok(Some(m)) = ipc::recv::<_, ToAgent>(&mut r, ipc::MAX_MSG).await {
            if let Some(ipc::to_agent::Msg::Sessions(s)) = m.msg {
                for s in &s.sessions {
                    if let Some(i) = ipc::session_from_wire(s, Instant::now()) {
                        assert!(i.label.chars().count() <= rc_proto::limits::LABEL_CHARS);
                    }
                }
            }
        }
        // service side of the admin pipe
        let mut r = data;
        while let Ok(Some(_)) = ipc::recv_admin(&mut r).await {}
    });
});
