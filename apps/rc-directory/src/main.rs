//! `rc-directory [--listen ADDR] [--db PATH] [--trust-proxy]` (plan §5). Put a TLS proxy in front (docs/plan/M2-directory.md).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: rc-directory [--listen 127.0.0.1:8080] [--db rc-directory.sqlite3] [--trust-proxy]";

fn main() -> ExitCode {
    let mut listen: SocketAddr = ([127, 0, 0, 1], 8080).into();
    let mut db = PathBuf::from("rc-directory.sqlite3");
    let mut trust_proxy = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == "--trust-proxy" {
            trust_proxy = true;
            continue;
        }
        let v = it.next();
        match (a.as_str(), v.as_deref().map(str::parse::<SocketAddr>)) {
            ("--listen", Some(Ok(v))) => listen = v,
            ("--db", Some(_)) => db = v.unwrap_or_default().into(),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }
    let dir = match rc_directory::Directory::open(&db) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rc-directory: {}: {e}", db.display());
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("rc-directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async {
        let l = match tokio::net::TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("rc-directory: bind {listen}: {e}");
                return ExitCode::FAILURE;
            }
        };
        eprintln!(
            "rc-directory listening on http://{}",
            l.local_addr().unwrap_or(listen)
        );
        tokio::select! {
            () = rc_directory::serve(l, dir, trust_proxy) => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        ExitCode::SUCCESS
    })
}
