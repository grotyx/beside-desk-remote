//! Domain types, cross-crate traits and UI <-> logic handles (plan §4.1). No I/O, no OS code.

mod audit;
mod cursor;
pub mod diagnostics;
pub mod directory;
mod error;
mod host;
mod ids;
mod input;
mod media;
mod net;
mod perm;
mod pins;
mod platform;
mod reach;
mod tailnet;
mod time;
mod transfer;
mod unattended;
mod viewer;

pub use audit::*;
pub use cursor::*;
pub use error::*;
pub use host::*;
pub use ids::*;
pub use input::*;
pub use media::*;
pub use net::*;
pub use perm::*;
pub use pins::*;
pub use platform::*;
pub use reach::*;
pub use tailnet::*;
pub use time::*;
pub use transfer::*;
pub use unattended::*;
pub use viewer::*;
