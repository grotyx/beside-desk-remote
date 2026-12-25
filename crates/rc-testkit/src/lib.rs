//! Fakes for tests and UI development (plan §4.4). Owner: W2 (conformance.rs: Q1). Dev-dependency only.

pub mod conformance;
mod fakes;
mod mem;
mod synthetic;

pub use fakes::*;
pub use mem::*;
pub use synthetic::*;
