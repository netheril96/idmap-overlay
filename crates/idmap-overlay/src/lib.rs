#![deny(unsafe_code)]

pub mod backend;
pub mod client;
pub mod daemon;
// `pub` only for this package's binaries and `tests/*.rs`; not a supported library API.
#[doc(hidden)]
pub mod sys;
