//! `modelcell` runs a local AI model server in a cell.
//!
//! The library is the confinement itself: a [`Policy`] says which files a
//! program may read, and [`prepare`] with [`Prepared::apply`] puts Landlock
//! and a seccomp filter in force on the calling thread and on everything it
//! starts. The program `modelcell` uses it to start a model server.
//!
//! It works on Linux on x86-64 only.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("modelcell works on Linux on x86-64 only");

mod confine;
mod filter;
pub mod policy;

pub use confine::{Confined, Error, Prepared, prepare};
pub use policy::{Gpu, Policy};
