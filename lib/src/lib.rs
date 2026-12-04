#![no_std]

#[cfg(feature = "std")]
extern crate std;

pub mod bpf;
pub mod names;

#[cfg(feature = "std")]
pub mod ipc;
