#![no_std]
#![forbid(unsafe_code)]

mod config;
mod report;
mod rng;
mod runner;
mod shrink;

pub use config::{DEFAULT_SEED, PropConfig};
pub use report::{fail_exit, fail_status};
pub use rng::{PropRng, hash_label};
pub use runner::{PropFailure, PropRunner};
pub use shrink::{SeqShrinkOutcome, Shrink, shrink_seq, shrink_seq_with_simplify, shrink_value};
