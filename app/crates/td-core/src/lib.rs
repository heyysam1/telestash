//! Tele Stash core library.

pub mod activity;
pub mod crypto;
pub mod devices;
pub mod error;
pub mod index;
pub mod parts;
pub mod queue;
pub mod recovery;
pub mod telegram;
pub mod versions;

pub use error::{Error, Result};
