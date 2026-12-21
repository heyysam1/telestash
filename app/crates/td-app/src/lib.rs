//! Tele Stash app library: engine, Telegram adapter and
//! install/remove-drive logic. The binary in `main.rs` is the
//! Slint UI on top of this.

pub mod diag;
pub mod engine;
pub mod install;
pub mod mount_backend;
pub mod singleton;
pub mod telegram;
pub mod update;
