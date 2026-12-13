//! Opt-in native test entry point. Winit must run on the main thread on macOS.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
pub mod app;
pub mod backend;
mod compact;
mod onboarding_files;
pub mod pages;
pub mod state;
pub mod theme;
mod updater;
mod wallet_tools;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--run-payments") {
        app::payments_test::launch(true);
    } else if std::env::args().nth(1).as_deref() == Some("--fixture") {
        app::payments_test::exercise(true);
    }
}
