mod app;
mod profiles;
mod app_types;
mod config;
mod db;
mod guarded_ip;
mod hardware;
mod http;
mod platform;
mod network_rules;
mod source_ip;
mod radar_client;
mod runner;
mod types;
mod util;
mod views;
mod ads;
mod speedtest;

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/fixtures/esp-speed.rs"]
mod esp_speed;

use std::process;

fn main() {
    if let Err(error) = app::entry() {
        eprintln!("error: {error}");
        process::exit(1);
    }
}
