#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use eframe::egui;
use envguard::icon;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("EnvGuard — Local .env Auditor & Encrypted Vault")
            .with_inner_size([1060.0, 690.0])
            .with_min_inner_size([760.0, 500.0])
            .with_icon(icon::app_icon_data()),
        ..Default::default()
    };

    eframe::run_native(
        "EnvGuard",
        options,
        Box::new(|cc| Ok(Box::new(app::EnvGuardApp::new(cc)))),
    )
}
