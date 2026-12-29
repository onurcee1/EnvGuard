use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use directories::UserDirs;
use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

pub fn load_system_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let proportional_candidates: &[&str] = &[
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
    ];
    let mono_candidates: &[&str] = &[
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ];

    if let Some(bytes) = first_existing_bytes(proportional_candidates) {
        fonts.font_data.insert(
            "system_ui".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "system_ui".to_owned());
    }

    if let Some(bytes) = first_existing_bytes(mono_candidates) {
        fonts.font_data.insert(
            "system_mono".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "system_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

fn first_existing_bytes(paths: &[&str]) -> Option<Vec<u8>> {
    for p in paths {
        if let Ok(bytes) = fs::read(p) {
            return Some(bytes);
        }
    }
    None
}

pub fn downloads_dir() -> Option<PathBuf> {
    let user = UserDirs::new()?;
    user.download_dir()
        .map(PathBuf::from)
        .or_else(|| Some(user.home_dir().to_path_buf()))
}

pub fn quick_roots() -> Vec<(String, PathBuf)> {
    let Some(user) = UserDirs::new() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(d) = user.download_dir() {
        out.push(("Downloads".to_string(), d.to_path_buf()));
    }
    if let Some(d) = user.desktop_dir() {
        out.push(("Desktop".to_string(), d.to_path_buf()));
    }
    if let Some(d) = user.document_dir() {
        out.push(("Documents".to_string(), d.to_path_buf()));
    }
    let home = user.home_dir().to_path_buf();
    for sub in ["Projects", "dev", "source", "code"] {
        let cand = home.join(sub);
        if cand.is_dir() {
            out.push((sub.to_string(), cand));
        }
    }
    out.push(("Home".to_string(), home));
    out
}

pub fn find_latest_vault_in_downloads() -> Option<PathBuf> {
    let dir = downloads_dir()?;
    let mut matches: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|x| x.to_str())
                .map(|s| s.eq_ignore_ascii_case("envguard"))
                .unwrap_or(false)
        })
        .collect();
    matches.sort();
    matches.pop()
}

pub fn default_vault_save_path() -> PathBuf {
    let name = format!(
        "envguard-backup-{}.envguard",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    );
    downloads_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(name)
}

#[cfg(target_os = "windows")]
pub fn pick_folder() -> Option<PathBuf> {
    rfd::FileDialog::new().pick_folder()
}

#[cfg(not(target_os = "windows"))]
pub fn pick_folder() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "windows")]
pub fn pick_vault_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("EnvGuard Vault", &["envguard"])
        .pick_file()
}

#[cfg(not(target_os = "windows"))]
pub fn pick_vault_file() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "windows")]
pub fn pick_vault_save_path() -> Option<PathBuf> {
    let name = format!(
        "envguard-backup-{}.envguard",
        chrono::Utc::now().format("%Y%m%d-%H%M%S")
    );
    rfd::FileDialog::new()
        .set_file_name(&name)
        .add_filter("EnvGuard Vault", &["envguard"])
        .save_file()
}

#[cfg(not(target_os = "windows"))]
pub fn pick_vault_save_path() -> Option<PathBuf> {
    None
}
