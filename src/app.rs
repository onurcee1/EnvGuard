use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};

use envguard::platform;
use envguard::scanner::{self, EnvFileReport, GitState, RiskLevel};
use envguard::secrets;
use envguard::ui_theme::{self, Language, Palette, ThemeMode};
use envguard::vault::{self, VaultPayload};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterTab {
    All,
    Risky,
    Secrets,
    Drift,
    Templates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Audit,
    Vault,
}

pub struct EnvGuardApp {
    theme: ThemeMode,
    lang: Language,
    active_view: ActiveView,
    filter: FilterTab,
    search: String,
    scan_root_input: String,
    last_scan_root: Option<PathBuf>,
    max_depth: usize,
    reports: Vec<EnvFileReport>,
    selected_path: Option<PathBuf>,
    selected_for_vault: HashSet<PathBuf>,
    reveal_path: Option<PathBuf>,
    scan_rx: Option<Receiver<Vec<EnvFileReport>>>,
    scanning: bool,
    status_toast: Option<(String, Instant)>,
    // Vault state
    backup_password: String,
    backup_password_confirm: String,
    restore_vault_input: String,
    restore_password: String,
    restore_target_input: String,
    restore_overwrite: bool,
    inspected_vault: Option<VaultPayload>,
}

impl EnvGuardApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        platform::load_system_fonts(&cc.egui_ctx);
        ui_theme::apply_theme(&cc.egui_ctx, ThemeMode::System);

        let default_root = platform::quick_roots()
            .into_iter()
            .next()
            .map(|(_, p)| p)
            .unwrap_or_else(|| PathBuf::from("."));
        let default_vault = platform::find_latest_vault_in_downloads()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let default_restore_dir = platform::downloads_dir()
            .map(|p| p.join("EnvGuard-Restored").to_string_lossy().into_owned())
            .unwrap_or_else(|| "EnvGuard-Restored".to_string());

        let mut app = Self {
            theme: ThemeMode::System,
            lang: Language::En,
            active_view: ActiveView::Audit,
            filter: FilterTab::All,
            search: String::new(),
            scan_root_input: default_root.to_string_lossy().into_owned(),
            last_scan_root: None,
            max_depth: 5,
            reports: Vec::new(),
            selected_path: None,
            selected_for_vault: HashSet::new(),
            reveal_path: None,
            scan_rx: None,
            scanning: false,
            status_toast: None,
            backup_password: String::new(),
            backup_password_confirm: String::new(),
            restore_vault_input: default_vault,
            restore_password: String::new(),
            restore_target_input: default_restore_dir,
            restore_overwrite: false,
            inspected_vault: None,
        };
        app.start_scan(default_root);
        app
    }

    fn tr(&self, en: &'static str, tr_text: &'static str) -> &'static str {
        match self.lang {
            Language::En => en,
            Language::Tr => tr_text,
        }
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some((msg.into(), Instant::now()));
    }

    fn start_scan(&mut self, root: PathBuf) {
        if !root.is_dir() {
            let msg = self.tr("Folder does not exist.", "Klasör bulunamadı.");
            self.toast(msg);
            return;
        }
        let max_depth = self.max_depth;
        self.scan_root_input = root.to_string_lossy().into_owned();
        self.last_scan_root = Some(root.clone());
        self.scanning = true;
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        thread::spawn(move || {
            let found = scanner::scan_directory(&root, max_depth);
            let _ = tx.send(found);
        });
    }

    fn poll_scan(&mut self) {
        let Some(ref rx) = self.scan_rx else {
            return;
        };
        if let Ok(found) = rx.try_recv() {
            let count = found.len();
            self.selected_for_vault.clear();
            for r in &found {
                if !r.is_template {
                    self.selected_for_vault.insert(r.path.clone());
                }
            }
            let keep = self
                .selected_path
                .as_ref()
                .filter(|p| found.iter().any(|r| &r.path == *p))
                .cloned();
            self.selected_path = keep.or_else(|| found.first().map(|r| r.path.clone()));
            self.reports = found;
            self.scanning = false;
            self.scan_rx = None;
            let msg = match self.lang {
                Language::En => format!("Found {count} .env file(s)."),
                Language::Tr => format!("{count} adet .env dosyası bulundu."),
            };
            self.toast(msg);
        }
    }

    fn filtered_reports(&self) -> Vec<&EnvFileReport> {
        let q = self.search.trim().to_lowercase();
        self.reports
            .iter()
            .filter(|r| match self.filter {
                FilterTab::All => true,
                FilterTab::Risky => matches!(r.risk, RiskLevel::Critical | RiskLevel::High),
                FilterTab::Secrets => r.secret_count > 0,
                FilterTab::Drift => {
                    !r.is_template
                        && (!r.missing_in_example.is_empty() || !r.missing_in_env.is_empty())
                }
                FilterTab::Templates => r.is_template,
            })
            .filter(|r| {
                if q.is_empty() {
                    return true;
                }
                r.project_name.to_lowercase().contains(&q)
                    || r.file_name.to_lowercase().contains(&q)
                    || r.path.to_string_lossy().to_lowercase().contains(&q)
                    || r.entries.iter().any(|e| e.key.to_lowercase().contains(&q))
            })
            .collect()
    }

    fn risk_colors(risk: RiskLevel, pal: &Palette) -> (Color32, Color32) {
        match risk {
            RiskLevel::Critical => (pal.danger_soft, pal.danger),
            RiskLevel::High => (pal.warn_soft, pal.warn),
            RiskLevel::Medium => (pal.info_soft, pal.info),
            RiskLevel::Low | RiskLevel::Safe => (pal.accent_soft, pal.accent_text),
        }
    }

    fn render_top_bar(&mut self, ctx: &egui::Context, pal: &Palette) {
        let mut scan_now: Option<PathBuf> = None;

        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(pal.panel)
                    .inner_margin(Margin::symmetric(16, 12))
                    .stroke(Stroke::new(1.0_f32, pal.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    egui::Frame::new()
                        .fill(pal.accent_soft)
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(7, 3))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("EG")
                                    .size(12.0)
                                    .strong()
                                    .color(pal.accent_text),
                            );
                        });
                    ui.label(
                        RichText::new("EnvGuard")
                            .size(16.5)
                            .strong()
                            .color(pal.text),
                    );

                    let badge = if self.scanning {
                        self.tr("SCANNING…", "TARANIYOR…")
                    } else {
                        self.tr("OFFLINE", "ÇEVRİMDIŞI")
                    };
                    egui::Frame::new()
                        .fill(if self.scanning {
                            pal.warn_soft
                        } else {
                            pal.accent_soft
                        })
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.label(RichText::new(badge).size(9.5).strong().color(
                                if self.scanning {
                                    pal.warn
                                } else {
                                    pal.accent_text
                                },
                            ));
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let lang_lbl = match self.lang {
                            Language::En => "TR",
                            Language::Tr => "EN",
                        };
                        if ui.button(lang_lbl).clicked() {
                            self.lang = match self.lang {
                                Language::En => Language::Tr,
                                Language::Tr => Language::En,
                            };
                        }

                        let theme_lbl = match self.theme {
                            ThemeMode::System => self.tr("System", "Sistem"),
                            ThemeMode::Light => self.tr("Light", "Açık"),
                            ThemeMode::Dark => self.tr("Dark", "Koyu"),
                        };
                        if ui.button(theme_lbl).clicked() {
                            self.theme = match self.theme {
                                ThemeMode::System => ThemeMode::Light,
                                ThemeMode::Light => ThemeMode::Dark,
                                ThemeMode::Dark => ThemeMode::System,
                            };
                        }

                        let vault_lbl = if self.active_view == ActiveView::Vault {
                            self.tr("Back to Audit", "Denetime Dön")
                        } else {
                            self.tr("Encrypted Vault", "Şifreli Kasa")
                        };
                        let vault_btn = egui::Button::new(RichText::new(vault_lbl).strong().color(
                            if self.active_view == ActiveView::Vault {
                                Color32::WHITE
                            } else {
                                pal.accent_text
                            },
                        ))
                        .fill(if self.active_view == ActiveView::Vault {
                            pal.accent
                        } else {
                            pal.accent_soft
                        })
                        .corner_radius(CornerRadius::same(8));
                        if ui.add(vault_btn).clicked() {
                            self.active_view = match self.active_view {
                                ActiveView::Audit => ActiveView::Vault,
                                ActiveView::Vault => ActiveView::Audit,
                            };
                        }
                    });
                });

                if self.active_view == ActiveView::Audit {
                    ui.add_space(9.0);
                    ui.horizontal(|ui| {
                        let hint = self.tr(
                            "Folder to scan for .env files…",
                            ".env dosyaları için taranacak klasör…",
                        );
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.scan_root_input)
                                .hint_text(hint)
                                .desired_width((ui.available_width() - 190.0).max(160.0))
                                .margin(Margin::symmetric(10, 6)),
                        );
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if cfg!(target_os = "windows")
                            && ui.button(self.tr("Browse…", "Seç…")).clicked()
                        {
                            if let Some(dir) = platform::pick_folder() {
                                scan_now = Some(dir);
                            }
                        }
                        let scan_lbl = self.tr("Scan", "Tara");
                        let scan_btn = egui::Button::new(
                            RichText::new(scan_lbl).strong().color(Color32::WHITE),
                        )
                        .fill(pal.accent)
                        .corner_radius(CornerRadius::same(8));
                        if ui.add_enabled(!self.scanning, scan_btn).clicked() || enter {
                            scan_now = Some(PathBuf::from(self.scan_root_input.trim()));
                        }
                    });

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(self.tr("Quick:", "Hızlı:"))
                                .size(11.0)
                                .color(pal.text_subtle),
                        );
                        for (label, path) in platform::quick_roots() {
                            let chip = egui::Button::new(
                                RichText::new(label).size(11.0).color(pal.text_muted),
                            )
                            .fill(pal.card)
                            .stroke(Stroke::new(1.0_f32, pal.border))
                            .corner_radius(CornerRadius::same(12));
                            if ui.add(chip).clicked() {
                                scan_now = Some(path);
                            }
                        }
                    });
                }
            });

        if let Some(dir) = scan_now {
            self.start_scan(dir);
        }
    }

    fn render_kpi_strip(&mut self, ctx: &egui::Context, pal: &Palette) {
        let total = self.reports.len();
        let risky = self
            .reports
            .iter()
            .filter(|r| matches!(r.risk, RiskLevel::Critical | RiskLevel::High))
            .count();
        let secrets_n: usize = self.reports.iter().map(|r| r.secret_count).sum();
        let drift_n = self
            .reports
            .iter()
            .filter(|r| {
                !r.is_template && (!r.missing_in_example.is_empty() || !r.missing_in_env.is_empty())
            })
            .count();

        egui::TopBottomPanel::top("kpi_strip")
            .frame(
                egui::Frame::new()
                    .fill(pal.bg)
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let kpis = [
                        (
                            self.tr(".env Files", ".env Dosyası"),
                            total.to_string(),
                            pal.text,
                            pal.card,
                        ),
                        (
                            self.tr("Git Exposure", "Git Riski"),
                            risky.to_string(),
                            if risky > 0 {
                                pal.danger
                            } else {
                                pal.accent_text
                            },
                            if risky > 0 { pal.danger_soft } else { pal.card },
                        ),
                        (
                            self.tr("Secrets Found", "Algılanan Sır"),
                            secrets_n.to_string(),
                            if secrets_n > 0 {
                                pal.warn
                            } else {
                                pal.accent_text
                            },
                            if secrets_n > 0 {
                                pal.warn_soft
                            } else {
                                pal.card
                            },
                        ),
                        (
                            self.tr("Example Drift", "Şablon Farkı"),
                            drift_n.to_string(),
                            if drift_n > 0 {
                                pal.info
                            } else {
                                pal.text_muted
                            },
                            if drift_n > 0 { pal.info_soft } else { pal.card },
                        ),
                    ];
                    for (lbl, val, fg, bg) in kpis {
                        egui::Frame::new()
                            .fill(bg)
                            .corner_radius(CornerRadius::same(10))
                            .stroke(Stroke::new(1.0_f32, pal.border))
                            .inner_margin(Margin::symmetric(12, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(val).size(15.0).strong().color(fg));
                                    ui.label(RichText::new(lbl).size(11.0).color(pal.text_muted));
                                });
                            });
                    }
                });

                ui.add_space(7.0);
                ui.horizontal_wrapped(|ui| {
                    let tabs = [
                        (FilterTab::All, self.tr("All", "Tümü")),
                        (FilterTab::Risky, self.tr("Risky", "Riskli")),
                        (FilterTab::Secrets, self.tr("Secrets", "Sırlar")),
                        (FilterTab::Drift, self.tr("Drift", "Fark")),
                        (FilterTab::Templates, self.tr("Templates", "Şablon")),
                    ];
                    for (tab, label) in tabs {
                        let sel = self.filter == tab;
                        let btn = egui::Button::new(
                            RichText::new(label).size(11.5).strong().color(if sel {
                                pal.accent_text
                            } else {
                                pal.text_muted
                            }),
                        )
                        .fill(if sel { pal.accent_soft } else { pal.card })
                        .stroke(Stroke::new(
                            1.0_f32,
                            if sel { pal.border_accent } else { pal.border },
                        ))
                        .corner_radius(CornerRadius::same(14));
                        if ui.add(btn).clicked() {
                            self.filter = tab;
                        }
                    }

                    let search_hint = self.tr("Filter project or key…", "Proje veya anahtar ara…");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text(search_hint)
                            .desired_width(210.0)
                            .margin(Margin::symmetric(9, 4)),
                    );
                });
            });
    }

    fn render_audit_list(&mut self, ctx: &egui::Context, pal: &Palette) {
        let items: Vec<EnvFileReport> = self.filtered_reports().into_iter().cloned().collect();
        let mut clicked: Option<PathBuf> = None;

        egui::SidePanel::left("env_list")
            .resizable(true)
            .default_width(340.0)
            .min_width(250.0)
            .max_width(500.0)
            .frame(
                egui::Frame::new()
                    .fill(pal.bg)
                    .inner_margin(Margin::same(11))
                    .stroke(Stroke::new(1.0_f32, pal.border)),
            )
            .show(ctx, |ui| {
                if items.is_empty() {
                    ui.add_space(48.0);
                    ui.vertical_centered(|ui| {
                        let msg = if self.scanning {
                            self.tr("Scanning directories…", "Klasörler taranıyor…")
                        } else {
                            self.tr(
                                "No matching .env files found.",
                                "Eşleşen .env dosyası bulunamadı.",
                            )
                        };
                        ui.label(RichText::new(msg).color(pal.text_muted));
                    });
                    return;
                }

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for report in &items {
                            let is_sel = self.selected_path.as_ref() == Some(&report.path);
                            let mut checked = self.selected_for_vault.contains(&report.path);
                            let frame = egui::Frame::new()
                                .fill(if is_sel { pal.card_selected } else { pal.card })
                                .corner_radius(CornerRadius::same(11))
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if is_sel {
                                        pal.border_accent
                                    } else {
                                        pal.border
                                    },
                                ))
                                .inner_margin(Margin::symmetric(10, 8));

                            let resp = frame
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        if ui.checkbox(&mut checked, "").changed() {
                                            if checked {
                                                self.selected_for_vault.insert(report.path.clone());
                                            } else {
                                                self.selected_for_vault.remove(&report.path);
                                            }
                                        }
                                        let (rbg, rfg) = Self::risk_colors(report.risk, pal);
                                        egui::Frame::new()
                                            .fill(rbg)
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(Margin::symmetric(6, 1))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(report.risk.label())
                                                        .size(9.0)
                                                        .strong()
                                                        .color(rfg),
                                                );
                                            });
                                        ui.label(
                                            RichText::new(report.git_state.label())
                                                .size(9.5)
                                                .color(pal.text_subtle),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{} keys",
                                                        report.entries.len()
                                                    ))
                                                    .size(10.0)
                                                    .color(pal.text_subtle),
                                                );
                                            },
                                        );
                                    });
                                    ui.add_space(3.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {}",
                                            report.project_name, report.file_name
                                        ))
                                        .size(12.5)
                                        .strong()
                                        .color(pal.text),
                                    );
                                    if report.secret_count > 0 {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} secret(s) detected",
                                                report.secret_count
                                            ))
                                            .size(10.5)
                                            .color(pal.warn),
                                        );
                                    }
                                })
                                .response
                                .interact(egui::Sense::click());

                            if resp.clicked() {
                                clicked = Some(report.path.clone());
                            }
                            ui.add_space(6.0);
                        }
                    });
            });

        if let Some(p) = clicked {
            self.selected_path = Some(p);
        }
    }

    fn render_audit_detail(&mut self, ctx: &egui::Context, pal: &Palette) {
        let mut do_fix_gi: Option<EnvFileReport> = None;
        let mut do_gen_example: Option<PathBuf> = None;
        let mut do_toggle_reveal: Option<PathBuf> = None;

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
            .show(ctx, |ui| {
                let selected = self
                    .selected_path
                    .as_ref()
                    .and_then(|p| self.reports.iter().find(|r| &r.path == p))
                    .cloned();

                let Some(report) = selected else {
                    ui.add_space(80.0);
                    ui.vertical_centered(|ui| {
                        let msg = self.tr(
                            "Select an .env file on the left to audit keys, fix .gitignore, or generate .env.example.",
                            "Anahtarları incelemek, .gitignore düzeltmek veya .env.example üretmek için soldan bir dosya seç.",
                        );
                        ui.label(RichText::new(msg).color(pal.text_muted));
                    });
                    return;
                };

                let is_revealed = self.reveal_path.as_ref() == Some(&report.path);

                ui.label(
                    RichText::new(format!("{} / {}", report.project_name, report.file_name))
                        .size(17.0)
                        .strong()
                        .color(pal.text),
                );
                ui.label(
                    RichText::new(report.path.display().to_string())
                        .size(11.0)
                        .color(pal.text_subtle),
                );
                ui.add_space(10.0);

                // Action toolbar
                ui.horizontal_wrapped(|ui| {
                    if matches!(report.git_state, GitState::Unignored | GitState::Tracked) {
                        let fix_btn = egui::Button::new(
                            RichText::new(self.tr("Fix .gitignore", ".gitignore Düzelt"))
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(pal.danger)
                        .corner_radius(CornerRadius::same(8));
                        if ui.add(fix_btn).clicked() {
                            do_fix_gi = Some(report.clone());
                        }
                    }

                    if !report.is_template
                        && ui
                            .button(self.tr("Generate .env.example", ".env.example Üret"))
                            .clicked()
                    {
                        do_gen_example = Some(report.path.clone());
                    }

                    let rev_lbl = if is_revealed {
                        self.tr("Mask Values", "Değerleri Gizle")
                    } else {
                        self.tr("Reveal Values", "Değerleri Göster")
                    };
                    if ui.button(rev_lbl).clicked() {
                        do_toggle_reveal = Some(report.path.clone());
                    }

                    let copy_lbl = self.tr("Copy Masked Report", "Maskeli Rapor Kopyala");
                    if ui.button(copy_lbl).clicked() {
                        let mut lines = vec![format!(
                            "{} [{}] ({})",
                            report.path.display(),
                            report.risk.label(),
                            report.git_state.label()
                        )];
                        for e in &report.entries {
                            let tag = e.secret_kind.map(|k| k.label()).unwrap_or("CONFIG");
                            lines.push(format!("  {} = {} [{}]", e.key, secrets::mask_value(&e.value), tag));
                        }
                        ui.ctx().copy_text(lines.join("\n"));
                        self.toast(self.tr("Masked report copied.", "Maskeli rapor kopyalandı."));
                    }
                });

                // Tracked warning banner
                if report.git_state == GitState::Tracked {
                    ui.add_space(10.0);
                    egui::Frame::new()
                        .fill(pal.danger_soft)
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0_f32, pal.danger))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(self.tr(
                                    "CRITICAL: This file is tracked in Git! Run `git rm --cached` and rotate exposed keys.",
                                    "KRİTİK: Bu dosya Git tarafından izleniyor! `git rm --cached` çalıştır ve sızan anahtarları yenile.",
                                ))
                                .size(11.5)
                                .strong()
                                .color(pal.danger),
                            );
                        });
                }

                // Drift summary banner
                if !report.is_template
                    && report.has_example
                    && (!report.missing_in_example.is_empty() || !report.missing_in_env.is_empty())
                {
                    ui.add_space(8.0);
                    egui::Frame::new()
                        .fill(pal.info_soft)
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0_f32, pal.info))
                        .inner_margin(Margin::symmetric(12, 7))
                        .show(ui, |ui| {
                            if !report.missing_in_example.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "{}: {}",
                                        self.tr("Missing in .env.example", ".env.example içinde eksik"),
                                        report.missing_in_example.join(", ")
                                    ))
                                    .size(11.0)
                                    .color(pal.info),
                                );
                            }
                            if !report.missing_in_env.is_empty() {
                                ui.label(
                                    RichText::new(format!(
                                        "{}: {}",
                                        self.tr("Missing in .env", ".env içinde eksik"),
                                        report.missing_in_env.join(", ")
                                    ))
                                    .size(11.0)
                                    .color(pal.warn),
                                );
                            }
                        });
                }

                ui.add_space(10.0);
                // Key/value table
                egui::Frame::new()
                    .fill(pal.code_bg)
                    .corner_radius(CornerRadius::same(12))
                    .stroke(Stroke::new(1.0_f32, pal.border))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if report.entries.is_empty() {
                                    ui.label(
                                        RichText::new(self.tr("No KEY=VALUE entries.", "KEY=VALUE satırı yok."))
                                            .color(pal.text_muted),
                                    );
                                    return;
                                }
                                egui::Grid::new("env_kv_grid")
                                    .num_columns(3)
                                    .striped(true)
                                    .spacing([14.0, 7.0])
                                    .show(ui, |ui| {
                                        for entry in &report.entries {
                                            ui.label(
                                                RichText::new(&entry.key)
                                                    .monospace()
                                                    .size(12.0)
                                                    .strong()
                                                    .color(pal.text),
                                            );
                                            let shown_val = if is_revealed || entry.secret_kind.is_none() {
                                                entry.value.clone()
                                            } else {
                                                secrets::mask_value(&entry.value)
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(shown_val)
                                                        .monospace()
                                                        .size(12.0)
                                                        .color(if entry.secret_kind.is_some() && !is_revealed {
                                                            pal.warn
                                                        } else {
                                                            pal.text_muted
                                                        }),
                                                )
                                                .selectable(true)
                                                .wrap(),
                                            );
                                            if let Some(kind) = entry.secret_kind {
                                                egui::Frame::new()
                                                    .fill(pal.danger_soft)
                                                    .corner_radius(CornerRadius::same(6))
                                                    .inner_margin(Margin::symmetric(6, 1))
                                                    .show(ui, |ui| {
                                                        ui.label(
                                                            RichText::new(kind.label())
                                                                .size(9.5)
                                                                .strong()
                                                                .color(pal.danger),
                                                        );
                                                    });
                                            } else {
                                                ui.label("");
                                            }
                                            ui.end_row();
                                        }
                                    });
                            });
                    });
            });

        if let Some(report) = do_fix_gi {
            match scanner::fix_gitignore(&report) {
                Ok(path) => {
                    self.toast(format!("Updated {}", path.display()));
                    if let Some(root) = self.last_scan_root.clone() {
                        self.start_scan(root);
                    }
                }
                Err(e) => self.toast(format!("Error: {e}")),
            }
        }
        if let Some(env_path) = do_gen_example {
            match scanner::generate_env_example(&env_path) {
                Ok(dest) => {
                    self.toast(format!(
                        "Generated {}",
                        dest.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(".env.example")
                    ));
                    if let Some(root) = self.last_scan_root.clone() {
                        self.start_scan(root);
                    }
                }
                Err(e) => self.toast(format!("Error: {e}")),
            }
        }
        if let Some(path) = do_toggle_reveal {
            if self.reveal_path.as_ref() == Some(&path) {
                self.reveal_path = None;
            } else {
                self.reveal_path = Some(path);
            }
        }
    }

    fn render_vault_view(&mut self, ctx: &egui::Context, pal: &Palette) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.bg).inner_margin(Margin::same(20)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(self.tr(
                                "AES-256-GCM + Argon2id Encrypted Vault",
                                "AES-256-GCM + Argon2id Şifreli Kasa",
                            ))
                            .size(19.0)
                            .strong(),
                        );
                        ui.label(
                            RichText::new(self.tr(
                                "Back up your .env files into one authenticated .envguard file. Wrong password or 1-bit tampering is rejected.",
                                ".env dosyalarını tek bir doğrulanmış .envguard dosyasında şifrele. Yanlış şifre veya 1 bit bozulma reddedilir.",
                            ))
                            .size(12.0)
                            .color(pal.text_muted),
                        );
                        ui.add_space(14.0);

                        // CREATE BACKUP CARD
                        egui::Frame::new()
                            .fill(pal.card)
                            .corner_radius(CornerRadius::same(12))
                            .stroke(Stroke::new(1.0_f32, pal.border))
                            .inner_margin(Margin::same(16))
                            .show(ui, |ui| {
                                let selected_reports: Vec<EnvFileReport> = self
                                    .reports
                                    .iter()
                                    .filter(|r| self.selected_for_vault.contains(&r.path))
                                    .cloned()
                                    .collect();
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({} {})",
                                        self.tr("Create Backup", "Yedek Oluştur"),
                                        selected_reports.len(),
                                        self.tr("selected", "seçili")
                                    ))
                                    .size(14.5)
                                    .strong(),
                                );
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    ui.label(self.tr("Password (min 8 chars):", "Şifre (en az 8 karakter):"));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.backup_password)
                                            .password(true)
                                            .desired_width(220.0),
                                    );
                                });
                                ui.horizontal(|ui| {
                                    ui.label(self.tr("Confirm password:", "Şifre tekrar:"));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.backup_password_confirm)
                                            .password(true)
                                            .desired_width(220.0),
                                    );
                                });
                                ui.add_space(8.0);
                                let btn_lbl = self.tr(
                                    "Encrypt & Save .envguard Backup",
                                    "Şifrele ve .envguard Kaydet",
                                );
                                let btn = egui::Button::new(RichText::new(btn_lbl).strong().color(Color32::WHITE))
                                    .fill(pal.accent)
                                    .corner_radius(CornerRadius::same(8));
                                if ui.add(btn).clicked() {
                                    if self.backup_password != self.backup_password_confirm {
                                        let msg = self.tr("Passwords do not match.", "Şifreler eşleşmiyor.");
                                        self.toast(msg);
                                    } else {
                                        let dest = if cfg!(target_os = "windows") {
                                            platform::pick_vault_save_path()
                                                .unwrap_or_else(platform::default_vault_save_path)
                                        } else {
                                            platform::default_vault_save_path()
                                        };
                                        match vault::backup_to_vault(
                                            &selected_reports,
                                            self.last_scan_root.as_deref(),
                                            &self.backup_password,
                                            &dest,
                                        ) {
                                            Ok(summary) => {
                                                self.restore_vault_input =
                                                    summary.path.to_string_lossy().into_owned();
                                                self.backup_password.clear();
                                                self.backup_password_confirm.clear();
                                                self.toast(format!(
                                                    "Encrypted {} files → {} ({} B)",
                                                    summary.item_count,
                                                    summary
                                                        .path
                                                        .file_name()
                                                        .and_then(|n| n.to_str())
                                                        .unwrap_or("backup.envguard"),
                                                    summary.byte_size
                                                ));
                                            }
                                            Err(e) => self.toast(e),
                                        }
                                    }
                                }
                            });

                        ui.add_space(14.0);

                        // INSPECT / RESTORE CARD
                        egui::Frame::new()
                            .fill(pal.card)
                            .corner_radius(CornerRadius::same(12))
                            .stroke(Stroke::new(1.0_f32, pal.border))
                            .inner_margin(Margin::same(16))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(self.tr(
                                        "Inspect & Restore Vault",
                                        "Kasayı İncele & Geri Yükle",
                                    ))
                                    .size(14.5)
                                    .strong(),
                                );
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    ui.label(self.tr("Vault file:", "Kasa dosyası:"));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.restore_vault_input)
                                            .desired_width(360.0),
                                    );
                                    if cfg!(target_os = "windows")
                                        && ui.button(self.tr("Browse…", "Seç…")).clicked()
                                    {
                                        if let Some(p) = platform::pick_vault_file() {
                                            self.restore_vault_input = p.to_string_lossy().into_owned();
                                        }
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.label(self.tr("Password:", "Şifre:"));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.restore_password)
                                            .password(true)
                                            .desired_width(220.0),
                                    );
                                });
                                ui.horizontal(|ui| {
                                    ui.label(self.tr("Restore to folder:", "Hedef klasör:"));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.restore_target_input)
                                            .desired_width(360.0),
                                    );
                                    if cfg!(target_os = "windows")
                                        && ui.button(self.tr("Browse…", "Seç…")).clicked()
                                    {
                                        if let Some(d) = platform::pick_folder() {
                                            self.restore_target_input = d.to_string_lossy().into_owned();
                                        }
                                    }
                                });
                                let ov_lbl = self.tr(
                                    "Overwrite existing .env files",
                                    "Var olan .env dosyalarının üzerine yaz",
                                );
                                ui.checkbox(&mut self.restore_overwrite, ov_lbl);
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if ui.button(self.tr("Unlock & Preview", "Aç & Önizle")).clicked() {
                                        let vpath = Path::new(self.restore_vault_input.trim());
                                        match vault::decrypt_vault(vpath, &self.restore_password) {
                                            Ok(payload) => {
                                                self.toast(format!(
                                                    "Unlocked {} item(s).",
                                                    payload.item_count
                                                ));
                                                self.inspected_vault = Some(payload);
                                            }
                                            Err(e) => self.toast(e),
                                        }
                                    }
                                    if ui.button(self.tr("Restore Files", "Dosyaları Geri Yükle")).clicked() {
                                        let vpath = Path::new(self.restore_vault_input.trim());
                                        let tdir = Path::new(self.restore_target_input.trim());
                                        match vault::restore_vault(
                                            vpath,
                                            &self.restore_password,
                                            tdir,
                                            self.restore_overwrite,
                                        ) {
                                            Ok((restored, skipped)) => {
                                                self.toast(format!(
                                                    "Restored {restored} file(s) ({skipped} skipped)."
                                                ));
                                            }
                                            Err(e) => self.toast(e),
                                        }
                                    }
                                });

                                if let Some(ref payload) = self.inspected_vault {
                                    ui.add_space(10.0);
                                    egui::Frame::new()
                                        .fill(pal.code_bg)
                                        .corner_radius(CornerRadius::same(10))
                                        .stroke(Stroke::new(1.0_f32, pal.border))
                                        .inner_margin(Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "Backup created {} · {} file(s)",
                                                    payload.created_at.format("%Y-%m-%d %H:%M UTC"),
                                                    payload.item_count
                                                ))
                                                .size(11.0)
                                                .color(pal.accent_text),
                                            );
                                            for item in &payload.items {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "• {} ({} keys)",
                                                        item.rel_path, item.key_count
                                                    ))
                                                    .monospace()
                                                    .size(11.5),
                                                );
                                            }
                                        });
                                }
                            });
                    });
            });
    }

    fn render_footer(&mut self, ctx: &egui::Context, pal: &Palette) {
        egui::TopBottomPanel::bottom("footer")
            .frame(
                egui::Frame::new()
                    .fill(pal.panel)
                    .inner_margin(Margin::symmetric(16, 7))
                    .stroke(Stroke::new(1.0_f32, pal.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let info = self.tr(
                        "100% offline · AES-256-GCM + Argon2id · zero telemetry",
                        "%100 çevrimdışı · AES-256-GCM + Argon2id · telemetri yok",
                    );
                    ui.label(RichText::new(info).size(11.0).color(pal.text_muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some((ref msg, ts)) = self.status_toast {
                            if ts.elapsed() < Duration::from_secs(5) {
                                ui.label(
                                    RichText::new(msg)
                                        .size(11.5)
                                        .strong()
                                        .color(pal.accent_text),
                                );
                            }
                        }
                    });
                });
            });
    }
}

impl eframe::App for EnvGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        let pal = ui_theme::apply_theme(ctx, self.theme);
        self.render_top_bar(ctx, &pal);
        self.render_footer(ctx, &pal);

        match self.active_view {
            ActiveView::Audit => {
                self.render_kpi_strip(ctx, &pal);
                self.render_audit_list(ctx, &pal);
                self.render_audit_detail(ctx, &pal);
            }
            ActiveView::Vault => {
                self.render_vault_view(ctx, &pal);
            }
        }

        if self.scanning {
            ctx.request_repaint_after(Duration::from_millis(80));
        } else {
            ctx.request_repaint_after(Duration::from_millis(400));
        }
    }
}
