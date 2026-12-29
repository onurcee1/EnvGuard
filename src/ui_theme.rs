use eframe::egui::{self, Color32, CornerRadius, Margin, Stroke, ThemePreference, Visuals};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    En,
    Tr,
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub panel: Color32,
    pub card: Color32,
    pub card_selected: Color32,
    pub border: Color32,
    pub border_accent: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_subtle: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_text: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub info: Color32,
    pub info_soft: Color32,
    pub code_bg: Color32,
}

impl Palette {
    pub fn from_dark_mode(dark: bool) -> Self {
        if dark {
            Self {
                bg: Color32::from_rgb(13, 17, 23),
                panel: Color32::from_rgb(19, 24, 32),
                card: Color32::from_rgb(24, 30, 40),
                card_selected: Color32::from_rgb(18, 41, 36),
                border: Color32::from_rgba_unmultiplied(255, 255, 255, 20),
                border_accent: Color32::from_rgba_unmultiplied(16, 185, 129, 132),
                text: Color32::from_rgb(238, 242, 247),
                text_muted: Color32::from_rgb(152, 163, 179),
                text_subtle: Color32::from_rgb(104, 116, 134),
                accent: Color32::from_rgb(16, 185, 129),
                accent_soft: Color32::from_rgba_unmultiplied(16, 185, 129, 34),
                accent_text: Color32::from_rgb(74, 222, 157),
                warn: Color32::from_rgb(245, 158, 11),
                warn_soft: Color32::from_rgba_unmultiplied(245, 158, 11, 34),
                danger: Color32::from_rgb(239, 68, 68),
                danger_soft: Color32::from_rgba_unmultiplied(239, 68, 68, 34),
                info: Color32::from_rgb(96, 165, 250),
                info_soft: Color32::from_rgba_unmultiplied(59, 130, 246, 30),
                code_bg: Color32::from_rgb(10, 13, 18),
            }
        } else {
            Self {
                bg: Color32::from_rgb(244, 247, 251),
                panel: Color32::from_rgb(255, 255, 255),
                card: Color32::from_rgb(255, 255, 255),
                card_selected: Color32::from_rgb(236, 253, 245),
                border: Color32::from_rgba_unmultiplied(15, 23, 42, 22),
                border_accent: Color32::from_rgba_unmultiplied(5, 150, 105, 120),
                text: Color32::from_rgb(17, 24, 39),
                text_muted: Color32::from_rgb(82, 94, 112),
                text_subtle: Color32::from_rgb(138, 150, 166),
                accent: Color32::from_rgb(5, 150, 105),
                accent_soft: Color32::from_rgba_unmultiplied(5, 150, 105, 24),
                accent_text: Color32::from_rgb(4, 120, 87),
                warn: Color32::from_rgb(217, 119, 6),
                warn_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 24),
                danger: Color32::from_rgb(220, 38, 38),
                danger_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 22),
                info: Color32::from_rgb(37, 99, 235),
                info_soft: Color32::from_rgba_unmultiplied(59, 130, 246, 22),
                code_bg: Color32::from_rgb(241, 244, 249),
            }
        }
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) -> Palette {
    let pref = match mode {
        ThemeMode::System => ThemePreference::System,
        ThemeMode::Light => ThemePreference::Light,
        ThemeMode::Dark => ThemePreference::Dark,
    };
    ctx.set_theme(pref);

    let dark = match mode {
        ThemeMode::System => ctx.style().visuals.dark_mode,
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
    };

    let pal = Palette::from_dark_mode(dark);
    let mut visuals = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.panel_fill = pal.bg;
    visuals.window_fill = pal.panel;
    visuals.extreme_bg_color = pal.code_bg;
    visuals.override_text_color = Some(pal.text);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.bg_fill = pal.card;
    visuals.widgets.inactive.weak_bg_fill = pal.card;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = pal.accent_soft;
    visuals.widgets.hovered.weak_bg_fill = pal.accent_soft;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.border_accent);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = pal.accent_soft;
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    visuals.selection.bg_fill = pal.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, pal.accent);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.item_spacing = egui::vec2(7.0, 6.0);
    style.spacing.window_margin = Margin::same(10);
    ctx.set_style(style);

    pal
}
