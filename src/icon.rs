use eframe::egui;

/// Procedurally renders EnvGuard's crisp shield-and-key rounded icon (RGBA8)
/// matching ClipDeck's design language with zero bundled image assets.
pub fn build_rgba(size: usize) -> Vec<u8> {
    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let u = (x as f32 + 0.5) / size as f32;
            let v = (y as f32 + 0.5) / size as f32;
            let idx = (y * size + x) * 4;

            let dx = (u - 0.5).abs() - 0.30;
            let dy = (v - 0.5).abs() - 0.30;
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 0.16;
            if dist > 0.012 {
                continue;
            }
            let alpha = (1.0 - ((dist + 0.012) / 0.024).clamp(0.0, 1.0)) * 255.0;
            let mut r = 15.0_f32;
            let mut g = 23.0_f32 + (1.0 - v) * 18.0;
            let mut b = 34.0_f32 + (1.0 - u) * 20.0;

            if dist > -0.045 && dist <= -0.01 {
                r += 16.0;
                g += 62.0;
                b += 46.0;
            }

            // Shield silhouette centered around (0.5, 0.5)
            let sx = (u - 0.5).abs();
            let in_shield = if (0.20..=0.54).contains(&v) {
                sx <= 0.24
            } else if v > 0.54 && v <= 0.82 {
                let t = (v - 0.54) / 0.28;
                sx <= 0.24 * (1.0 - t * 0.92)
            } else {
                false
            };

            let in_inner_shield = if (0.26..=0.53).contains(&v) {
                sx <= 0.175
            } else if v > 0.53 && v <= 0.74 {
                let t = (v - 0.53) / 0.21;
                sx <= 0.175 * (1.0 - t * 0.92)
            } else {
                false
            };

            if in_shield {
                r = 16.0;
                g = 198.0;
                b = 142.0;
            }
            if in_inner_shield {
                r = 15.0;
                g = 34.0;
                b = 34.0;
            }

            // Keyhole dot + stem inside shield
            let dist_dot = (u - 0.5).hypot(v - 0.45);
            let in_stem = sx <= 0.032 && (0.47..=0.62).contains(&v);
            if dist_dot <= 0.068 || in_stem {
                r = 134.0;
                g = 239.0;
                b = 172.0;
            }

            rgba[idx] = r.clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = alpha.clamp(0.0, 255.0) as u8;
        }
    }
    rgba
}

pub fn app_icon_data() -> egui::IconData {
    egui::IconData {
        rgba: build_rgba(64),
        width: 64,
        height: 64,
    }
}
