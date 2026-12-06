use ctf_core::theme::{
    FULL_LOGO_WIDTH, Palette, Rgb, SOLVE_STOPS, brand_name_for_palette, gradient_n_stops,
    hex_to_rgb, lookup_palette,
};
use ratatui::style::{Color, Modifier, Style};

pub const ALL_PALETTE_NAMES: [&str; 10] = [
    "exodia",
    "cyberpunk",
    "matrix",
    "amber",
    "nord",
    "dracula",
    "tokyo",
    "synthwave",
    "monokai",
    "crimson",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    NoColor,
    Ansi16,
    Ansi256,
    TrueColor,
}

impl From<ctf_core::theme::ColorDepth> for ColorDepth {
    fn from(value: ctf_core::theme::ColorDepth) -> Self {
        match value {
            ctf_core::theme::ColorDepth::None => Self::NoColor,
            ctf_core::theme::ColorDepth::Ansi16 => Self::Ansi16,
            ctf_core::theme::ColorDepth::Ansi256 => Self::Ansi256,
            ctf_core::theme::ColorDepth::TrueColor => Self::TrueColor,
        }
    }
}

impl ColorDepth {
    pub fn detect() -> Self {
        if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            return Self::NoColor;
        }
        if let Ok(ct) = std::env::var("COLORTERM") {
            let low = ct.to_ascii_lowercase();
            if low.contains("truecolor") || low.contains("24bit") {
                return Self::TrueColor;
            }
        }
        if let Ok(term) = std::env::var("TERM") {
            let low = term.to_ascii_lowercase();
            if low == "dumb" {
                return Self::NoColor;
            }
            if low.contains("256color")
                || low.contains("kitty")
                || low.contains("wezterm")
                || low.contains("alacritty")
                || low.contains("ghostty")
            {
                return Self::Ansi256;
            }
        }
        Self::TrueColor
    }
}

fn sq_dist(a: Rgb, b: Rgb) -> u32 {
    let dr = i32::from(a.r) - i32::from(b.r);
    let dg = i32::from(a.g) - i32::from(b.g);
    let db = i32::from(a.b) - i32::from(b.b);
    u32::try_from(dr * dr + dg * dg + db * db).unwrap_or(u32::MAX)
}

fn cube_index(channel: u8) -> u8 {
    let levels: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let mut best_idx = 0u8;
    let mut best_diff = u16::MAX;
    for (idx, level) in levels.iter().enumerate() {
        let diff = channel.abs_diff(*level);
        if u16::from(diff) < best_diff {
            best_diff = u16::from(diff);
            best_idx = u8::try_from(idx).unwrap_or(0);
        }
    }
    best_idx
}

fn cube_value(idx: u8) -> u8 {
    match idx {
        0 => 0,
        1 => 95,
        2 => 135,
        3 => 175,
        4 => 215,
        _ => 255,
    }
}

fn rgb_to_ansi256(rgb: Rgb) -> u8 {
    let ri = cube_index(rgb.r);
    let gi = cube_index(rgb.g);
    let bi = cube_index(rgb.b);
    let cube_rgb = Rgb {
        r: cube_value(ri),
        g: cube_value(gi),
        b: cube_value(bi),
    };
    let cube_code = 16u8
        .saturating_add(36u8.saturating_mul(ri))
        .saturating_add(6u8.saturating_mul(gi))
        .saturating_add(bi);
    let cube_dist = sq_dist(rgb, cube_rgb);

    let avg = (u16::from(rgb.r) + u16::from(rgb.g) + u16::from(rgb.b)) / 3;
    let gray_step = if avg < 8 {
        0u8
    } else if avg > 238 {
        23u8
    } else {
        u8::try_from(((avg - 8) + 5) / 10).unwrap_or(23).min(23)
    };
    let gray_val = 8u8.saturating_add(10u8.saturating_mul(gray_step));
    let gray_rgb = Rgb {
        r: gray_val,
        g: gray_val,
        b: gray_val,
    };
    let gray_dist = sq_dist(rgb, gray_rgb);

    if gray_dist < cube_dist {
        232u8.saturating_add(gray_step)
    } else {
        cube_code
    }
}

fn rgb_to_ansi16(rgb: Rgb) -> Color {
    let palette: [(Color, Rgb); 16] = [
        (Color::Black, Rgb { r: 0, g: 0, b: 0 }),
        (Color::Red, Rgb { r: 170, g: 0, b: 0 }),
        (Color::Green, Rgb { r: 0, g: 170, b: 0 }),
        (Color::Yellow, Rgb { r: 170, g: 85, b: 0 }),
        (Color::Blue, Rgb { r: 0, g: 0, b: 170 }),
        (Color::Magenta, Rgb { r: 170, g: 0, b: 170 }),
        (Color::Cyan, Rgb { r: 0, g: 170, b: 170 }),
        (Color::Gray, Rgb { r: 170, g: 170, b: 170 }),
        (Color::DarkGray, Rgb { r: 85, g: 85, b: 85 }),
        (Color::LightRed, Rgb { r: 255, g: 85, b: 85 }),
        (Color::LightGreen, Rgb { r: 85, g: 255, b: 85 }),
        (Color::LightYellow, Rgb { r: 255, g: 255, b: 85 }),
        (Color::LightBlue, Rgb { r: 85, g: 85, b: 255 }),
        (Color::LightMagenta, Rgb { r: 255, g: 85, b: 255 }),
        (Color::LightCyan, Rgb { r: 85, g: 255, b: 255 }),
        (Color::White, Rgb { r: 255, g: 255, b: 255 }),
    ];
    let mut best_color = Color::White;
    let mut best_dist = u32::MAX;
    for (color, sample) in palette {
        let d = sq_dist(rgb, sample);
        if d < best_dist {
            best_dist = d;
            best_color = color;
        }
    }
    best_color
}

pub fn rgb_to_color(rgb: Rgb, depth: ColorDepth) -> Color {
    match depth {
        ColorDepth::NoColor => Color::Reset,
        ColorDepth::Ansi16 => rgb_to_ansi16(rgb),
        ColorDepth::Ansi256 => Color::Indexed(rgb_to_ansi256(rgb)),
        ColorDepth::TrueColor => Color::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

#[derive(Debug, Clone)]
pub struct TuiTheme {
    pub palette_name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub brand_name: String,
    pub depth: ColorDepth,
    pub bg: Color,
    pub surface: Color,
    pub border: Color,
    pub text: Color,
    pub muted: Color,
    pub faint: Color,
    pub accent: Color,
    pub accent_hi: Color,
    pub accent_deep: Color,
    pub success: Color,
    pub warning: Color,
    pub error: Color,
    pub firstblood: Color,
    pub selected_fg: Color,
    pub selected_bg: Color,
    pub category_web: Color,
    pub category_crypto: Color,
    pub category_pwn: Color,
    pub category_rev: Color,
    pub category_forensics: Color,
    pub category_misc: Color,
    pub solve_ramp: Vec<Color>,
    pub utility_ramp: Vec<Color>,
    pub risk_ramp: Vec<Color>,
    pub operation_ramp_rgbs: Vec<(Rgb, Rgb)>,
    pub logo_stops: [Rgb; 3],
    pub logo_gradient: Vec<Color>,
    pub rail_colors: [Vec<Vec<Color>>; 3],
}

impl TuiTheme {
    pub fn from_palette(palette: &'static Palette, depth: ColorDepth) -> Self {
        let to_color = |hex: &str| rgb_to_color(hex_to_rgb(hex), depth);
        let error_rgb = hex_to_rgb(palette.error);
        let firstblood_rgb = hex_to_rgb(palette.firstblood);

        let utility_stops = palette.utility_stops();
        let risk_stops = [error_rgb, firstblood_rgb];

        let solve_ramp = gradient_n_stops(&SOLVE_STOPS, 101)
            .into_iter()
            .map(|c| rgb_to_color(c, depth))
            .collect();
        let utility_ramp = gradient_n_stops(&utility_stops, 101)
            .into_iter()
            .map(|c| rgb_to_color(c, depth))
            .collect();
        let risk_ramp = gradient_n_stops(&risk_stops, 101)
            .into_iter()
            .map(|c| rgb_to_color(c, depth))
            .collect();

        let operation_ramp_rgbs = palette.operation_ramps().to_vec();
        let logo_stops = palette.logo_stops();
        let logo_gradient = gradient_n_stops(&logo_stops, FULL_LOGO_WIDTH.max(2))
            .into_iter()
            .map(|c| rgb_to_color(c, depth))
            .collect();
        let build_rail = |cells_per_stage: usize| -> Vec<Vec<Color>> {
            operation_ramp_rgbs
                .iter()
                .map(|(start, end)| {
                    let stops = [*start, *end];
                    let ramp = gradient_n_stops(&stops, cells_per_stage.max(2));
                    (0..cells_per_stage)
                        .map(|cell| {
                            let rgb = ramp
                                .get(cell.min(ramp.len().saturating_sub(1)))
                                .copied()
                                .unwrap_or(*start);
                            rgb_to_color(rgb, depth)
                        })
                        .collect()
                })
                .collect()
        };
        let rail_colors = [build_rail(1), build_rail(2), build_rail(3)];

        Self {
            palette_name: palette.name,
            display_name: palette.display_name,
            description: palette.description,
            brand_name: brand_name_for_palette(palette),
            depth,
            bg: to_color(palette.bg),
            surface: to_color(palette.surface),
            border: to_color(palette.border),
            text: to_color(palette.text),
            muted: to_color(palette.muted),
            faint: to_color(palette.faint),
            accent: to_color(palette.accent),
            accent_hi: to_color(palette.accent_hi),
            accent_deep: to_color(palette.accent_deep),
            success: to_color(palette.success),
            warning: to_color(palette.warning),
            error: to_color(palette.error),
            firstblood: to_color(palette.firstblood),
            selected_fg: to_color(palette.selected_fg),
            selected_bg: to_color(palette.selected_bg),
            category_web: to_color(palette.category_web),
            category_crypto: to_color(palette.category_crypto),
            category_pwn: to_color(palette.category_pwn),
            category_rev: to_color(palette.category_rev),
            category_forensics: to_color(palette.category_forensics),
            category_misc: to_color(palette.category_misc),
            solve_ramp,
            utility_ramp,
            risk_ramp,
            operation_ramp_rgbs,
            logo_stops,
            logo_gradient,
            rail_colors,
        }
    }

    pub fn from_name(name: &str, depth: ColorDepth) -> Self {
        Self::from_palette(lookup_palette(name), depth)
    }

    pub fn color_from_rgb(&self, rgb: Rgb) -> Color {
        rgb_to_color(rgb, self.depth)
    }

    pub fn category_color(&self, canonical_category: &str) -> Color {
        match canonical_category.trim().to_ascii_lowercase().as_str() {
            "web" => self.category_web,
            "crypto" | "cryptography" => self.category_crypto,
            "pwn" | "pwnable" | "binary" | "exploitation" => self.category_pwn,
            "rev" | "reverse" | "reversing" => self.category_rev,
            "forensics" | "dfir" | "stego" => self.category_forensics,
            "ai" | "blockchain" | "hardware" => self.accent_hi,
            "osint" => self.warning,
            _ => self.category_misc,
        }
    }

    pub fn ramp_color(ramp: &[Color], pct: u8) -> Color {
        if ramp.is_empty() {
            return Color::Reset;
        }
        let idx = usize::from(pct.min(100)).min(ramp.len().saturating_sub(1));
        ramp.get(idx).copied().unwrap_or(Color::Reset)
    }

    pub fn base_style(&self) -> Style {
        if self.depth == ColorDepth::NoColor {
            Style::default()
        } else {
            Style::default().fg(self.text).bg(self.bg)
        }
    }

    pub fn surface_style(&self) -> Style {
        if self.depth == ColorDepth::NoColor {
            Style::default()
        } else {
            Style::default().fg(self.text).bg(self.surface)
        }
    }

    pub fn border_style(&self) -> Style {
        Style::default().fg(self.border)
    }

    pub fn active_border_style(&self) -> Style {
        Style::default().fg(self.accent)
    }

    pub fn text_style(&self) -> Style {
        Style::default().fg(self.text)
    }

    pub fn muted_style(&self) -> Style {
        Style::default().fg(self.muted)
    }

    pub fn faint_style(&self) -> Style {
        Style::default().fg(self.faint)
    }

    pub fn accent_style(&self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    pub fn accent_hi_style(&self) -> Style {
        Style::default()
            .fg(self.accent_hi)
            .add_modifier(Modifier::BOLD)
    }

    pub fn category_badge_style(&self, canonical_category: &str) -> Style {
        Style::default()
            .fg(self.category_color(canonical_category))
            .add_modifier(Modifier::BOLD)
    }

    pub fn selected_style(&self) -> Style {
        if self.depth == ColorDepth::NoColor {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.selected_fg)
                .bg(self.selected_bg)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn success_style(&self) -> Style {
        Style::default().fg(self.success)
    }

    pub fn warning_style(&self) -> Style {
        Style::default().fg(self.warning)
    }

    pub fn error_style(&self) -> Style {
        Style::default()
            .fg(self.error)
            .add_modifier(Modifier::BOLD)
    }

    pub fn firstblood_style(&self) -> Style {
        Style::default()
            .fg(self.firstblood)
            .add_modifier(Modifier::BOLD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ten_palettes_build_101_step_ramps_across_all_depths() {
        for name in ALL_PALETTE_NAMES {
            for depth in [
                ColorDepth::NoColor,
                ColorDepth::Ansi16,
                ColorDepth::Ansi256,
                ColorDepth::TrueColor,
            ] {
                let theme = TuiTheme::from_name(name, depth);
                assert_eq!(theme.palette_name, name);
                assert_eq!(theme.solve_ramp.len(), 101);
                assert_eq!(theme.utility_ramp.len(), 101);
                assert_eq!(theme.risk_ramp.len(), 101);
                assert_eq!(theme.operation_ramp_rgbs.len(), 8);
                assert_eq!(theme.logo_gradient.len(), FULL_LOGO_WIDTH);
                assert_eq!(theme.rail_colors.first().map(Vec::len), Some(8));
                assert_eq!(theme.rail_colors.get(1).map(Vec::len), Some(8));
                assert_eq!(theme.rail_colors.get(2).map(Vec::len), Some(8));
                assert!(theme.error_style().add_modifier.contains(Modifier::BOLD));
                if depth == ColorDepth::NoColor {
                    assert_eq!(theme.accent, Color::Reset);
                    assert_eq!(TuiTheme::ramp_color(&theme.solve_ramp, 50), Color::Reset);
                } else {
                    assert_ne!(theme.accent, Color::Reset);
                }
            }
        }
    }
}
