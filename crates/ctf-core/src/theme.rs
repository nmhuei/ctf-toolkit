use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    pub fn to_upper_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn to_ansi_fg(self) -> String {
        format!("\x1b[38;2;{};{};{}m", self.r, self.g, self.b)
    }

    pub fn to_ansi_bg(self) -> String {
        format!("\x1b[48;2;{};{};{}m", self.r, self.g, self.b)
    }

    pub fn to_ansi256(self) -> u8 {
        const CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];

        let nearest_axis = |channel: u8| -> (u8, u8) {
            let mut best_idx = 0u8;
            let mut best_val = 0u8;
            let mut best_diff = u16::MAX;
            for (idx, &level) in CUBE_LEVELS.iter().enumerate() {
                let diff = u16::from(channel.abs_diff(level));
                if diff < best_diff {
                    best_diff = diff;
                    best_idx = idx as u8;
                    best_val = level;
                }
            }
            (best_idx, best_val)
        };

        let sq_dist = |other: Rgb| -> u32 {
            let dr = u32::from(self.r.abs_diff(other.r));
            let dg = u32::from(self.g.abs_diff(other.g));
            let db = u32::from(self.b.abs_diff(other.b));
            dr * dr + dg * dg + db * db
        };

        let (ri, rc) = nearest_axis(self.r);
        let (gi, gc) = nearest_axis(self.g);
        let (bi, bc) = nearest_axis(self.b);
        let cube_code = 16u8
            .saturating_add(ri.saturating_mul(36))
            .saturating_add(gi.saturating_mul(6))
            .saturating_add(bi);
        let cube_dist = sq_dist(Rgb::new(rc, gc, bc));

        let mut best_gray_code = 232u8;
        let mut best_gray_dist = u32::MAX;
        for step in 0u8..24 {
            let level = 8u8.saturating_add(step.saturating_mul(10));
            let dist = sq_dist(Rgb::new(level, level, level));
            if dist < best_gray_dist {
                best_gray_dist = dist;
                best_gray_code = 232u8.saturating_add(step);
            }
        }

        if best_gray_dist < cube_dist {
            best_gray_code
        } else {
            cube_code
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ColorDepth {
    None,
    Ansi16,
    Ansi256,
    #[default]
    TrueColor,
}

impl ColorDepth {
    pub fn detect(is_tty: bool, env: &BTreeMap<String, String>) -> Self {
        if let Some(no_color) = env.get("NO_COLOR")
            && !no_color.is_empty()
        {
            return Self::None;
        }
        let force = env
            .get("CLICOLOR_FORCE")
            .or_else(|| env.get("FORCE_COLOR"))
            .map(|v| !v.is_empty() && v != "0")
            .unwrap_or(false);
        if !is_tty && !force {
            return Self::None;
        }
        if let Some(term) = env.get("TERM")
            && term.eq_ignore_ascii_case("dumb")
        {
            return Self::None;
        }
        if let Some(ct) = env.get("COLORTERM") {
            let low = ct.to_ascii_lowercase();
            if low.contains("truecolor") || low.contains("24bit") {
                return Self::TrueColor;
            }
        }
        if env.contains_key("WT_SESSION")
            || env.contains_key("KITTY_WINDOW_ID")
            || env.contains_key("WEZTERM_EXECUTABLE")
            || env.contains_key("ITERM_SESSION_ID")
        {
            return Self::TrueColor;
        }
        if let Some(term) = env.get("TERM")
            && term.to_ascii_lowercase().contains("256color")
        {
            return Self::Ansi256;
        }
        Self::Ansi16
    }

    pub fn from_config_str(value: &str, is_tty: bool, env: &BTreeMap<String, String>) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "never" | "0" => Self::None,
            "ansi16" | "16" | "basic" => Self::Ansi16,
            "ansi256" | "256" => Self::Ansi256,
            "truecolor" | "24bit" | "full" => Self::TrueColor,
            _ => Self::detect(is_tty, env),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub bg: &'static str,
    pub surface: &'static str,
    pub border: &'static str,
    pub text: &'static str,
    pub muted: &'static str,
    pub faint: &'static str,
    pub accent: &'static str,
    pub accent_hi: &'static str,
    pub accent_deep: &'static str,
    pub success: &'static str,
    pub warning: &'static str,
    pub error: &'static str,
    pub firstblood: &'static str,
    pub selected_fg: &'static str,
    pub selected_bg: &'static str,
    pub category_web: &'static str,
    pub category_crypto: &'static str,
    pub category_pwn: &'static str,
    pub category_rev: &'static str,
    pub category_forensics: &'static str,
    pub category_misc: &'static str,
}

impl Palette {
    pub fn category_hex(&self, category: &str) -> &'static str {
        match category.trim().to_ascii_lowercase().as_str() {
            "web" => self.category_web,
            "crypto" => self.category_crypto,
            "pwn" | "pwnable" => self.category_pwn,
            "reverse" | "rev" => self.category_rev,
            "forensics" => self.category_forensics,
            "misc" | "general" => self.category_misc,
            _ => self.accent,
        }
    }

    pub fn logo_stops(&self) -> [Rgb; 3] {
        if self.name == "exodia" {
            [brand::LOGO_START, brand::LOGO_MID, brand::LOGO_END]
        } else {
            [
                hex_to_rgb(self.accent),
                hex_to_rgb(self.accent_hi),
                hex_to_rgb(self.firstblood),
            ]
        }
    }

    pub fn operation_ramps(&self) -> [(Rgb, Rgb); 8] {
        if self.name == "exodia" {
            brand::OPERATION_RAMPS
        } else {
            build_operation_ramps(self)
        }
    }

    pub fn utility_stops(&self) -> [Rgb; 3] {
        [
            hex_to_rgb(self.accent_deep),
            hex_to_rgb(self.accent),
            hex_to_rgb(self.accent_hi),
        ]
    }
}

pub const EXODIA_PALETTE: Palette = Palette {
    name: "exodia",
    display_name: "ExOdia Phosphor (Default)",
    description: "Cool deep slate canvas with phosphorescent cyan/teal accent",
    bg: "#070B10",
    surface: "#0D141C",
    border: "#244650",
    text: "#E6EDF3",
    muted: "#8B98A5",
    faint: "#50606C",
    accent: "#5EEAD4",
    accent_hi: "#A7F3E8",
    accent_deep: "#1F6F78",
    success: "#9BE15D",
    warning: "#FF9F43",
    error: "#E5534B",
    firstblood: "#FF5C8A",
    selected_fg: "#DFFFFA",
    selected_bg: "#163A42",
    category_web: "#5EEAD4",
    category_crypto: "#A7C7FF",
    category_pwn: "#FF8A65",
    category_rev: "#C9B5FF",
    category_forensics: "#9BE15D",
    category_misc: "#8B98A5",
};

pub const CYBERPUNK_PALETTE: Palette = Palette {
    name: "cyberpunk",
    display_name: "Cyberpunk Neo-Tokyo",
    description: "Dramatic high-voltage neon pink & laser cyan over void midnight",
    bg: "#08060D",
    surface: "#120E1C",
    border: "#4A154B",
    text: "#F1F5F9",
    muted: "#94A3B8",
    faint: "#64748B",
    accent: "#00F5FF",
    accent_hi: "#70FFFF",
    accent_deep: "#007788",
    success: "#00FF9F",
    warning: "#FFE600",
    error: "#FF2A6D",
    firstblood: "#FF007F",
    selected_fg: "#FFFFFF",
    selected_bg: "#3D0038",
    category_web: "#00F5FF",
    category_crypto: "#9D4EDD",
    category_pwn: "#FF5500",
    category_rev: "#FF007F",
    category_forensics: "#00FF9F",
    category_misc: "#94A3B8",
};

pub const MATRIX_PALETTE: Palette = Palette {
    name: "matrix",
    display_name: "Matrix Hacker Terminal",
    description: "High-contrast emerald & phosphor green over obsidian black",
    bg: "#030A05",
    surface: "#07150B",
    border: "#0D331A",
    text: "#E2F5E8",
    muted: "#73A382",
    faint: "#3D5C46",
    accent: "#00FF66",
    accent_hi: "#80FFB3",
    accent_deep: "#00662A",
    success: "#34D399",
    warning: "#FBBF24",
    error: "#F87171",
    firstblood: "#FF4B72",
    selected_fg: "#FFFFFF",
    selected_bg: "#0F3819",
    category_web: "#00FF66",
    category_crypto: "#6EE7B7",
    category_pwn: "#F59E0B",
    category_rev: "#A78BFA",
    category_forensics: "#34D399",
    category_misc: "#73A382",
};

pub const AMBER_PALETTE: Palette = Palette {
    name: "amber",
    display_name: "Tactical Amber DEFCON",
    description: "Vintage CRT phosphor amber with flame and burnished gold accents",
    bg: "#0D0902",
    surface: "#1A1205",
    border: "#4D3300",
    text: "#FDF0D5",
    muted: "#BFA175",
    faint: "#665233",
    accent: "#FFB000",
    accent_hi: "#FFD166",
    accent_deep: "#664400",
    success: "#E09F3E",
    warning: "#F3722C",
    error: "#D62828",
    firstblood: "#E63946",
    selected_fg: "#FFF3C4",
    selected_bg: "#3D2900",
    category_web: "#FFB000",
    category_crypto: "#FFD166",
    category_pwn: "#F3722C",
    category_rev: "#C77DFF",
    category_forensics: "#E09F3E",
    category_misc: "#BFA175",
};

pub const NORD_PALETTE: Palette = Palette {
    name: "nord",
    display_name: "Nordic Arctic Aurora",
    description: "Harmonious, balanced low eye-strain frost blue and polar night",
    bg: "#242933",
    surface: "#2E3440",
    border: "#3B4252",
    text: "#ECEFF4",
    muted: "#D8DEE9",
    faint: "#4C566A",
    accent: "#88C0D0",
    accent_hi: "#8FBCBB",
    accent_deep: "#5E81AC",
    success: "#A3BE8C",
    warning: "#EBCB8B",
    error: "#BF616A",
    firstblood: "#D08770",
    selected_fg: "#ECEFF4",
    selected_bg: "#434C5E",
    category_web: "#88C0D0",
    category_crypto: "#81A1C1",
    category_pwn: "#D08770",
    category_rev: "#B48EAD",
    category_forensics: "#A3BE8C",
    category_misc: "#D8DEE9",
};

pub const DRACULA_PALETTE: Palette = Palette {
    name: "dracula",
    display_name: "Dracula Midnight Vampire",
    description: "Gothic velvet slate with neon orchid, radioactive mint & blood orange",
    bg: "#0B0B12",
    surface: "#151522",
    border: "#342B4E",
    text: "#F8F8F2",
    muted: "#9580FF",
    faint: "#6272A4",
    accent: "#BD93F9",
    accent_hi: "#E2D9F3",
    accent_deep: "#6A4C93",
    success: "#50FA7B",
    warning: "#FFB86C",
    error: "#FF5555",
    firstblood: "#FF79C6",
    selected_fg: "#FFFFFF",
    selected_bg: "#2D1F47",
    category_web: "#8BE9FD",
    category_crypto: "#BD93F9",
    category_pwn: "#FFB86C",
    category_rev: "#FF79C6",
    category_forensics: "#50FA7B",
    category_misc: "#6272A4",
};

pub const TOKYO_NIGHT_PALETTE: Palette = Palette {
    name: "tokyo",
    display_name: "Tokyo Night Stealth",
    description: "Deep midnight indigo, luminous wisteria purple, electric cyan & blossom",
    bg: "#0A0E1A",
    surface: "#121829",
    border: "#1F2A4A",
    text: "#C0CAF5",
    muted: "#7AA2F7",
    faint: "#565F89",
    accent: "#7DCFFF",
    accent_hi: "#B4F9F8",
    accent_deep: "#2AC3DE",
    success: "#9ECE6A",
    warning: "#E0AF68",
    error: "#F7768E",
    firstblood: "#BB9AF7",
    selected_fg: "#FFFFFF",
    selected_bg: "#1A2B4C",
    category_web: "#7DCFFF",
    category_crypto: "#BB9AF7",
    category_pwn: "#FF9E64",
    category_rev: "#9D7CD8",
    category_forensics: "#9ECE6A",
    category_misc: "#7AA2F7",
};

pub const SYNTHWAVE_PALETTE: Palette = Palette {
    name: "synthwave",
    display_name: "Synthwave Sunset 1984",
    description: "Retrowave sunset magenta, laser violet, neon peach & solar gold",
    bg: "#0F051D",
    surface: "#1B0E33",
    border: "#501B6B",
    text: "#F9F5FF",
    muted: "#B388EB",
    faint: "#724E91",
    accent: "#FF71CE",
    accent_hi: "#FFAAE5",
    accent_deep: "#B9348B",
    success: "#01CDFE",
    warning: "#FF9B71",
    error: "#FF3864",
    firstblood: "#FE88F7",
    selected_fg: "#FFFFFF",
    selected_bg: "#3D0F47",
    category_web: "#01CDFE",
    category_crypto: "#B388EB",
    category_pwn: "#FF9B71",
    category_rev: "#FE88F7",
    category_forensics: "#05FFA1",
    category_misc: "#724E91",
};

pub const MONOKAI_PRO_PALETTE: Palette = Palette {
    name: "monokai",
    display_name: "Monokai Pro Dark",
    description: "Elite code-auditor charcoal, vibrant solar yellow, radiant magenta & sky",
    bg: "#131316",
    surface: "#1C1C21",
    border: "#36353F",
    text: "#FCFCFA",
    muted: "#939293",
    faint: "#5B595C",
    accent: "#FFD866",
    accent_hi: "#FFF0A0",
    accent_deep: "#B89B38",
    success: "#A9DC76",
    warning: "#FC9867",
    error: "#FF6188",
    firstblood: "#AB9DF2",
    selected_fg: "#FFFFFF",
    selected_bg: "#38362B",
    category_web: "#78DCE8",
    category_crypto: "#AB9DF2",
    category_pwn: "#FC9867",
    category_rev: "#FF6188",
    category_forensics: "#A9DC76",
    category_misc: "#939293",
};

pub const CRIMSON_PALETTE: Palette = Palette {
    name: "crimson",
    display_name: "Crimson Blood Moon",
    description: "Sith obsidian darkness, ember crimson, molten scarlet & hazard orange",
    bg: "#0D0405",
    surface: "#1A0A0C",
    border: "#471419",
    text: "#FEE8E8",
    muted: "#C4787D",
    faint: "#6E3B3E",
    accent: "#FF2A4D",
    accent_hi: "#FF7088",
    accent_deep: "#A8152D",
    success: "#4EBA6F",
    warning: "#FF8C42",
    error: "#E61C24",
    firstblood: "#FF0033",
    selected_fg: "#FFFFFF",
    selected_bg: "#420D12",
    category_web: "#FF2A4D",
    category_crypto: "#D473FF",
    category_pwn: "#FF8C42",
    category_rev: "#FF0033",
    category_forensics: "#4EBA6F",
    category_misc: "#C4787D",
};

pub const PRESET_PALETTES: [Palette; 10] = [
    EXODIA_PALETTE,
    CYBERPUNK_PALETTE,
    MATRIX_PALETTE,
    AMBER_PALETTE,
    NORD_PALETTE,
    DRACULA_PALETTE,
    TOKYO_NIGHT_PALETTE,
    SYNTHWAVE_PALETTE,
    MONOKAI_PRO_PALETTE,
    CRIMSON_PALETTE,
];

pub const PALETTE_ALIASES: [(&str, &str); 6] = [
    ("tokyo_night", "tokyo"),
    ("tokyo-night", "tokyo"),
    ("monokai_pro", "monokai"),
    ("monokai-pro", "monokai"),
    ("sith", "crimson"),
    ("phosphor", "exodia"),
];

pub fn try_lookup_palette(name: &str) -> Option<&'static Palette> {
    let key = name.trim().to_ascii_lowercase();
    let canonical = PALETTE_ALIASES
        .iter()
        .find_map(|&(alias, target)| (alias == key).then_some(target))
        .unwrap_or(key.as_str());
    PRESET_PALETTES.iter().find(|p| p.name == canonical)
}

pub fn lookup_palette(name: &str) -> &'static Palette {
    try_lookup_palette(name).unwrap_or(&EXODIA_PALETTE)
}

pub mod glyphs {
    pub const OK: &str = "✔";
    pub const FAIL: &str = "✗";
    pub const WARN: &str = "!";
    pub const DOT: &str = "·";
    pub const CROSS: &str = "×";
    pub const BRANCH: &str = "╰─▶";
    pub const RAIL_GLYPH: &str = "▰";
    pub const METER_FILL: &str = "▰";
    pub const METER_EMPTY: &str = "▱";
    pub const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    pub const BRAILLE_UP: [char; 25] = [
        ' ', '⢀', '⢠', '⢰', '⢸', '⡀', '⣀', '⣠', '⣰', '⣸', '⡄', '⣄', '⣤', '⣴', '⣼', '⡆', '⣆',
        '⣦', '⣶', '⣾', '⡇', '⣇', '⣧', '⣷', '⣿',
    ];
}

pub mod brand {
    use super::{Palette, Rgb};

    pub const BRAND_NAME: &str = "UCS_ExOdia";
    pub const WIDE_THRESHOLD: usize = 80;

    pub const OPERATIONS: [&str; 8] = [
        "detect",
        "pull",
        "workspace",
        "submit",
        "watch",
        "sniper",
        "rank",
        "automate",
    ];

    pub const FULL_LOGO: [&str; 6] = [
        "██╗   ██╗ ██████╗███████╗        ███████╗██╗  ██╗ ██████╗ ██████╗ ██╗ █████╗",
        "██║   ██║██╔════╝██╔════╝        ██╔════╝╚██╗██╔╝██╔═══██╗██╔══██╗██║██╔══██╗",
        "██║   ██║██║     ███████╗        █████╗   ╚███╔╝ ██║   ██║██║  ██║██║███████║",
        "██║   ██║██║     ╚════██║        ██╔══╝   ██╔██╗ ██║   ██║██║  ██║██║██╔══██║",
        "╚██████╔╝╚██████╗███████║███████╗███████╗██╔╝ ██╗╚██████╔╝██████╔╝██║██║  ██║",
        " ╚═════╝  ╚═════╝╚══════╝╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝╚═╝  ╚═╝",
    ];

    pub const FULL_LOGO_WIDTH: usize = 77;

    pub const LOGO_START: Rgb = Rgb::new(0x5E, 0xEA, 0xD4);
    pub const LOGO_MID: Rgb = Rgb::new(0x60, 0xA5, 0xFA);
    pub const LOGO_END: Rgb = Rgb::new(0xC0, 0x84, 0xFC);

    pub const OPERATION_RAMPS: [(Rgb, Rgb); 8] = [
        (Rgb::new(0x5E, 0xEA, 0xD4), Rgb::new(0x22, 0xD3, 0xEE)),
        (Rgb::new(0x22, 0xD3, 0xEE), Rgb::new(0x38, 0xBD, 0xF8)),
        (Rgb::new(0x38, 0xBD, 0xF8), Rgb::new(0x60, 0xA5, 0xFA)),
        (Rgb::new(0x60, 0xA5, 0xFA), Rgb::new(0x81, 0x8C, 0xF8)),
        (Rgb::new(0x81, 0x8C, 0xF8), Rgb::new(0xA7, 0x8B, 0xFA)),
        (Rgb::new(0xA7, 0x8B, 0xFA), Rgb::new(0xC0, 0x84, 0xFC)),
        (Rgb::new(0xC0, 0x84, 0xFC), Rgb::new(0xE8, 0x79, 0xF9)),
        (Rgb::new(0xE8, 0x79, 0xF9), Rgb::new(0xFB, 0xBF, 0x24)),
    ];

    pub const UTILITY_STOPS: [Rgb; 3] = [
        Rgb::new(0x1F, 0x6F, 0x78),
        Rgb::new(0x5E, 0xEA, 0xD4),
        Rgb::new(0xA7, 0xF3, 0xE8),
    ];

    pub const SOLVE_STOPS: [Rgb; 5] = [
        Rgb::new(0xE5, 0x53, 0x4B),
        Rgb::new(0xFF, 0x8A, 0x3D),
        Rgb::new(0xF4, 0xD3, 0x5E),
        Rgb::new(0x9B, 0xE1, 0x5D),
        Rgb::new(0x5E, 0xEA, 0xD4),
    ];

    pub const RISK_STOPS: [Rgb; 2] = [Rgb::new(0xE5, 0x53, 0x4B), Rgb::new(0xFF, 0x5C, 0x8A)];

    pub fn hex_to_rgb(hex: &str) -> Rgb {
        let stripped = hex.trim().trim_start_matches('#');
        let bytes = stripped.as_bytes();
        if bytes.len() == 3 {
            let expand = |b: u8| -> Option<u8> {
                let nibble = (b as char).to_digit(16)? as u8;
                Some(nibble.saturating_mul(17))
            };
            if let (Some(&b0), Some(&b1), Some(&b2)) = (bytes.first(), bytes.get(1), bytes.get(2))
                && let (Some(r), Some(g), Some(b)) = (expand(b0), expand(b1), expand(b2))
            {
                return Rgb::new(r, g, b);
            }
            return Rgb::new(0, 0, 0);
        }
        if bytes.len() == 6
            && let (Some(rs), Some(gs), Some(bs)) =
                (stripped.get(0..2), stripped.get(2..4), stripped.get(4..6))
            && let (Ok(r), Ok(g), Ok(b)) = (
                u8::from_str_radix(rs, 16),
                u8::from_str_radix(gs, 16),
                u8::from_str_radix(bs, 16),
            )
        {
            return Rgb::new(r, g, b);
        }
        Rgb::new(0, 0, 0)
    }

    pub fn brand_name_for_palette(pal: &Palette) -> String {
        if pal.name == "exodia" {
            return String::from(BRAND_NAME);
        }
        let mut chars = pal.name.chars();
        match chars.next() {
            Some(first) => {
                let mut out = String::from("UCS_");
                for up in first.to_uppercase() {
                    out.push(up);
                }
                out.push_str(chars.as_str());
                out
            }
            None => String::from(BRAND_NAME),
        }
    }

    pub fn build_operation_ramps(palette: &Palette) -> [(Rgb, Rgb); 8] {
        let c0 = hex_to_rgb(palette.accent_deep);
        let c1 = hex_to_rgb(palette.accent);
        let c2 = hex_to_rgb(palette.accent_hi);
        let c3 = hex_to_rgb(palette.category_web);
        let c4 = hex_to_rgb(palette.category_crypto);
        let c5 = hex_to_rgb(palette.category_rev);
        let c6 = hex_to_rgb(palette.category_pwn);
        let c7 = hex_to_rgb(palette.warning);
        let c8 = hex_to_rgb(palette.firstblood);
        [
            (c0, c1),
            (c1, c2),
            (c2, c3),
            (c3, c4),
            (c4, c5),
            (c5, c6),
            (c6, c7),
            (c7, c8),
        ]
    }

    fn lerp_channel(start: u8, end: u8, t: f64) -> u8 {
        let clamped_t = if t.is_finite() {
            t.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let value = f64::from(start) + (f64::from(end) - f64::from(start)) * clamped_t;
        value.round().clamp(0.0, 255.0) as u8
    }

    fn lerp_rgb(start: Rgb, end: Rgb, t: f64) -> Rgb {
        Rgb::new(
            lerp_channel(start.r, end.r, t),
            lerp_channel(start.g, end.g, t),
            lerp_channel(start.b, end.b, t),
        )
    }

    pub fn gradient_n_stops(stops: &[Rgb], steps: usize) -> Vec<Rgb> {
        if steps == 0 || stops.is_empty() {
            return Vec::new();
        }
        let Some(&first) = stops.first() else {
            return Vec::new();
        };
        if stops.len() == 1 || steps == 1 {
            return vec![first; steps];
        }
        let Some(&last) = stops.last() else {
            return vec![first; steps];
        };

        let seg_count = stops.len().saturating_sub(1);
        let denom = (steps.saturating_sub(1)) as f64;
        let mut out = Vec::with_capacity(steps);

        for i in 0..steps {
            if i.saturating_add(1) == steps {
                out.push(last);
                continue;
            }
            let pos = (i as f64) * (seg_count as f64) / denom;
            let seg = (pos.floor() as usize).min(seg_count.saturating_sub(1));
            let frac = (pos - (seg as f64)).clamp(0.0, 1.0);
            let start = stops.get(seg).copied().unwrap_or(first);
            let end = stops
                .get(seg.saturating_add(1))
                .copied()
                .unwrap_or(last);
            out.push(lerp_rgb(start, end, frac));
        }

        out
    }

    pub fn meter_color(ratio: f64, stops: &[Rgb]) -> Rgb {
        let Some(&first) = stops.first() else {
            return Rgb::new(0, 0, 0);
        };
        if stops.len() == 1 {
            return first;
        }
        let Some(&last) = stops.last() else {
            return first;
        };

        let clamped = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if clamped <= 0.0 {
            return first;
        }
        if clamped >= 1.0 {
            return last;
        }

        let seg_count = stops.len().saturating_sub(1);
        let pos = clamped * (seg_count as f64);
        let seg = (pos.floor() as usize).min(seg_count.saturating_sub(1));
        let frac = (pos - (seg as f64)).clamp(0.0, 1.0);
        let start = stops.get(seg).copied().unwrap_or(first);
        let end = stops
            .get(seg.saturating_add(1))
            .copied()
            .unwrap_or(last);
        lerp_rgb(start, end, frac)
    }
}

pub use brand::{
    BRAND_NAME, FULL_LOGO, FULL_LOGO_WIDTH, LOGO_END, LOGO_MID, LOGO_START, OPERATION_RAMPS,
    OPERATIONS, RISK_STOPS, SOLVE_STOPS, UTILITY_STOPS, WIDE_THRESHOLD, brand_name_for_palette,
    build_operation_ramps, gradient_n_stops, hex_to_rgb, meter_color,
};
pub use glyphs::{
    BRAILLE_UP, BRANCH, CROSS, DOT, FAIL, METER_EMPTY, METER_FILL, OK, RAIL_GLYPH, SPINNER, WARN,
};

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn all_ten_palettes_and_aliases_resolve() {
        assert_eq!(PRESET_PALETTES.len(), 10);
        let expected_names = [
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
        for name in expected_names {
            let pal = lookup_palette(name);
            assert_eq!(pal.name, name);
            assert!(try_lookup_palette(name).is_some());
        }
        assert_eq!(lookup_palette("tokyo_night").name, "tokyo");
        assert_eq!(lookup_palette("tokyo-night").name, "tokyo");
        assert_eq!(lookup_palette("monokai_pro").name, "monokai");
        assert_eq!(lookup_palette("monokai-pro").name, "monokai");
        assert_eq!(lookup_palette("sith").name, "crimson");
        assert_eq!(lookup_palette("phosphor").name, "exodia");
        assert_eq!(lookup_palette("CYBERPUNK").name, "cyberpunk");
        assert_eq!(lookup_palette("nonexistent").name, "exodia");
        assert!(try_lookup_palette("nonexistent").is_none());
    }

    #[test]
    fn rgb_to_ansi256_uses_nearest_xterm_cube_and_grayscale() {
        assert_eq!(Rgb::new(0, 0, 0).to_ansi256(), 16);
        assert_eq!(Rgb::new(255, 255, 255).to_ansi256(), 231);
        assert_eq!(Rgb::new(128, 128, 128).to_ansi256(), 244);
        assert_eq!(Rgb::new(8, 8, 8).to_ansi256(), 232);
        assert_eq!(Rgb::new(238, 238, 238).to_ansi256(), 255);
        assert_eq!(Rgb::new(95, 0, 0).to_ansi256(), 52);
        assert_eq!(Rgb::new(60, 0, 0).to_ansi256(), 52);
        assert_eq!(Rgb::new(50, 0, 0).to_ansi256(), 233);
        assert_eq!(Rgb::new(5, 0, 0).to_ansi256(), 16);
        assert_eq!(Rgb::new(0x07, 0x0B, 0x10).to_ansi256(), 232);

        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        for r in (0u16..=255).step_by(51) {
            for g in (0u16..=255).step_by(51) {
                for b in (0u16..=255).step_by(51) {
                    let sample = Rgb::new(r as u8, g as u8, b as u8);
                    let got = sample.to_ansi256();
                    let mut best_code = 16u8;
                    let mut best_d = u32::MAX;
                    for ri in 0usize..6 {
                        for gi in 0usize..6 {
                            for bi in 0usize..6 {
                                let (Some(&cr), Some(&cg), Some(&cb)) =
                                    (LEVELS.get(ri), LEVELS.get(gi), LEVELS.get(bi))
                                else {
                                    continue;
                                };
                                let dr = u32::from(sample.r.abs_diff(cr));
                                let dg = u32::from(sample.g.abs_diff(cg));
                                let db = u32::from(sample.b.abs_diff(cb));
                                let d = dr * dr + dg * dg + db * db;
                                if d < best_d {
                                    best_d = d;
                                    best_code = (16 + ri * 36 + gi * 6 + bi) as u8;
                                }
                            }
                        }
                    }
                    for step in 0u8..24 {
                        let lv = 8 + step * 10;
                        let dr = u32::from(sample.r.abs_diff(lv));
                        let dg = u32::from(sample.g.abs_diff(lv));
                        let db = u32::from(sample.b.abs_diff(lv));
                        let d = dr * dr + dg * dg + db * db;
                        if d < best_d {
                            best_d = d;
                            best_code = 232 + step;
                        }
                    }
                    assert_eq!(got, best_code);
                }
            }
        }
    }

    #[test]
    fn brand_names_and_logo_dimensions() {
        assert_eq!(brand_name_for_palette(&EXODIA_PALETTE), "UCS_ExOdia");
        assert_eq!(brand_name_for_palette(&CYBERPUNK_PALETTE), "UCS_Cyberpunk");
        assert_eq!(brand_name_for_palette(&TOKYO_NIGHT_PALETTE), "UCS_Tokyo");

        let max_width = FULL_LOGO
            .iter()
            .map(|line| UnicodeWidthStr::width(*line))
            .max()
            .unwrap_or(0);
        assert_eq!(max_width, FULL_LOGO_WIDTH);
        assert_eq!(OPERATIONS.len(), 8);
        assert_eq!(OPERATION_RAMPS.len(), 8);
        assert_eq!(SPINNER.len(), 10);
    }

    #[test]
    fn gradient_n_stops_is_mathematically_safe_for_all_edge_cases() {
        let stops = [LOGO_START, LOGO_MID, LOGO_END];
        assert!(gradient_n_stops(&[], 10).is_empty());
        assert!(gradient_n_stops(&stops, 0).is_empty());
        assert_eq!(gradient_n_stops(&stops, 1), vec![LOGO_START]);
        assert_eq!(gradient_n_stops(&stops, 2), vec![LOGO_START, LOGO_END]);
        assert_eq!(
            gradient_n_stops(&stops, 3),
            vec![LOGO_START, LOGO_MID, LOGO_END]
        );

        for steps in 1usize..=20 {
            let ramp = gradient_n_stops(&stops, steps);
            assert_eq!(ramp.len(), steps);
            assert_eq!(ramp.first().copied(), Some(LOGO_START));
            if steps > 1 {
                assert_eq!(ramp.last().copied(), Some(LOGO_END));
            }
        }

        let single = [Rgb::new(0x10, 0x20, 0x30)];
        assert_eq!(gradient_n_stops(&single, 4), vec![Rgb::new(0x10, 0x20, 0x30); 4]);
    }

    #[test]
    fn hex_to_rgb_and_meter_color_never_panic() {
        assert_eq!(hex_to_rgb("#5EEAD4"), Rgb::new(0x5E, 0xEA, 0xD4));
        assert_eq!(hex_to_rgb("#0f8"), Rgb::new(0x00, 0xFF, 0x88));
        assert_eq!(hex_to_rgb("invalid"), Rgb::new(0, 0, 0));
        assert_eq!(hex_to_rgb(""), Rgb::new(0, 0, 0));

        assert_eq!(Some(meter_color(0.0, &SOLVE_STOPS)), SOLVE_STOPS.first().copied());
        assert_eq!(Some(meter_color(1.0, &SOLVE_STOPS)), SOLVE_STOPS.last().copied());
        assert_eq!(Some(meter_color(f64::NAN, &SOLVE_STOPS)), SOLVE_STOPS.first().copied());
        assert_eq!(Some(meter_color(f64::INFINITY, &SOLVE_STOPS)), SOLVE_STOPS.first().copied());
        assert_eq!(meter_color(0.5, &[]), Rgb::new(0, 0, 0));

        let ramps = build_operation_ramps(&DRACULA_PALETTE);
        assert_eq!(
            ramps.first().map(|pair| pair.0),
            Some(hex_to_rgb(DRACULA_PALETTE.accent_deep))
        );
        assert_eq!(
            ramps.last().map(|pair| pair.1),
            Some(hex_to_rgb(DRACULA_PALETTE.firstblood))
        );
    }

    #[test]
    fn color_depth_detection_respects_no_color_and_colorterm() {
        let mut env = BTreeMap::new();
        env.insert(String::from("COLORTERM"), String::from("truecolor"));
        assert_eq!(ColorDepth::detect(true, &env), ColorDepth::TrueColor);
        assert_eq!(ColorDepth::detect(false, &env), ColorDepth::None);

        env.insert(String::from("NO_COLOR"), String::from("1"));
        assert_eq!(ColorDepth::detect(true, &env), ColorDepth::None);
    }
}
