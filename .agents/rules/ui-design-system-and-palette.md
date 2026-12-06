---
description: UCS_ExOdia Tactical UI design system, semantic Palette tokens, 10 preset palettes, ColorDepth degradation, and Ratatui 6-tab TUI standards
globs: ["crates/ctf-core/src/theme.rs", "crates/ctf-tui/**", "crates/ctf-cli/src/output.rs"]
always_on: true
---

# UCS_ExOdia Tactical UI Design System & Semantic Color Palette (Rust v4)

All CLI and Ratatui TUI styling derives exclusively from the canonical semantic palette definitions in `crates/ctf-core/src/theme.rs` and `crates/ctf-tui/src/theme.rs`.

## 1. Canonical Semantic Tokens (`crates/ctf-core/src/theme.rs`)

Use `Palette` fields via `lookup_palette(name)` or `TuiTheme::from_name(name, depth)`. Never hardcode hex literals or raw ANSI codes in UI logic.

| Token Group | `Palette` / `TuiTheme` Fields | Purpose |
|---|---|---|
| Canvas & Chrome | `bg`, `surface`, `border` | Base backdrop, elevated cards/panels, pane frames |
| Typography | `text`, `muted`, `faint` | Primary text, secondary metadata, dividers and inactive hints |
| Brand Accent | `accent`, `accent_hi`, `accent_deep` | Active borders, headers, focus rings, utility ramps |
| Semantic Status | `success`, `warning`, `error`, `firstblood` | Solved/OK, expiring TTL/caution, failures, first-blood alerts |
| Selection | `selected_fg`, `selected_bg` | Active table row and command-palette highlight |
| CTF Categories | `category_web`, `category_crypto`, `category_pwn`, `category_rev`, `category_forensics`, `category_misc` | Category badges (`TuiTheme::category_color`) |
| Ramps & Glyphs | `SOLVE_STOPS`, `UTILITY_STOPS`, `RISK_STOPS`, `OPERATION_RAMPS`, `glyphs::{OK, FAIL, WARN, DOT, CROSS, BRANCH, RAIL_GLYPH, METER_FILL, METER_EMPTY, SPINNER, BRAILLE_UP}` | Progress bars, meters, brand logo, spinners |

## 2. Ten Preset Palettes & Aliases

Canonical names in `PRESET_PALETTES` (`ALL_PALETTE_NAMES`):

1. `exodia` — ExOdia Phosphor (Default; alias: `phosphor`)
2. `cyberpunk` — Cyberpunk Neo-Tokyo
3. `matrix` — Matrix Hacker Terminal
4. `amber` — Tactical Amber DEFCON
5. `nord` — Nordic Arctic Aurora
6. `dracula` — Dracula Midnight Vampire
7. `tokyo` — Tokyo Night Stealth (aliases: `tokyo_night`, `tokyo-night`)
8. `synthwave` — Synthwave Sunset 1984
9. `monokai` — Monokai Pro Dark (aliases: `monokai_pro`, `monokai-pro`)
10. `crimson` — Crimson Blood Moon (alias: `sith`)

Switch palettes via `ctf themes --set <NAME>`, `--theme <NAME>`, `CTF_THEME=<NAME>`, or inside `ctf tui` via the command palette / theme picker.

## 3. Color Depth Degradation

Honor `ColorDepth` (`TrueColor`, `Ansi256`, `Ansi16`, `None`/`NoColor`) automatically via `ColorDepth::detect`:
- Respect `NO_COLOR` (forces `None`) and `CLICOLOR_FORCE` / `FORCE_COLOR`.
- Map RGB values cleanly through `Rgb::to_ansi256` and `rgb_to_color` so every palette remains legible on any terminal.
- In `NoColor` mode, highlight selections with `Modifier::REVERSED | Modifier::BOLD` and reset foreground/background colors.

## 4. Ratatui 6-Tab Cockpit Standards (`crates/ctf-tui`)

- **Six Tabs (`Tab::ALL`)**: `[1] Challenges`, `[2] Solver`, `[3] Watch`, `[4] Vault`, `[5] Scoreboard`, `[6] System`.
- **Responsive Layout (`LayoutTier::from_width`)**:
  - `Micro` (`< 60` cols): compact single pane + tiny tab labels (`Ch`, `So`, `Wa`, `Va`, `Rk`, `Sy`).
  - `Compact` (`60..100` cols): short tab labels (`Challs`, `Solver`, `Watch`, `Vault`, `Rank`, `Sys`).
  - `Standard` (`100..160` cols): split list + detail/triage view.
  - `Ultrawide` (`>= 160` cols): full multi-column telemetry + detail cockpit.
- **Safety & Hygiene Invariants**:
  - Pass every untrusted string (challenge names, descriptions, log lines, connection info) through `ctf_core::sanitize::sanitize_terminal_text` before rendering to block ANSI/OSC injection.
  - Mask vaulted flags by default; reveal only on explicit user action with `VAULT_REVEAL_DURATION` (10 seconds) auto-expiry, and scrub raw flags from log streams.
  - Enforce zero panic paths (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` denied); clamp list selections after every snapshot reload.

## 5. Forbidden Anti-Patterns

| Anti-Pattern | Risk | Required Pattern |
|---|---|---|
| Hardcoded hex (`#5EEAD4`) or `Color::Cyan` in widgets | Breaks theme switching across the 10 palettes | Read fields/styles from `TuiTheme` (`accent_style()`, `error_style()`, `border_style()`) |
| Raw slice indexing (`items[idx]`) in render/event loops | Panic on empty/filtered workspace snapshots | Use `.get(idx)` and `saturating_sub` / `clamp_selections()` |
| Rendering unsanitized remote text or logs | Terminal escape injection or leaked vaulted flags | Sanitize with `sanitize_terminal_text` and mask `SecretString` values |
| Skipping `NO_COLOR` checks | Corrupted plain/CI output | Route all colors through `TuiTheme` + `ColorDepth` and `anstream` |

## 6. Verification Checklist

```bash
cargo clippy -p ctf-core -p ctf-tui -p ctf-cli --all-targets -- -D warnings
cargo test -p ctf-core -p ctf-tui -p ctf-cli
```
