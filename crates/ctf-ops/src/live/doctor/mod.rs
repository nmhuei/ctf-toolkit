mod platform;
mod probes;
mod runtime;
#[cfg(test)]
mod tests;

use ctf_core::models::{EventWindow, PlatformInfo};
use ctf_core::sanitize::{redact_url_credentials, sanitize_terminal_text, scrub_sensitive_text};
use serde::{Deserialize, Serialize};

pub(super) fn scrub_doctor_text(raw: &str) -> String {
    let scrubbed = scrub_sensitive_text(raw, None, None);
    sanitize_terminal_text(&scrubbed)
}

pub const DISK_HEADROOM_FLOOR_BYTES: u64 = 256 * 1024 * 1024;
pub const DISK_HEADROOM_WARN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MEM_AVAILABLE_FAIL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MEM_AVAILABLE_WARN_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MIN_AGY_VERSION: (u64, u64, u64) = (1, 5, 24);
pub const MIN_PYTHON_VERSION: (u64, u64) = (3, 8);
pub const FD_HEADROOM_MIN: u64 = 64;
pub const FD_SOFT_MIN: u64 = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    pub fix: String,
    pub required: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeReport {
    pub checks: Vec<RuntimeCheck>,
}

impl RuntimeReport {
    pub fn new() -> Self {
        Self { checks: Vec::new() }
    }

    pub fn add(
        &mut self,
        name: impl Into<String>,
        ok: bool,
        detail: impl Into<String>,
        fix: impl Into<String>,
        required: bool,
    ) {
        self.checks.push(RuntimeCheck {
            name: name.into(),
            ok,
            detail: detail.into(),
            fix: fix.into(),
            required,
        });
    }

    pub fn core_checks(&self) -> Vec<&RuntimeCheck> {
        self.checks.iter().filter(|c| c.required).collect()
    }

    pub fn feature_checks(&self) -> Vec<&RuntimeCheck> {
        self.checks.iter().filter(|c| !c.required).collect()
    }

    pub fn core_ok(&self) -> bool {
        self.checks.iter().filter(|c| c.required).all(|c| c.ok)
    }

    pub fn all_ok(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.ok)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
    pub fix: String,
    pub capabilities: Option<Vec<(String, bool)>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub url: String,
    pub checks: Vec<PlatformCheckItem>,
    pub platform_info: Option<PlatformInfo>,
    pub event_window: Option<EventWindow>,
    pub flag_format: Option<String>,
    pub waf_blocked: bool,
}

impl DoctorReport {
    pub fn new(url: impl Into<String>) -> Self {
        let raw_url = url.into();
        Self {
            url: sanitize_terminal_text(&redact_url_credentials(&raw_url)),
            checks: Vec::new(),
            platform_info: None,
            event_window: None,
            flag_format: None,
            waf_blocked: false,
        }
    }

    pub fn add(
        &mut self,
        name: impl Into<String>,
        ok: bool,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) {
        let detail_raw = detail.into();
        let fix_raw = fix.into();
        self.checks.push(PlatformCheckItem {
            name: name.into(),
            ok,
            detail: scrub_doctor_text(&detail_raw),
            fix: scrub_doctor_text(&fix_raw),
            capabilities: None,
        });
    }

    pub fn add_with_capabilities(
        &mut self,
        name: impl Into<String>,
        ok: bool,
        detail: impl Into<String>,
        capabilities: Vec<(String, bool)>,
    ) {
        let detail_raw = detail.into();
        self.checks.push(PlatformCheckItem {
            name: name.into(),
            ok,
            detail: scrub_doctor_text(&detail_raw),
            fix: String::new(),
            capabilities: Some(capabilities),
        });
    }

    pub fn passed(&self) -> usize {
        self.checks.iter().filter(|c| c.ok).count()
    }

    pub fn total(&self) -> usize {
        self.checks.len()
    }

    pub fn all_passed(&self) -> bool {
        !self.checks.is_empty() && self.passed() == self.total()
    }
}

pub struct DoctorService;
