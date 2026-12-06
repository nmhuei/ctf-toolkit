use crate::args::LangArg;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    En,
    Vi,
}

impl Lang {
    pub fn from_arg(arg: LangArg) -> Self {
        match arg {
            LangArg::En => Self::En,
            LangArg::Vi => Self::Vi,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        if norm == "vi" || norm.starts_with("vi_") || norm.starts_with("vi-") {
            return Some(Self::Vi);
        }
        if norm == "en" || norm.starts_with("en_") || norm.starts_with("en-") {
            return Some(Self::En);
        }
        None
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Vi => "vi",
        }
    }
}

fn read_env_lang_vars() -> (Option<String>, Option<String>) {
    let ctf_env = std::env::var("CTF_LANG")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("CTF_LANGUAGE")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    let sys_env = std::env::var("LC_ALL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("LC_MESSAGES")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .or_else(|| {
            std::env::var("LANG")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    (ctf_env, sys_env)
}

pub fn resolve_lang(cli: Option<Lang>, config: Option<&str>) -> Lang {
    let (ctf_env, sys_env) = read_env_lang_vars();
    resolve_lang_with_env(cli, config, ctf_env.as_deref(), sys_env.as_deref())
}

pub fn resolve_lang_smart(
    cli_override: Option<Lang>,
    config_lang: Option<&str>,
    config_explicit: bool,
) -> Lang {
    let (ctf_env, sys_env) = read_env_lang_vars();
    resolve_lang_smart_with_env(
        cli_override,
        config_lang,
        config_explicit,
        ctf_env.as_deref(),
        sys_env.as_deref(),
    )
}

pub fn resolve_lang_smart_with_env(
    cli_override: Option<Lang>,
    config_lang: Option<&str>,
    config_explicit: bool,
    ctf_lang_env: Option<&str>,
    sys_lang_env: Option<&str>,
) -> Lang {
    if let Some(lang) = cli_override {
        return lang;
    }
    if let Some(lang) = ctf_lang_env.and_then(Lang::parse) {
        return lang;
    }
    if config_explicit
        && let Some(lang) = config_lang.and_then(Lang::parse)
    {
        return lang;
    }
    if let Some(lang) = sys_lang_env.and_then(Lang::parse) {
        return lang;
    }
    if let Some(lang) = config_lang.and_then(Lang::parse) {
        return lang;
    }
    Lang::En
}

pub fn resolve_lang_with_env(
    cli: Option<Lang>,
    config: Option<&str>,
    ctf_lang_env: Option<&str>,
    sys_lang_env: Option<&str>,
) -> Lang {
    resolve_lang_smart_with_env(cli, config, false, ctf_lang_env, sys_lang_env)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MsgKey {
    BareNonTtyUsage,
    ActionRequired,
    HintRunHelp,
    HintUseTui,
    Interrupted,
    InternalFault,
    SetBacktraceHint,
    UnknownAction,
    WorkspaceNotFound,
    WorkspaceHintPull,
    NoChallengesFound,
    OperationCompleted,
    OperationCancelled,
    DoctorRuntimeTitle,
    DoctorPlatformTitle,
    PullCompleted,
    StatusTitle,
    SubmitAccepted,
    SubmitAlreadySolved,
    SubmitRejected,
    SubmitRateLimited,
    HoardSaved,
    HoardRemoved,
    HoardEmpty,
    HoardMissingChallenge,
    WatchStarted,
    InstanceUpdated,
    RankUpdated,
    TriageCompleted,
    SearchNoMatches,
    StorageCompleted,
    GitCompleted,
    McpReady,
    BridgeCompleted,
    ConfigUpdated,
    ThemesTitle,
    ThemeUpdated,
    ThemeUnknown,
    CompletionsGenerated,
    BotRunCompleted,
    BotPlanTitle,
    BotStatusTitle,
    BotModelsTitle,
    BotBusEmpty,
    BotStopped,
    BotLogsEmpty,
    ColId,
    ColChallenge,
    ColCategory,
    ColPoints,
    ColSolves,
    ColState,
    ColFlag,
    ColRank,
    ColTeam,
    ColScore,
    ColTheme,
    ColDisplayName,
    ColDescription,
    ColKey,
    ColValue,
    ColCheck,
    ColStatus,
    ColDetail,
    ColModel,
    ColWorker,
    ColEpoch,
    ColSeq,
    ColRole,
    ColAliases,
    ColEffort,
    ColPairs,
    ColTokens,
    ColWall,
    ColVetoes,
    ColFilters,
    ColEvent,
    ColActor,
    ColTime,
    ColMinT,
    ColTelemetry,
    SeverityError,
    SeverityWarning,
}

pub const fn tr(lang: Lang, key: MsgKey) -> &'static str {
    match (lang, key) {
        (Lang::En, MsgKey::BareNonTtyUsage) => {
            "No subcommand provided in non-interactive mode"
        }
        (Lang::Vi, MsgKey::BareNonTtyUsage) => {
            "Chưa chỉ định lệnh con trong môi trường không có TTY"
        }
        (Lang::En, MsgKey::ActionRequired) => "ACTION REQUIRED",
        (Lang::Vi, MsgKey::ActionRequired) => "HÀNH ĐỘNG CẦN THIẾT",
        (Lang::En, MsgKey::HintRunHelp) => "Run `ctf --help` to see available commands",
        (Lang::Vi, MsgKey::HintRunHelp) => "Chạy `ctf --help` để xem danh sách lệnh hỗ trợ",
        (Lang::En, MsgKey::HintUseTui) => {
            "Run `ctf` inside an interactive terminal to open the TUI cockpit"
        }
        (Lang::Vi, MsgKey::HintUseTui) => {
            "Chạy `ctf` trong terminal tương tác để mở giao diện TUI"
        }
        (Lang::En, MsgKey::Interrupted) => "Operation interrupted by signal",
        (Lang::Vi, MsgKey::Interrupted) => "Tác vụ đã bị dừng bởi tín hiệu hệ thống",
        (Lang::En, MsgKey::InternalFault) => "Internal runtime fault recovered safely",
        (Lang::Vi, MsgKey::InternalFault) => "Đã bắt lỗi nội bộ an toàn và tránh crash",
        (Lang::En, MsgKey::SetBacktraceHint) => {
            "Re-run with RUST_BACKTRACE=1 to capture diagnostic trace"
        }
        (Lang::Vi, MsgKey::SetBacktraceHint) => {
            "Chạy lại với RUST_BACKTRACE=1 để ghi nhận dấu vết chẩn đoán"
        }
        (Lang::En, MsgKey::UnknownAction) => "Unsupported subcommand action",
        (Lang::Vi, MsgKey::UnknownAction) => "Hành động không được hỗ trợ",
        (Lang::En, MsgKey::WorkspaceNotFound) => "No CTF workspace found in current directory",
        (Lang::Vi, MsgKey::WorkspaceNotFound) => "Không tìm thấy workspace CTF tại thư mục hiện tại",
        (Lang::En, MsgKey::WorkspaceHintPull) => {
            "Run `ctf pull <url>` or pass `--workspace <path>`"
        }
        (Lang::Vi, MsgKey::WorkspaceHintPull) => {
            "Chạy `ctf pull <url>` hoặc truyền `--workspace <path>`"
        }
        (Lang::En, MsgKey::NoChallengesFound) => "No matching challenges found",
        (Lang::Vi, MsgKey::NoChallengesFound) => "Không tìm thấy thử thách phù hợp",
        (Lang::En, MsgKey::OperationCompleted) => "Operation completed",
        (Lang::Vi, MsgKey::OperationCompleted) => "Hoàn tất tác vụ",
        (Lang::En, MsgKey::OperationCancelled) => "Operation cancelled",
        (Lang::Vi, MsgKey::OperationCancelled) => "Tác vụ đã được hủy",
        (Lang::En, MsgKey::DoctorRuntimeTitle) => "Runtime Diagnostics",
        (Lang::Vi, MsgKey::DoctorRuntimeTitle) => "Kiểm tra môi trường cục bộ",
        (Lang::En, MsgKey::DoctorPlatformTitle) => "Platform Health Check",
        (Lang::Vi, MsgKey::DoctorPlatformTitle) => "Kiểm tra kết nối nền tảng",
        (Lang::En, MsgKey::PullCompleted) => "Workspace synchronized",
        (Lang::Vi, MsgKey::PullCompleted) => "Đã đồng bộ workspace",
        (Lang::En, MsgKey::StatusTitle) => "Challenge Status",
        (Lang::Vi, MsgKey::StatusTitle) => "Trạng thái thử thách",
        (Lang::En, MsgKey::SubmitAccepted) => "Flag accepted",
        (Lang::Vi, MsgKey::SubmitAccepted) => "Flag chính xác",
        (Lang::En, MsgKey::SubmitAlreadySolved) => "Challenge already solved",
        (Lang::Vi, MsgKey::SubmitAlreadySolved) => "Thử thách đã được giải trước đó",
        (Lang::En, MsgKey::SubmitRejected) => "Flag rejected",
        (Lang::Vi, MsgKey::SubmitRejected) => "Flag không chính xác",
        (Lang::En, MsgKey::SubmitRateLimited) => "Submission rate-limited by platform",
        (Lang::Vi, MsgKey::SubmitRateLimited) => "Nền tảng đang giới hạn tốc độ nộp flag",
        (Lang::En, MsgKey::HoardSaved) => "Flag hoarded locally",
        (Lang::Vi, MsgKey::HoardSaved) => "Đã lưu flag vào kho cục bộ",
        (Lang::En, MsgKey::HoardRemoved) => "Hoarded flag removed",
        (Lang::Vi, MsgKey::HoardRemoved) => "Đã xóa flag khỏi kho cục bộ",
        (Lang::En, MsgKey::HoardEmpty) => "No hoarded flags stored in this workspace",
        (Lang::Vi, MsgKey::HoardEmpty) => "Chưa có flag nào được lưu trong workspace này",
        (Lang::En, MsgKey::HoardMissingChallenge) => {
            "Challenge identifier is required unless `--list` is set"
        }
        (Lang::Vi, MsgKey::HoardMissingChallenge) => {
            "Cần chỉ định tên hoặc ID thử thách trừ khi dùng `--list`"
        }
        (Lang::En, MsgKey::WatchStarted) => "Watch loop active",
        (Lang::Vi, MsgKey::WatchStarted) => "Đang theo dõi trực tiếp",
        (Lang::En, MsgKey::InstanceUpdated) => "Instance action completed",
        (Lang::Vi, MsgKey::InstanceUpdated) => "Đã xử lý tác vụ container",
        (Lang::En, MsgKey::RankUpdated) => "Scoreboard updated",
        (Lang::Vi, MsgKey::RankUpdated) => "Đã cập nhật bảng xếp hạng",
        (Lang::En, MsgKey::TriageCompleted) => "Triage analysis finished",
        (Lang::Vi, MsgKey::TriageCompleted) => "Đã hoàn tất phân tích triage",
        (Lang::En, MsgKey::SearchNoMatches) => "No matches found",
        (Lang::Vi, MsgKey::SearchNoMatches) => "Không tìm thấy kết quả khớp",
        (Lang::En, MsgKey::StorageCompleted) => "Storage operation completed",
        (Lang::Vi, MsgKey::StorageCompleted) => "Đã hoàn tất thao tác lưu trữ",
        (Lang::En, MsgKey::GitCompleted) => "Git workflow completed",
        (Lang::Vi, MsgKey::GitCompleted) => "Đã hoàn tất thao tác Git",
        (Lang::En, MsgKey::McpReady) => "MCP stdio server terminated cleanly",
        (Lang::Vi, MsgKey::McpReady) => "Máy chủ MCP stdio đã dừng an toàn",
        (Lang::En, MsgKey::BridgeCompleted) => "Bridge operation completed",
        (Lang::Vi, MsgKey::BridgeCompleted) => "Đã hoàn tất tác vụ cầu nối trình duyệt",
        (Lang::En, MsgKey::ConfigUpdated) => "Configuration processed",
        (Lang::Vi, MsgKey::ConfigUpdated) => "Đã xử lý cấu hình",
        (Lang::En, MsgKey::ThemesTitle) => "UCS_ExOdia Theme Palettes",
        (Lang::Vi, MsgKey::ThemesTitle) => "Bảng màu giao diện UCS_ExOdia",
        (Lang::En, MsgKey::ThemeUpdated) => "Active theme updated",
        (Lang::Vi, MsgKey::ThemeUpdated) => "Đã cập nhật bảng màu mặc định",
        (Lang::En, MsgKey::ThemeUnknown) => "Unknown theme palette name",
        (Lang::Vi, MsgKey::ThemeUnknown) => "Không tìm thấy bảng màu yêu cầu",
        (Lang::En, MsgKey::CompletionsGenerated) => "Shell completions generated",
        (Lang::Vi, MsgKey::CompletionsGenerated) => "Đã tạo script tự động hoàn thành lệnh",
        (Lang::En, MsgKey::BotRunCompleted) => "Bot run completed",
        (Lang::Vi, MsgKey::BotRunCompleted) => "Đã hoàn tất phiên chạy bot",
        (Lang::En, MsgKey::BotPlanTitle) => "Bot Execution Plan",
        (Lang::Vi, MsgKey::BotPlanTitle) => "Kế hoạch thực thi bot",
        (Lang::En, MsgKey::BotStatusTitle) => "Bot Status",
        (Lang::Vi, MsgKey::BotStatusTitle) => "Trạng thái bot",
        (Lang::En, MsgKey::BotModelsTitle) => "Available Bot Models",
        (Lang::Vi, MsgKey::BotModelsTitle) => "Danh sách mô hình bot",
        (Lang::En, MsgKey::BotBusEmpty) => "No bot bus messages recorded",
        (Lang::Vi, MsgKey::BotBusEmpty) => "Chưa có thông điệp nào trên bus bot",
        (Lang::En, MsgKey::BotStopped) => "Bot stopped",
        (Lang::Vi, MsgKey::BotStopped) => "Đã dừng bot",
        (Lang::En, MsgKey::BotLogsEmpty) => "No bot logs available",
        (Lang::Vi, MsgKey::BotLogsEmpty) => "Chưa có nhật ký bot",
        (Lang::En, MsgKey::ColId) => "ID",
        (Lang::Vi, MsgKey::ColId) => "ID",
        (Lang::En, MsgKey::ColChallenge) => "Challenge",
        (Lang::Vi, MsgKey::ColChallenge) => "Thử thách",
        (Lang::En, MsgKey::ColCategory) => "Category",
        (Lang::Vi, MsgKey::ColCategory) => "Mảng",
        (Lang::En, MsgKey::ColPoints) => "Pts",
        (Lang::Vi, MsgKey::ColPoints) => "Điểm",
        (Lang::En, MsgKey::ColSolves) => "Solves",
        (Lang::Vi, MsgKey::ColSolves) => "Lượt giải",
        (Lang::En, MsgKey::ColState) => "State",
        (Lang::Vi, MsgKey::ColState) => "Trạng thái",
        (Lang::En, MsgKey::ColFlag) => "Flag",
        (Lang::Vi, MsgKey::ColFlag) => "Flag",
        (Lang::En, MsgKey::ColRank) => "Rank",
        (Lang::Vi, MsgKey::ColRank) => "Hạng",
        (Lang::En, MsgKey::ColTeam) => "Team",
        (Lang::Vi, MsgKey::ColTeam) => "Đội",
        (Lang::En, MsgKey::ColScore) => "Score",
        (Lang::Vi, MsgKey::ColScore) => "Điểm",
        (Lang::En, MsgKey::ColTheme) => "Theme",
        (Lang::Vi, MsgKey::ColTheme) => "Giao diện",
        (Lang::En, MsgKey::ColDisplayName) => "Display Name",
        (Lang::Vi, MsgKey::ColDisplayName) => "Tên hiển thị",
        (Lang::En, MsgKey::ColDescription) => "Description",
        (Lang::Vi, MsgKey::ColDescription) => "Mô tả",
        (Lang::En, MsgKey::ColKey) => "Key",
        (Lang::Vi, MsgKey::ColKey) => "Khóa",
        (Lang::En, MsgKey::ColValue) => "Value",
        (Lang::Vi, MsgKey::ColValue) => "Giá trị",
        (Lang::En, MsgKey::ColCheck) => "Check",
        (Lang::Vi, MsgKey::ColCheck) => "Hạng mục",
        (Lang::En, MsgKey::ColStatus) => "Status",
        (Lang::Vi, MsgKey::ColStatus) => "Kết quả",
        (Lang::En, MsgKey::ColDetail) => "Detail",
        (Lang::Vi, MsgKey::ColDetail) => "Chi tiết",
        (Lang::En, MsgKey::ColModel) => "Model",
        (Lang::Vi, MsgKey::ColModel) => "Mô hình",
        (Lang::En, MsgKey::ColWorker) => "Worker",
        (Lang::Vi, MsgKey::ColWorker) => "Tiến trình",
        (Lang::En, MsgKey::ColEpoch) => "Ep",
        (Lang::Vi, MsgKey::ColEpoch) => "Ck",
        (Lang::En, MsgKey::ColSeq) => "Seq",
        (Lang::Vi, MsgKey::ColSeq) => "STT",
        (Lang::En, MsgKey::ColRole) => "Role",
        (Lang::Vi, MsgKey::ColRole) => "Vai trò",
        (Lang::En, MsgKey::ColAliases) => "Aliases",
        (Lang::Vi, MsgKey::ColAliases) => "Bí danh",
        (Lang::En, MsgKey::ColEffort) => "Effort",
        (Lang::Vi, MsgKey::ColEffort) => "Mức",
        (Lang::En, MsgKey::ColPairs) => "Pairs",
        (Lang::Vi, MsgKey::ColPairs) => "Cặp",
        (Lang::En, MsgKey::ColTokens) => "Tokens",
        (Lang::Vi, MsgKey::ColTokens) => "Token",
        (Lang::En, MsgKey::ColWall) => "Wall",
        (Lang::Vi, MsgKey::ColWall) => "Thời gian",
        (Lang::En, MsgKey::ColVetoes) => "Vetoes",
        (Lang::Vi, MsgKey::ColVetoes) => "Phủ quyết",
        (Lang::En, MsgKey::ColFilters) => "Filters",
        (Lang::Vi, MsgKey::ColFilters) => "Bộ lọc",
        (Lang::En, MsgKey::ColEvent) => "Event",
        (Lang::Vi, MsgKey::ColEvent) => "Sự kiện",
        (Lang::En, MsgKey::ColActor) => "Actor",
        (Lang::Vi, MsgKey::ColActor) => "Tác nhân",
        (Lang::En, MsgKey::ColTime) => "Time",
        (Lang::Vi, MsgKey::ColTime) => "Lúc",
        (Lang::En, MsgKey::ColMinT) => "MinT",
        (Lang::Vi, MsgKey::ColMinT) => "MinT",
        (Lang::En, MsgKey::ColTelemetry) => "Telemetry",
        (Lang::Vi, MsgKey::ColTelemetry) => "Đo lường",
        (Lang::En, MsgKey::SeverityError) => "error",
        (Lang::Vi, MsgKey::SeverityError) => "lỗi",
        (Lang::En, MsgKey::SeverityWarning) => "warning",
        (Lang::Vi, MsgKey::SeverityWarning) => "cảnh báo",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_language_precedence() {
        assert_eq!(
            resolve_lang_with_env(Some(Lang::Vi), Some("en"), Some("en"), Some("en_US.UTF-8")),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_with_env(None, Some("en"), Some("vi"), Some("en_US.UTF-8")),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_with_env(None, Some("en"), None, Some("vi_VN.UTF-8")),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_with_env(None, Some("vi_VN"), None, Some("fr_FR.UTF-8")),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_with_env(None, None, Some("vi"), Some("en_US.UTF-8")),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_with_env(None, None, None, Some("vi_VN.UTF-8")),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_with_env(None, None, None, Some("fr_FR.UTF-8")),
            Lang::En
        );
    }

    #[test]
    fn resolves_smart_language_explicit_vs_default_config() {
        assert_eq!(
            resolve_lang_smart_with_env(
                Some(Lang::En),
                Some("vi"),
                true,
                Some("vi"),
                Some("vi_VN.UTF-8"),
            ),
            Lang::En
        );
        assert_eq!(
            resolve_lang_smart_with_env(
                None,
                Some("en"),
                true,
                Some("vi"),
                Some("en_US.UTF-8"),
            ),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_smart_with_env(
                None,
                Some("vi"),
                true,
                None,
                Some("en_US.UTF-8"),
            ),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_smart_with_env(
                None,
                Some("en"),
                true,
                None,
                Some("vi_VN.UTF-8"),
            ),
            Lang::En
        );
        assert_eq!(
            resolve_lang_smart_with_env(
                None,
                Some("en"),
                false,
                None,
                Some("vi_VN.UTF-8"),
            ),
            Lang::Vi
        );
        assert_eq!(
            resolve_lang_smart_with_env(
                None,
                Some("vi"),
                false,
                None,
                Some("fr_FR.UTF-8"),
            ),
            Lang::Vi
        );
    }

    #[test]
    fn translations_are_non_empty() {
        let keys = [
            MsgKey::ActionRequired,
            MsgKey::ThemesTitle,
            MsgKey::BotRunCompleted,
            MsgKey::BotPlanTitle,
            MsgKey::BotStatusTitle,
            MsgKey::BotModelsTitle,
            MsgKey::BotBusEmpty,
            MsgKey::BotStopped,
            MsgKey::BotLogsEmpty,
            MsgKey::ColModel,
            MsgKey::ColWorker,
            MsgKey::ColEpoch,
            MsgKey::ColSeq,
            MsgKey::ColRole,
            MsgKey::ColAliases,
            MsgKey::ColEffort,
            MsgKey::ColPairs,
            MsgKey::ColTokens,
            MsgKey::ColWall,
            MsgKey::ColVetoes,
            MsgKey::ColFilters,
            MsgKey::ColEvent,
            MsgKey::ColActor,
            MsgKey::ColTime,
            MsgKey::ColMinT,
            MsgKey::ColTelemetry,
        ];
        for key in keys {
            assert!(!tr(Lang::En, key).is_empty());
            assert!(!tr(Lang::Vi, key).is_empty());
        }
    }
}
