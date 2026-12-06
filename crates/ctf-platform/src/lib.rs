pub mod adapters;
pub mod cache;
pub mod ctftime;
pub mod declarative;
pub mod detector;
pub mod traits;
pub mod verdict;

mod util;

pub use adapters::{
    CtfdAdapter, CtfdWindowInit, CustomRestAdapter, GenericHtmlAdapter, GzctfAdapter,
    GzctfAnswerResult, HashPowConfig, RctfAdapter, TrabodaAdapter, decrypt_api_data,
    encrypt_api_data, extract_game_id_from_url, format_traboda_endpoint, parse_submit_result,
    parse_traboda_challenge, parse_traboda_scoreboard, parse_window_init, solve_hash_pow,
    validate_custom_rest_challenges_payload, verify_hash_pow,
};
pub use cache::{AttributionCache, AttributionFetchOutcome};
pub use ctftime::{
    CTFTIME_API_BASE, CTFTIME_USER_AGENT, CtftimeCandidate, CtftimeEvent, CtftimeMatchKey,
    CtftimeResolution, CtftimeResolver,
};
pub use declarative::{
    BUILTIN_ASISCTF_TOML, BUILTIN_CYLAB_TOML, BUILTIN_HTBCTF_TOML, BUILTIN_NOCTF_TOML,
    BUILTIN_PICOCTF_TOML, BUILTIN_TFCCTF_TOML, BoundedPaginator, CsrfFromCookie, DEFAULT_MAX_ITEMS,
    DEFAULT_MAX_PAGES, DeclarativeAdapter, DeclarativeSpec, JsonExpr, PageAcceptResult,
    PaginationStopReason, SEALED_NATIVE_PLATFORM_KEYS, SpecLoadIssue, load_builtin_specs,
    load_specs_registry, load_specs_registry_with_issues,
};
pub use detector::{
    CanaryBaseline, DetectionOptions, DetectionOutcome, NormalizedTarget, PlatformDetector,
    RootSnapshot, UrlResolver, WafReport,
};
pub use traits::{
    BoxFuture, ContainerPolicy, CtfPlatform, RegisterOutcome, RegisterParams, ScoreboardPage,
};
pub use util::{resolve_origin_url, resolve_platform_url};
pub use verdict::{VerdictEvaluator, VerdictHint};
