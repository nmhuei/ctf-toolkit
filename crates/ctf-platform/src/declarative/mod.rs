mod adapter;
mod extract;
mod spec;
#[cfg(test)]
mod tests;

pub use adapter::DeclarativeAdapter;
pub use extract::{
    BoundedPaginator, JsonExpr, MAX_EXPR_DEPTH, PageAcceptResult, PaginationStopReason,
    PathSegment, extract_html_rules, map_challenge_item, parse_html_scoreboard,
};
pub use spec::{
    ApiRoutingSpec, BUILTIN_ASISCTF_TOML, BUILTIN_CYLAB_TOML, BUILTIN_HTBCTF_TOML,
    BUILTIN_NOCTF_TOML, BUILTIN_PICOCTF_TOML, BUILTIN_TFCCTF_TOML, ContainerSpec, CsrfFromCookie,
    DEFAULT_MAX_ITEMS, DEFAULT_MAX_PAGES, DeclarativeSpec, EndpointsSpec, EventTimesSpec,
    MappingSpec, PaginationKind, PaginationSpec, ProbeSpec, RulesMode, RulesSpec,
    SEALED_NATIVE_PLATFORM_KEYS, ScoreboardMode, ScoreboardSpec, SpecLoadIssue, SubmitSpec,
    load_builtin_specs, load_specs_registry, load_specs_registry_with_issues,
};
