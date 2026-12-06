pub mod dispatch;
pub mod engine;
#[cfg(test)]
mod tests;

pub use dispatch::{
    MAX_CONCISE_TASK_BYTES, OperatorTaskSpec, build_operator_cli_args,
    format_operator_file_pointer, render_concise_operator_task_md, strip_urls_and_ips_shared,
    tear_down_child_process_tree, write_operator_prompt_file,
    write_read_only_operator_settings_file,
};
pub use engine::{
    Assumption, AssumptionBasis, AssumptionLedger, AssumptionStatus, BeliefState,
    CascadeInvalidation, DecisionSignals, EchoRejection, HypothesisEntry, LemmaEntry, LemmaGraph,
    OrthogonalityGate, ProblemEngine, ProblemOp, RecombinationCut, StallSignal,
    extract_frame_signature, objective_shingles,
};
