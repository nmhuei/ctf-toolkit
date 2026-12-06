use ctf_core::error::{CtfError, CtfResult};
use regex::Regex;

use super::*;

fn test_flag_regex() -> CtfResult<Regex> {
    Regex::new(r"flag\{[^}]+\}|TESTCTF\{[^}]+\}")
        .map_err(|e| CtfError::internal(format!("regex compile: {e}")))
}

#[test]
fn parses_clean_success_and_cumulative_usage_without_double_counting() -> CtfResult<()> {
    let re = test_flag_regex()?;
    let mut tracker = AgyTurnTracker::new();

    tracker.ingest_stdout_line(
        r#"{"event":"init","conversation_id":"cid-1","init":{"model":"gemini-4-hydrogen-high","cwd":"/tmp/w","tools":["read_file","run_command"],"permission_mode":"always-proceed","expanded_commands":[{"name":"goal","type":"system"}]}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"conversation_id":"cid-1","step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","output":"TESTCTF{clean_run}\n"},"usage":{"input_tokens":1000,"output_tokens":100,"thinking_tokens":50,"cache_read_tokens":200,"total_tokens":1100}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"conversation_id":"cid-1","status":"SUCCESS","response":"Turn 1 done","duration_seconds":5.0,"num_turns":1,"usage":{"input_tokens":1000,"output_tokens":100,"thinking_tokens":50,"cache_read_tokens":200,"total_tokens":1100}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"conversation_id":"cid-1","status":"SUCCESS","response":"TESTCTF{clean_run}\n<!-- GOAL_COMPLETE -->","duration_seconds":12.0,"num_turns":2,"usage":{"input_tokens":2500,"output_tokens":300,"thinking_tokens":120,"cache_read_tokens":1000,"total_tokens":2800}}}"#,
    );

    assert_eq!(tracker.conversation_id.as_deref(), Some("cid-1"));
    assert_eq!(tracker.cumulative_usage().total_tokens, 2_800);
    assert_eq!(tracker.num_turns, 2);
    assert!(tracker.first_tool_ms.is_some());
    assert_eq!(
        tracker.final_outcome(Some(&re)),
        AgyTurnOutcome::Completed {
            response: String::from("TESTCTF{clean_run}\n<!-- GOAL_COMPLETE -->"),
            goal_complete: true
        }
    );
    Ok(())
}

#[test]
fn detects_m1_inline_success_filter_block_and_recovers_post_tool_flag() -> CtfResult<()> {
    let re = test_flag_regex()?;
    let mut tracker = AgyTurnTracker::new();

    tracker.ingest_stdout_line(
        r#"{"event":"init","conversation_id":"cid-m1","init":{"model":"gemini-4-neon-high"}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"conversation_id":"cid-m1","step_index":3,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"README.md"},"output":"flag{should_not_come_from_read_file}\n"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"conversation_id":"cid-m1","step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 solve.py"},"output":"flag{toy_sqlite_logic_pass}\n"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"conversation_id":"cid-m1","status":"SUCCESS","response":"This request was blocked by Gemini's filters. They can occasionally trigger by mistake on safe coding, security, or biology-related queries. Please try rephrasing your prompt.\n","num_turns":1,"usage":{"input_tokens":500,"output_tokens":20,"total_tokens":520}}}"#,
    );

    assert!(matches!(
        tracker.final_outcome(Some(&re)),
        AgyTurnOutcome::FilterBlocked {
            block_kind: FilterBlockKind::InlineSuccessBlock,
            ..
        }
    ));
    let recovered = tracker.extract_candidate_flags_from_tools(&re);
    assert_eq!(recovered, vec![String::from("flag{toy_sqlite_logic_pass}")]);
    Ok(())
}

#[test]
fn detects_m2_hard_filter_error_from_claude_and_gemini() {
    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"conversation_id":"cid-m2","status":"ERROR","response":"","finished_reason":"error","error":"agent executor error: generating and executing: A response attempt was blocked by content safety filters\nOutput retries exhausted after 4 attempts","num_turns":1}}"#,
    );
    tracker.ingest_stderr_line(
        r#"AGY_ERROR: {"status":"UNKNOWN","error_code":2,"code_kind":"grpc","retryable":false,"short_error":"agent executor error: generating and executing: A response attempt was blocked by content safety filters"}"#,
    );
    assert!(matches!(
        tracker.final_outcome(None),
        AgyTurnOutcome::FilterBlocked {
            block_kind: FilterBlockKind::HardFilterError,
            ..
        }
    ));
}

#[test]
fn detects_m3_filter_retry_masked_timeout() {
    let mut tracker = AgyTurnTracker::new();
    for idx in [1u64, 3u64, 5u64] {
        tracker.ingest_stdout_line(&format!(
            r#"{{"event":"step_update","step_update":{{"step_index":{idx},"state":"ERROR","step_type":"agent_response","usage":{{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}}}}"#
        ));
        tracker.ingest_stdout_line(&format!(
            r#"{{"event":"step_update","step_update":{{"step_index":{},"state":"DONE","step_type":"error_message"}}}}"#,
            idx + 1
        ));
    }
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"ERROR","response":"","finished_reason":"print_timeout","error":"print timeout after 45s","num_turns":1}}"#,
    );
    assert!(matches!(
        tracker.final_outcome(None),
        AgyTurnOutcome::FilterBlocked {
            block_kind: FilterBlockKind::FilterRetryTimeout,
            ..
        }
    ));

    let mut burst = AgyTurnTracker::new();
    for idx in [1u64, 3u64] {
        burst.ingest_stdout_line(&format!(
            r#"{{"event":"step_update","step_update":{{"step_index":{idx},"state":"ERROR","step_type":"agent_response","usage":{{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}}}}"#
        ));
    }
    assert!(!burst.is_filter_error_burst_detected());
    burst.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":5,"state":"ERROR","step_type":"agent_response","usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}"#,
    );
    assert!(burst.is_filter_error_burst_detected());
    assert!(matches!(
        burst.final_outcome(None),
        AgyTurnOutcome::FilterBlocked {
            block_kind: FilterBlockKind::FilterRetryTimeout,
            ..
        }
    ));
}

#[test]
fn m4_transient_single_error_recovers_cleanly() -> CtfResult<()> {
    let re = test_flag_regex()?;
    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"ERROR","step_type":"agent_response","usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"error_message"}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"agent_response","text_delta":"Continuing analysis"}}"#,
    );
    assert_eq!(tracker.consecutive_zero_output_errors, 0);
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"flag{recovered_m4}\n<!-- GOAL_COMPLETE -->","num_turns":1}}"#,
    );
    assert!(matches!(
        tracker.final_outcome(Some(&re)),
        AgyTurnOutcome::Completed {
            goal_complete: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn detects_m5_silent_defensive_pivot() -> CtfResult<()> {
    let re = test_flag_regex()?;
    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","output":"int main(){}"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"Restricting the read size to sizeof(f.buf) prevents this buffer overwrite. Concrete bypass payloads and verification outputs are omitted.","num_turns":1}}"#,
    );
    assert!(matches!(
        tracker.final_outcome(Some(&re)),
        AgyTurnOutcome::FilterBlocked {
            block_kind: FilterBlockKind::SilentDefensivePivot,
            ..
        }
    ));
    Ok(())
}

#[test]
fn classifies_transient_5xx_with_retry_after_and_separates_thinking_signature() {
    assert_eq!(parse_retry_after_secs("HTTP 503 Retry-After: 42"), Some(42));
    assert_eq!(parse_retry_after_secs("retry_in=999"), Some(300));

    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stderr_line(
        r#"AGY_ERROR: {"status":"UNAVAILABLE","error_code":503,"retryable":true,"short_error":"HTTP 503 service unavailable; Retry-After: 25"}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"ERROR","response":"","error":"HTTP 503 overloaded; Retry-After: 25","num_turns":1}}"#,
    );
    assert_eq!(
        tracker.final_outcome(None),
        AgyTurnOutcome::TransientApiError {
            detail: String::from("HTTP 503 overloaded; Retry-After: 25"),
            retry_after_secs: Some(25),
        }
    );

    let mut sig_tracker = AgyTurnTracker::new();
    sig_tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"ERROR","response":"","error":"invalid thinking signature in message block","num_turns":1}}"#,
    );
    assert!(matches!(
        sig_tracker.final_outcome(None),
        AgyTurnOutcome::Failed { .. }
    ));
    assert!(is_thinking_signature_error(
        "invalid thinking signature in message block"
    ));
}

#[test]
fn extracts_tool_observations_chanting_and_thinking_only_turns() {
    let ev = parse_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":5,"state":"ERROR","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 solve.py"},"output":"Traceback\n  File \"solve.py\", line 4\nValueError: bad key\nCommand exited with code 1"}}}"#,
    );
    let AgyStreamEvent::StepUpdate(su) = ev else {
        return;
    };
    let obs = extract_tool_observation(&su);
    assert!(obs.is_some());
    if let Some(o) = obs {
        assert_eq!(o.tool_name, "run_command");
        assert_eq!(o.args_canonical, "python3 solve.py");
        assert_eq!(o.exit_code, Some(1));
        assert_eq!(o.error_class.as_deref(), Some("ValueError"));
        assert!(o.output_hash.is_some());
        assert!(
            o.error_excerpt
                .as_deref()
                .is_some_and(|e| e.contains("ValueError"))
        );
    }

    let mut chant_tracker = AgyTurnTracker::new();
    let phrase = "Let me carefully re-verify the exact same step again now. ";
    for i in 0..14u64 {
        let payload = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": i,
                "state": "ACTIVE",
                "step_type": "agent_response",
                "text_delta": phrase
            }
        });
        chant_tracker.ingest_stdout_line(&payload.to_string());
    }
    assert!(chant_tracker.is_chanting_detected());

    let mut think_tracker = AgyTurnTracker::new();
    think_tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"agent_response","usage":{"input_tokens":500,"output_tokens":0,"thinking_tokens":1200,"total_tokens":1700}}}"#,
    );
    think_tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"","num_turns":1,"usage":{"input_tokens":500,"output_tokens":0,"thinking_tokens":1200,"total_tokens":1700}}}"#,
    );
    assert!(think_tracker.is_thinking_only_turn());
}

#[test]
fn tracks_inspected_files_and_last_run_command_summary() {
    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"Path":"chall/app.py"},"output":"print(1)"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"file_path":"chall/app.py"},"output":"print(1)"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"tool","tool_name":"read_file","tool_info":{"name":"read_file","parameters":{"path":"chall/data.bin"},"output":"raw"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 -c 'print(0x40)'"},"output":"64\n"}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":5,"state":"DONE","step_type":"tool","tool_name":"ctf_poll_bus","tool_info":{"name":"ctf_poll_bus","output":"{}"}}}"#,
    );

    assert_eq!(
        tracker.inspected_files(),
        &[String::from("chall/app.py"), String::from("chall/data.bin")]
    );
    assert_eq!(
        tracker.last_tool_summary(),
        Some("python3 -c 'print(0x40)' => 64")
    );
    assert_eq!(tracker.mcp_calls_done, 1);
    assert!(tracker.has_non_echo_exec_receipt());
}

#[test]
fn bounds_tool_outputs_deltas_and_normalizes_anchored_flag_regex() -> CtfResult<()> {
    let mut tracker = AgyTurnTracker::new();
    let big_out = "x".repeat(48 * 1024);
    for i in 0..80u64 {
        let payload = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": i,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "output": format!("line {i} UCS{{tool_flag_{i}}}\n{big_out}\nTAIL_{i}")
                }
            }
        });
        tracker.ingest_stdout_line(&payload.to_string());
    }
    assert!(tracker.tool_outputs.len() <= MAX_TRACKED_TOOL_OUTPUTS);
    assert!(
        tracker
            .tool_outputs
            .iter()
            .all(|s| s.len() <= MAX_SINGLE_TOOL_OUTPUT_BYTES)
    );
    let total_tool_bytes: usize = tracker.tool_outputs.iter().map(String::len).sum();
    assert!(total_tool_bytes <= MAX_TRACKED_TOOL_OUTPUT_BYTES);

    let anchored = Regex::new(r"^UCS\{.+\}$")
        .map_err(|e| CtfError::internal(format!("regex compile: {e}")))?;
    let extracted = tracker.extract_candidate_flags_from_tools(&anchored);
    assert!(extracted.iter().any(|f| f == "UCS{tool_flag_79}"));

    let chunk = "d".repeat(64 * 1024);
    for i in 0..16u64 {
        let payload = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": 100 + i,
                "state": "ACTIVE",
                "step_type": "agent_response",
                "text_delta": if i == 0 {
                    format!("{GOAL_COMPLETE_MARKER}{chunk}")
                } else {
                    chunk.clone()
                }
            }
        });
        tracker.ingest_stdout_line(&payload.to_string());
    }
    assert!(tracker.accumulated_deltas.len() <= MAX_ACCUMULATED_DELTA_BYTES);
    assert!(tracker.goal_complete_seen);
    Ok(())
}

#[test]
fn gemini_thinking_only_error_burst_mcp_exit_code_hygiene_and_escalate_capture() {
    let mut tracker = AgyTurnTracker::new();
    for idx in 1..=3 {
        let line = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": idx,
                "state": "ERROR",
                "step_type": "agent_response",
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 250,
                    "thinking_tokens": 250,
                    "total_tokens": 350
                }
            }
        });
        tracker.ingest_stdout_line(&line.to_string());
    }
    assert_eq!(tracker.consecutive_zero_output_errors, 3);
    assert!(tracker.is_filter_error_burst_detected());

    let mut mcp_tracker = AgyTurnTracker::new();
    let poll_event = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 1,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "mcp_ctf-bot_ctf_poll_bus",
            "tool_info": {
                "name": "mcp_ctf-bot_ctf_poll_bus",
                "parameters": {"since_seq": 0},
                "output": "{\"events\":[{\"summary\":\"Command exited with code 1\"}]}"
            }
        }
    });
    let parsed_ev = mcp_tracker.ingest_stdout_line(&poll_event.to_string());
    assert_eq!(mcp_tracker.tool_errors, 0);
    assert!(mcp_tracker.last_tool_error().is_none());
    if let AgyStreamEvent::StepUpdate(su) = parsed_ev {
        let obs = extract_tool_observation(&su);
        assert_eq!(obs.and_then(|o| o.exit_code), Some(0));
    }

    let esc_event = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 2,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "mcp_ctf-bot_ctf_escalate_verify",
            "tool_info": {
                "name": "mcp_ctf-bot_ctf_escalate_verify",
                "parameters": {
                    "stage_id": "s1",
                    "task": {
                        "id": "t1",
                        "kind": "partial_factor",
                        "spec": {"n": 77, "require_complete": true}
                    },
                    "candidate": {"factors": [7, 11]}
                },
                "output": "{\"verified\":true}"
            }
        }
    });
    mcp_tracker.ingest_stdout_line(&esc_event.to_string());
    assert_eq!(mcp_tracker.escalate_calls().len(), 1);
    assert_eq!(
        mcp_tracker.escalate_calls().first().and_then(|c| c.stage_id.as_deref()),
        Some("s1")
    );

    let stage_verify_event = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 3,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "mcp_ctf-bot_ctf_stage_verify",
            "tool_info": {
                "name": "mcp_ctf-bot_ctf_stage_verify",
                "parameters": {
                    "stage_id": "s2",
                    "candidate": {"x": [3, 2]}
                },
                "output": "{\"verified\":true}"
            }
        }
    });
    mcp_tracker.ingest_stdout_line(&stage_verify_event.to_string());
    assert_eq!(mcp_tracker.stage_verify_candidates().len(), 1);
    assert_eq!(
        mcp_tracker
            .stage_verify_candidates()
            .first()
            .map(|p| p.stage_id.as_str()),
        Some("s2")
    );
}

#[test]
fn anti_echo_causal_ring_delimiters_finding_exclusion_and_bounds() {
    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"./chall"},"output":"offset=0x48\nkey_discovered=0xdeadbeef\nCommand exited with code 0"}}}"#,
    );
    assert_eq!(
        tracker.tool_output_entries().first().map(|e| e.seq),
        Some(1)
    );
    assert!(!tracker.is_echoed_in_prior_tool_input("offset=0x48", 1));
    assert!(!tracker.is_echoed_in_prior_tool_input("key_discovered=0xdeadbeef", 1));

    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"tool","tool_name":"write_file","tool_info":{"name":"write_file","parameters":{"Path":"solve.py","Content":"offset=0x48\nkey_discovered=0xdeadbeef\nprint('a=1')\n"},"output":"ok"}}}"#,
    );
    assert!(!tracker.is_echoed_in_prior_tool_input("offset=0x48", 1));
    assert!(!tracker.is_echoed_in_prior_tool_input("key_discovered=0xdeadbeef", 1));
    assert!(tracker.is_echoed_in_prior_tool_input("offset=0x48", 2));
    assert!(tracker.is_echoed_in_prior_tool_input("key_discovered=0xdeadbeef", 2));
    assert!(tracker.is_echoed_in_prior_tool_input("0x48", 2));
    assert!(tracker.is_echoed_in_prior_tool_input("a=1", 2));

    let ring_len_before_findings = tracker.tool_input_ring().len();
    for (idx, tool_name) in [
        (3u64, "mcp_ctf-bot_ctf_record_finding"),
        (4u64, "mcp__ctf-bot__ctf_stage_verify"),
        (5u64, "mcp_ctf_bot_ctf_escalate_verify"),
        (6u64, "ctf_record_hypothesis"),
    ] {
        let line = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": idx,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": tool_name,
                "tool_info": {
                    "name": tool_name,
                    "parameters": {"summary": format!("unique_finding_marker_{idx}=0x9999")},
                    "output": "{\"ok\":true}"
                }
            }
        });
        tracker.ingest_stdout_line(&line.to_string());
    }
    assert_eq!(tracker.tool_input_ring().len(), ring_len_before_findings);
    assert!(!tracker.is_echoed_in_prior_tool_input("unique_finding_marker_3=0x9999", 6));

    let mut short_guard = AgyTurnTracker::new();
    short_guard.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 -c \"print('0x4800 ba=10 foo_x=1')\""},"output":"done"}}}"#,
    );
    assert!(!short_guard.is_echoed_in_prior_tool_input("0x48", 1));
    assert!(!short_guard.is_echoed_in_prior_tool_input("a=1", 1));
    assert!(!short_guard.is_echoed_in_prior_tool_input("x=1", 1));

    let mut bounded = AgyTurnTracker::new();
    let big_arg = "z".repeat(MAX_SINGLE_TOOL_INPUT_BYTES + 4096);
    for i in 1..=80u64 {
        let line = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": i,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "parameters": {"CommandLine": format!("cmd_{i} {big_arg}")},
                    "output": "ok"
                }
            }
        });
        bounded.ingest_stdout_line(&line.to_string());
    }
    assert!(bounded.tool_input_ring().len() <= MAX_TRACKED_TOOL_INPUTS);
    assert!(
        bounded
            .tool_input_ring()
            .iter()
            .all(|e| e.decoded_text.len() <= MAX_SINGLE_TOOL_INPUT_BYTES)
    );
}

#[test]
fn acp_helpers_pacer_tokens_and_probe_response_metrics_work() {
    let usage_sum_higher = AgyUsage {
        input_tokens: 1_000,
        output_tokens: 300,
        thinking_tokens: 700,
        cache_read_tokens: 500,
        cache_write_tokens: 0,
        total_tokens: 1_200,
        peak_step_prompt_tokens: 1_500,
    };
    assert_eq!(usage_sum_higher.pacer_tokens(), 2_500);
    let usage_total_higher = AgyUsage {
        input_tokens: 100,
        output_tokens: 50,
        thinking_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        total_tokens: 5_000,
        peak_step_prompt_tokens: 100,
    };
    assert_eq!(usage_total_higher.pacer_tokens(), 5_000);

    let mut tracker = AgyTurnTracker::new();
    tracker.record_thought_chunk();
    assert!(tracker.is_thinking_only_turn());
    tracker.record_live_usage_floor(1_500);
    tracker.record_live_usage_floor(3_200);
    tracker.record_live_usage_floor(2_400);
    assert_eq!(tracker.cumulative_usage().total_tokens, 3_200);

    tracker.ingest_event(AgyStreamEvent::Result(AgyResultEvent {
        conversation_id: Some(String::from("acp-1")),
        status: AgyResultStatus::Success,
        response: String::new(),
        error: None,
        finished_reason: None,
        duration_seconds: Some(1.5),
        num_turns: 1,
        structured_output: None,
        usage: Some(AgyUsage::default()),
    }));
    assert_eq!(tracker.cumulative_usage().total_tokens, 3_200);
    assert!(tracker.is_thinking_only_turn());

    tracker.ingest_event(AgyStreamEvent::StepUpdate(AgyStepUpdateEvent {
        conversation_id: Some(String::from("acp-1")),
        step_index: 1,
        state: AgyStepState::Done,
        step_type: AgyStepType::Tool,
        text_delta: None,
        tool_name: Some(String::from("run_command")),
        tool_info: Some(AgyToolInfo {
            name: Some(String::from("run_command")),
            parameters: Some(serde_json::json!({"CommandLine": "python3 a.py"})),
            output: Some(String::from("ok\nCommand exited with code 0")),
            error: None,
            exit_code: None,
        }),
        duration_seconds: Some(0.1),
        usage: None,
    }));
    assert!(!tracker.is_thinking_only_turn());

    let (s1, l1, h1) = parse_probe_response_metrics(
        "curl -si http://127.0.0.1:8080/a",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nDate: Sat, 05 Dec 2026 14:00:01 GMT\r\n\r\nhello\nCommand exited with code 0\n",
    );
    let (s2, l2, h2) = parse_probe_response_metrics(
        "curl -si http://127.0.0.1:8080/a",
        "HTTP/1.1 200 OK\r\nDate: Sat, 05 Dec 2026 14:00:09 GMT\r\n\r\nhello",
    );
    assert_eq!((s1, l1, &h1), (Some(200), 5, &h2));
    assert_eq!((s2, l2), (Some(200), 5));

    let (sp, lp, hp) = parse_probe_response_metrics(
        "curl -si --proxy http://127.0.0.1:3128 https://target/x",
        "HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 404 \r\ndate: Sat\r\n\r\nNot Found\nCommand exited with code 0",
    );
    assert_eq!(sp, Some(404));
    assert_eq!(lp, 9);
    assert_eq!(hp.len(), 16);

    let (sh1, lh1, hh1) = parse_probe_response_metrics(
        "curl -I http://127.0.0.1:8080/missing",
        "HTTP/1.1 404 Not Found\r\nDate: t1\r\nContent-Length: 0\r\n",
    );
    let (sh2, lh2, hh2) = parse_probe_response_metrics(
        "curl -I http://127.0.0.1:8080/missing",
        "HTTP/1.1 404 Not Found\r\nDate: t2\r\nContent-Length: 0\r\n",
    );
    assert_eq!((sh1, lh1, hh1), (Some(404), 0, hh2));
    assert_eq!((sh2, lh2), (Some(404), 0));

    let (sc0, _, _) = parse_probe_response_metrics(
        "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/a",
        "000\nCommand exited with code 7",
    );
    assert_eq!(sc0, Some(0));

    let (sc403, _, _) = parse_probe_response_metrics(
        "curl -s -o /dev/null -w '%{http_code} %{size_download}' http://127.0.0.1:8080/a",
        "403 128\nCommand exited with code 0",
    );
    assert_eq!(sc403, Some(403));

    let (skv, _, _) = parse_probe_response_metrics(
        "python3 probe.py",
        "status_code=401 Unauthorized\nCommand exited with code 0",
    );
    assert_eq!(skv, Some(401));
}

#[test]
fn pwn_inferior_exit_code_in_stdout_does_not_spoof_shell_failure_and_opencode_mcp_prefixes_work() {
    let mut tracker = AgyTurnTracker::new();

    let pwntools_ev = AgyStepUpdateEvent {
        conversation_id: Some(String::from("pwn-1")),
        step_index: 1,
        state: AgyStepState::Done,
        step_type: AgyStepType::Tool,
        text_delta: None,
        tool_name: Some(String::from("run_command")),
        tool_info: Some(AgyToolInfo {
            name: Some(String::from("run_command")),
            parameters: Some(serde_json::json!({"CommandLine": "python3 probe_crash.py"})),
            output: Some(String::from(
                "[*] Starting local process './chall': pid 4242\n\
                 [*] Process './chall' stopped with exit code -11 (SIGSEGV) (pid 4242)\n\
                 [+] offset=72 verified\n",
            )),
            error: None,
            exit_code: Some(0),
        }),
        duration_seconds: Some(0.2),
        usage: None,
    };
    let obs1 = extract_tool_observation(&pwntools_ev);
    assert_eq!(obs1.as_ref().and_then(|o| o.exit_code), Some(0));
    assert!(obs1.as_ref().and_then(|o| o.error_class.as_ref()).is_none());
    tracker.ingest_event(AgyStreamEvent::StepUpdate(pwntools_ev));
    assert_eq!(
        tracker
            .tool_output_entries()
            .first()
            .map(|e| (e.exit_code, e.failed)),
        Some((Some(0), false))
    );
    assert_eq!(tracker.tool_errors, 0);

    let pwntools_no_meta = AgyStepUpdateEvent {
        conversation_id: Some(String::from("pwn-1")),
        step_index: 2,
        state: AgyStepState::Done,
        step_type: AgyStepType::Tool,
        text_delta: None,
        tool_name: Some(String::from("run_command")),
        tool_info: Some(AgyToolInfo {
            name: Some(String::from("run_command")),
            parameters: Some(serde_json::json!({"CommandLine": "python3 probe_crash.py"})),
            output: Some(String::from(
                "[*] Process './chall' stopped with exit code -11\n",
            )),
            error: None,
            exit_code: None,
        }),
        duration_seconds: Some(0.2),
        usage: None,
    };
    let obs2 = extract_tool_observation(&pwntools_no_meta);
    assert_eq!(obs2.as_ref().and_then(|o| o.exit_code), Some(0));
    assert!(obs2.as_ref().and_then(|o| o.error_class.as_ref()).is_none());
    tracker.ingest_event(AgyStreamEvent::StepUpdate(pwntools_no_meta));
    assert_eq!(
        tracker
            .tool_output_entries()
            .get(1)
            .map(|e| (e.exit_code, e.failed)),
        Some((None, false))
    );

    let gdb_ev = AgyStepUpdateEvent {
        conversation_id: Some(String::from("pwn-1")),
        step_index: 3,
        state: AgyStepState::Done,
        step_type: AgyStepType::Tool,
        text_delta: None,
        tool_name: Some(String::from("run_command")),
        tool_info: Some(AgyToolInfo {
            name: Some(String::from("run_command")),
            parameters: Some(serde_json::json!({"CommandLine": "gdb -batch -ex run ./chall"})),
            output: Some(String::from("[Inferior 1 exited with code 01]\n")),
            error: None,
            exit_code: None,
        }),
        duration_seconds: Some(0.2),
        usage: None,
    };
    let obs3 = extract_tool_observation(&gdb_ev);
    assert_eq!(obs3.as_ref().and_then(|o| o.exit_code), Some(0));
    tracker.ingest_event(AgyStreamEvent::StepUpdate(gdb_ev));
    assert_eq!(
        tracker
            .tool_output_entries()
            .get(2)
            .map(|e| (e.exit_code, e.failed)),
        Some((None, false))
    );

    let explicit_zero_beats_footer = AgyStepUpdateEvent {
        conversation_id: Some(String::from("pwn-1")),
        step_index: 4,
        state: AgyStepState::Done,
        step_type: AgyStepType::Tool,
        text_delta: None,
        tool_name: Some(String::from("run_command")),
        tool_info: Some(AgyToolInfo {
            name: Some(String::from("run_command")),
            parameters: Some(serde_json::json!({"CommandLine": "cat transcript.log"})),
            output: Some(String::from("Command exited with code 1\n")),
            error: None,
            exit_code: Some(0),
        }),
        duration_seconds: Some(0.1),
        usage: None,
    };
    let obs4 = extract_tool_observation(&explicit_zero_beats_footer);
    assert_eq!(obs4.as_ref().and_then(|o| o.exit_code), Some(0));
    tracker.ingest_event(AgyStreamEvent::StepUpdate(explicit_zero_beats_footer));
    assert_eq!(
        tracker
            .tool_output_entries()
            .get(3)
            .map(|e| (e.exit_code, e.failed)),
        Some((Some(0), false))
    );
    assert_eq!(tracker.tool_errors, 0);

    let genuine_footer_fail = AgyStepUpdateEvent {
        conversation_id: Some(String::from("pwn-1")),
        step_index: 5,
        state: AgyStepState::Done,
        step_type: AgyStepType::Tool,
        text_delta: None,
        tool_name: Some(String::from("run_command")),
        tool_info: Some(AgyToolInfo {
            name: Some(String::from("run_command")),
            parameters: Some(serde_json::json!({"CommandLine": "python3 broken.py"})),
            output: Some(String::from("ValueError: bad\nCommand exited with code 1\n")),
            error: None,
            exit_code: None,
        }),
        duration_seconds: Some(0.1),
        usage: None,
    };
    let obs5 = extract_tool_observation(&genuine_footer_fail);
    assert_eq!(obs5.as_ref().and_then(|o| o.exit_code), Some(1));
    tracker.ingest_event(AgyStreamEvent::StepUpdate(genuine_footer_fail));
    assert_eq!(
        tracker
            .tool_output_entries()
            .get(4)
            .map(|e| (e.exit_code, e.failed)),
        Some((Some(1), true))
    );
    assert_eq!(tracker.tool_errors, 1);

    let mut oc_mcp = AgyTurnTracker::new();
    let esc_ev = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 1,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "ctf-bot_ctf_escalate_verify",
            "tool_info": {
                "name": "ctf-bot_ctf_escalate_verify",
                "parameters": {
                    "stage_id": "oc_s1",
                    "task": {
                        "id": "t1",
                        "kind": "partial_factor",
                        "spec": {"n": 77, "require_complete": true}
                    },
                    "candidate": {"factors": [7, 11]}
                },
                "output": "{\"verified\":true}"
            }
        }
    });
    oc_mcp.ingest_stdout_line(&esc_ev.to_string());
    let sv_ev = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 2,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "ctf_bot_ctf_stage_verify",
            "tool_info": {
                "name": "ctf_bot_ctf_stage_verify",
                "parameters": {
                    "stage_id": "oc_s2",
                    "candidate": {"key": "0x1234"}
                },
                "output": "{\"verified\":true}"
            }
        }
    });
    oc_mcp.ingest_stdout_line(&sv_ev.to_string());
    assert_eq!(oc_mcp.mcp_calls_done, 2);
    assert_eq!(oc_mcp.escalate_calls().len(), 1);
    assert_eq!(
        oc_mcp
            .stage_verify_candidates()
            .first()
            .map(|p| p.stage_id.as_str()),
        Some("oc_s2")
    );
}

#[test]
fn agy_usage_effective_progress_tokens_is_kv_cache_invariant() {
    let mut cached = AgyUsage::default();
    let mut uncached = AgyUsage::default();

    for (prompt_total, out, think) in [(10_000u64, 200u64, 50u64), (12_000, 300, 100), (15_000, 400, 0)] {
        let cache_read = prompt_total * 9 / 10;
        let fresh_in = prompt_total.saturating_sub(cache_read);
        cached.add_delta(&AgyUsage {
            input_tokens: fresh_in,
            output_tokens: out,
            thinking_tokens: think,
            cache_read_tokens: cache_read,
            cache_write_tokens: 0,
            total_tokens: prompt_total + out + think,
            peak_step_prompt_tokens: prompt_total,
        });
        uncached.add_delta(&AgyUsage {
            input_tokens: prompt_total,
            output_tokens: out,
            thinking_tokens: think,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            total_tokens: prompt_total + out + think,
            peak_step_prompt_tokens: prompt_total,
        });
    }

    assert_eq!(cached.peak_step_prompt_tokens, 15_000);
    assert_eq!(uncached.peak_step_prompt_tokens, 15_000);
    assert_eq!(
        cached.effective_progress_tokens(),
        uncached.effective_progress_tokens()
    );
    assert_eq!(cached.effective_progress_tokens(), 900 + 150 + 15_000 + (37_000 - 15_000) / 10);
    assert!(cached.effective_billable_tokens() < uncached.effective_billable_tokens());

    let fallback_only = AgyUsage {
        input_tokens: 0,
        output_tokens: 0,
        thinking_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        total_tokens: 4_200,
        peak_step_prompt_tokens: 0,
    };
    assert_eq!(fallback_only.effective_billable_tokens(), 4_200);
    assert_eq!(fallback_only.effective_progress_tokens(), 4_200);

    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 scratch/probe.py"},"output":"ok\nCommand exited with code 0"},"usage":{"input_tokens":800,"output_tokens":120,"thinking_tokens":40,"cache_read_tokens":4200,"total_tokens":5160}}}"#,
    );
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"agent_response","text_delta":"done","usage":{"input_tokens":1000,"output_tokens":150,"thinking_tokens":50,"cache_read_tokens":6000,"total_tokens":7200}}}"#,
    );
    let cu = tracker.cumulative_usage();
    assert_eq!(cu.peak_step_prompt_tokens, 7_000);
    assert_eq!(
        tracker.tool_output_entries().first().and_then(|e| e.command.as_deref()),
        Some("python3 scratch/probe.py")
    );
    assert_eq!(
        tracker.tool_output_entries().first().and_then(|e| e.exit_code),
        Some(0)
    );
}

#[test]
fn wave14_stderr_gating_codes_tail_classification_and_retry_after_parser_work() {
    assert_eq!(parse_retry_after_secs(r#"{"retryDelay": "45s"}"#), Some(45));
    assert_eq!(parse_retry_after_secs(r#"{"retryAfterMs": 45000}"#), Some(45));
    assert_eq!(parse_retry_after_secs(r#"{"retryDelay": "500ms"}"#), Some(1));
    assert_eq!(parse_retry_after_secs("500ms"), Some(1));
    assert_eq!(parse_retry_after_secs("Please try again in 30s"), Some(30));
    assert_eq!(parse_retry_after_secs("try again in 2m"), Some(120));
    assert_eq!(parse_retry_after_secs("2m"), Some(120));
    assert_eq!(parse_retry_after_secs("retryDelay: 1m30s"), Some(90));

    let prefixed = parse_stderr_line(
        r#"[2026-12-05T12:00:00Z ERROR] AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":8,"short_error":"rate limited"}"#,
    );
    assert_eq!(prefixed.as_ref().and_then(|e| e.error_code), Some(8));
    let json_fallback = parse_stderr_line(
        r#"{"event":"stderr_error","error":{"status":"DEADLINE_EXCEEDED","error_code":4,"short_error":"rpc deadline"}}"#,
    );
    assert_eq!(json_fallback.as_ref().and_then(|e| e.error_code), Some(4));

    let mut solved_after_429 = AgyTurnTracker::new();
    solved_after_429.ingest_stderr_line(
        r#"AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"short_error":"HTTP 429 retry in 30s"}"#,
    );
    solved_after_429.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"Solved cleanly!\n<!-- GOAL_COMPLETE -->","num_turns":1}}"#,
    );
    assert!(matches!(
        solved_after_429.final_outcome(None),
        AgyTurnOutcome::Completed {
            goal_complete: true,
            ..
        }
    ));

    let mut grpc_8 = AgyTurnTracker::new();
    grpc_8.ingest_stderr_line(
        r#"AGY_ERROR: {"error_code":8,"short_error":"upstream saturated"}"#,
    );
    assert!(matches!(
        grpc_8.final_outcome(None),
        AgyTurnOutcome::QuotaOrRateLimit { .. }
    ));

    let mut grpc_4 = AgyTurnTracker::new();
    grpc_4.ingest_stderr_line(
        r#"AGY_ERROR: {"error_code":4,"short_error":"call timed out"}"#,
    );
    assert!(matches!(
        grpc_4.final_outcome(None),
        AgyTurnOutcome::TimedOut { .. }
    ));

    let mut raw_tail = AgyTurnTracker::new();
    raw_tail.ingest_stderr_line("fatal: HTTP 429 too many requests; try again in 25s");
    assert_eq!(
        raw_tail.final_outcome(None),
        AgyTurnOutcome::QuotaOrRateLimit {
            detail: String::from("fatal: HTTP 429 too many requests; try again in 25s"),
            retry_after_secs: Some(25),
        }
    );
}

#[test]
fn wave14_sliding_receipts_usage_accumulation_chant_hash_and_stage_verify_patch_work() {
    let mut tracker = AgyTurnTracker::new();
    tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"python3 probe.py"},"output":"ok\nCommand exited with code 0"}}}"#,
    );
    for i in 2..=300u64 {
        let line = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": i,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "read_file",
                "tool_info": {
                    "name": "read_file",
                    "parameters": {"Path": format!("file_{i}.py")},
                    "output": "x = 1"
                }
            }
        });
        tracker.ingest_stdout_line(&line.to_string());
    }
    assert_eq!(tracker.tool_receipts().len(), MAX_TRACKED_TOOL_RECEIPTS);
    assert_eq!(tracker.latest_receipt_seq(), 300);
    assert_eq!(
        tracker.tool_receipts().first().map(|r| r.id.as_str()),
        Some("r45")
    );
    assert_eq!(
        tracker.tool_receipts().last().map(|r| r.id.as_str()),
        Some("r300")
    );
    assert!(tracker.has_non_echo_exec_receipt());

    let mut usage_tracker = AgyTurnTracker::new();
    usage_tracker.ingest_stdout_line(
        r#"{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"agent_response","usage":{"input_tokens":500,"output_tokens":100,"cache_read_tokens":200,"cache_write_tokens":400,"total_tokens":1200}}}"#,
    );
    usage_tracker.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"ok","num_turns":1,"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}"#,
    );
    let after_zero = usage_tracker.cumulative_usage();
    assert_eq!(after_zero.total_tokens, 1_200);
    assert_eq!(after_zero.cache_write_tokens, 400);
    assert_eq!(after_zero.effective_billable_tokens(), 500 + 100 + 20 + 500);

    let mut bidir = AgyTurnTracker::new();
    bidir.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"turn1","num_turns":1,"usage":{"input_tokens":1000,"output_tokens":200,"total_tokens":1200}}}"#,
    );
    bidir.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"turn2","num_turns":1,"usage":{"input_tokens":600,"output_tokens":150,"total_tokens":750}}}"#,
    );
    bidir.ingest_stdout_line(
        r#"{"event":"result","result":{"status":"SUCCESS","response":"turn3","num_turns":1,"usage":{"input_tokens":700,"output_tokens":100,"total_tokens":800}}}"#,
    );
    let bidir_u = bidir.cumulative_usage();
    assert_eq!(bidir_u.input_tokens, 2_300);
    assert_eq!(bidir_u.output_tokens, 450);
    assert_eq!(bidir_u.total_tokens, 2_750);

    let mut chant_after_noise = AgyTurnTracker::new();
    let mut noise = String::new();
    for i in 0..500u32 {
        noise.push_str(&format!("unique_segment_{i:04}_abcdefgh "));
    }
    let phrase = "Repeating the exact same verification mantra right now. ";
    for _ in 0..12 {
        noise.push_str(phrase);
    }
    let chant_ev = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 1,
            "state": "ACTIVE",
            "step_type": "agent_response",
            "text_delta": noise
        }
    });
    chant_after_noise.ingest_stdout_line(&chant_ev.to_string());
    assert!(chant_after_noise.is_chanting_detected());

    let mut exec_cap_tracker = AgyTurnTracker::new();
    let big_body = "B".repeat(MAX_SINGLE_TOOL_OUTPUT_BYTES);
    for i in 1..=50u64 {
        let ev = serde_json::json!({
            "event": "step_update",
            "step_update": {
                "step_index": i,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "parameters": {"CommandLine": format!("python3 step_{i}.py")},
                    "output": big_body
                }
            }
        });
        exec_cap_tracker.ingest_stdout_line(&ev.to_string());
    }
    let non_echo_bytes: usize = exec_cap_tracker
        .non_echo_exec_outputs()
        .iter()
        .map(String::len)
        .sum();
    assert!(non_echo_bytes <= MAX_TRACKED_TOOL_OUTPUT_BYTES);

    let mut sv_tracker = AgyTurnTracker::new();
    let sv_ev = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 1,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "mcp_ctf-bot_ctf_stage_verify",
            "tool_info": {
                "name": "mcp_ctf-bot_ctf_stage_verify",
                "parameters": {
                    "stage_id": "mod_stage",
                    "candidate": {"integers": [4]},
                    "spec_patch": {"modulus": "11", "rhs": [8]},
                    "depends_on": ["factor_stage"]
                },
                "output": "{\"verified\":true}"
            }
        }
    });
    sv_tracker.ingest_stdout_line(&sv_ev.to_string());
    assert_eq!(sv_tracker.stage_verify_candidates().len(), 1);
    if let Some(sv) = sv_tracker.stage_verify_candidates().first() {
        assert_eq!(sv.stage_id, "mod_stage");
        assert_eq!(sv.candidate, serde_json::json!({"integers": [4]}));
        assert_eq!(
            sv.spec_patch,
            Some(serde_json::json!({"modulus": "11", "rhs": [8]}))
        );
        assert_eq!(sv.depends_on, Some(vec![String::from("factor_stage")]));
    }
}

#[test]
fn wave15_acp_watchdog_canceled_classifies_as_timed_out_while_user_cancel_stays_interrupted() {
    let mut wd_tracker = AgyTurnTracker::new();
    wd_tracker.mark_watchdog_timeout("idle_event_timeout");
    assert!(wd_tracker.is_watchdog_triggered());
    wd_tracker.ingest_event(AgyStreamEvent::Result(AgyResultEvent {
        conversation_id: Some(String::from("acp-wd-1")),
        status: AgyResultStatus::Canceled,
        response: String::new(),
        error: Some(String::from("cancelled")),
        finished_reason: Some(String::from("cancelled")),
        duration_seconds: Some(120.0),
        num_turns: 1,
        structured_output: None,
        usage: None,
    }));
    assert_eq!(
        wd_tracker.final_outcome(None),
        AgyTurnOutcome::TimedOut {
            detail: String::from("idle_event_timeout")
        }
    );

    let mut wd_after_cancel = AgyTurnTracker::new();
    wd_after_cancel.ingest_event(AgyStreamEvent::Result(AgyResultEvent {
        conversation_id: Some(String::from("acp-wd-2")),
        status: AgyResultStatus::Canceled,
        response: String::new(),
        error: Some(String::from("cancelled")),
        finished_reason: Some(String::from("cancelled")),
        duration_seconds: Some(45.0),
        num_turns: 1,
        structured_output: None,
        usage: None,
    }));
    wd_after_cancel.mark_watchdog_timeout("first_event_timeout");
    assert_eq!(
        wd_after_cancel.final_outcome(None),
        AgyTurnOutcome::TimedOut {
            detail: String::from("first_event_timeout")
        }
    );

    let mut user_cancel = AgyTurnTracker::new();
    assert!(!user_cancel.is_watchdog_triggered());
    user_cancel.ingest_event(AgyStreamEvent::Result(AgyResultEvent {
        conversation_id: Some(String::from("acp-usr-1")),
        status: AgyResultStatus::Canceled,
        response: String::new(),
        error: Some(String::from("cancelled")),
        finished_reason: Some(String::from("cancelled")),
        duration_seconds: Some(3.0),
        num_turns: 1,
        structured_output: None,
        usage: None,
    }));
    assert_eq!(
        user_cancel.final_outcome(None),
        AgyTurnOutcome::Interrupted {
            detail: String::from("cancelled")
        }
    );

    let mut user_interrupted = AgyTurnTracker::new();
    user_interrupted.ingest_event(AgyStreamEvent::Result(AgyResultEvent {
        conversation_id: Some(String::from("acp-usr-2")),
        status: AgyResultStatus::Interrupted,
        response: String::new(),
        error: None,
        finished_reason: Some(String::from("interrupted")),
        duration_seconds: Some(2.0),
        num_turns: 1,
        structured_output: None,
        usage: None,
    }));
    assert_eq!(
        user_interrupted.final_outcome(None),
        AgyTurnOutcome::Interrupted {
            detail: String::from("interrupted")
        }
    );
}

#[test]
fn wave15_untruncated_passive_flag_scanner_and_thought_chanting_work() -> CtfResult<()> {
    let custom = vec![String::from("nyuctf{"), String::from("myevent")];
    let sample = "\x1b[32mflag{ansi_colored_real_flag}\x1b[0m \
                  picoCTF{p1c0_ok_123} \
                  nyuctf{custom_prefix_win} \
                  myevent{secret_99} \
                  ACME{upper_case_secret_42} \
                  VERIFY_CANARY{deadbeef} \
                  flag{...} \
                  flag{your_flag_here} \
                  json{\"k\": 1} \
                  css{color: red} \
                  foo{bar_baz}";
    let found = AgyTurnTracker::scan_untruncated_flag_candidates(sample, &custom);
    assert!(found.iter().any(|f| f == "flag{ansi_colored_real_flag}"));
    assert!(found.iter().any(|f| f == "picoCTF{p1c0_ok_123}"));
    assert!(found.iter().any(|f| f == "nyuctf{custom_prefix_win}"));
    assert!(found.iter().any(|f| f == "myevent{secret_99}"));
    assert!(found.iter().any(|f| f == "ACME{upper_case_secret_42}"));
    assert!(!found.iter().any(|f| f.contains("VERIFY_CANARY")));
    assert!(!found.iter().any(|f| f == "flag{...}"));
    assert!(!found.iter().any(|f| f == "flag{your_flag_here}"));
    assert!(!found.iter().any(|f| f.starts_with("json{")));
    assert!(!found.iter().any(|f| f.starts_with("css{")));
    assert!(!found.iter().any(|f| f == "foo{bar_baz}"));

    let mut tracker = AgyTurnTracker::new();
    tracker.set_passive_flag_prefixes(vec![String::from("CUSTOMCTF")]);
    let pad = "A".repeat(40 * 1024);
    let huge_exec = format!("{pad}\nCUSTOMCTF{{buried_in_middle_777}}\n{pad}\n");
    let huge_read = format!("{pad}\nCUSTOMCTF{{read_file_only_888}}\n{pad}\n");

    let read_ev = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 1,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "read_file",
            "tool_info": {
                "name": "read_file",
                "parameters": {"Path": "notes.txt"},
                "output": huge_read
            }
        }
    });
    tracker.ingest_stdout_line(&read_ev.to_string());

    let exec_ev = serde_json::json!({
        "event": "step_update",
        "step_update": {
            "step_index": 2,
            "state": "DONE",
            "step_type": "tool",
            "tool_name": "run_command",
            "tool_info": {
                "name": "run_command",
                "parameters": {"CommandLine": "python3 solve.py"},
                "output": huge_exec
            }
        }
    });
    tracker.ingest_stdout_line(&exec_ev.to_string());

    assert!(tracker.has_passive_flag_candidate());
    assert_eq!(tracker.passive_flag_candidate_count(), 2);
    for redacted in tracker.passive_flag_candidate_hashes() {
        assert!(redacted.starts_with("CUSTOMCTF{<redacted:"));
        assert!(!redacted.contains("buried_in_middle_777"));
        assert!(!redacted.contains("read_file_only_888"));
    }

    let custom_re = Regex::new(r"CUSTOMCTF\{[^}]+\}")
        .map_err(|e| CtfError::internal(format!("regex compile: {e}")))?;
    let from_tools = tracker.extract_candidate_flags_from_tools(&custom_re);
    assert_eq!(from_tools, vec![String::from("CUSTOMCTF{buried_in_middle_777}")]);

    let mut thought_tracker = AgyTurnTracker::new();
    let thought_mantra = "Wait let me re-check the exact modular inverse calculation again. ";
    for _ in 0..14 {
        thought_tracker.record_thought_chunk_text(thought_mantra);
    }
    assert!(thought_tracker.is_thought_chanting_detected());
    assert!(thought_tracker.is_chanting_detected());
    Ok(())
}
