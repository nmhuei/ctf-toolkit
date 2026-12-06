use ctf_core::error::{CtfError, CtfResult};
use ctf_core::models::{Challenge, ChallengeId, TriageReport};
use serde_json::{Value, json};

use crate::prompt::{DisprovedHypothesis, SharedFinding};
use crate::scheduler::{CancelReason, SchedulerSnapshot};

use super::*;

#[test]
fn hmac_token_sign_verify_and_tamper_rejection() -> CtfResult<()> {
    let secret = b"super-secret-ephemeral-session-key-32b";
    let claims = ScopedMcpClaims::worker("ws1", "chall-A", "run-1", 1_000, 600);
    let token = sign_mcp_token(&claims, secret)?;

    let verified = verify_mcp_token(&token, secret, 1_200)?;
    assert_eq!(verified, claims);

    assert!(verify_mcp_token(&token, secret, 1_601).is_err());
    assert!(verify_mcp_token(&token, b"wrong-key", 1_200).is_err());

    let tampered = format!("{token}00");
    assert!(verify_mcp_token(&tampered, secret, 1_200).is_err());
    Ok(())
}

#[test]
fn mcp_server_enforces_worker_cross_challenge_and_coordinator_32003_denial() -> CtfResult<()> {
    let backend = InMemoryMcpBackend::default();
    backend.challenges.insert(
        ChallengeId::from("chall-X"),
        Challenge {
            id: ChallengeId::from("chall-X"),
            name: String::from("Alpha"),
            ..Challenge::default()
        },
    );
    backend.challenges.insert(
        ChallengeId::from("chall-Y"),
        Challenge {
            id: ChallengeId::from("chall-Y"),
            name: String::from("Beta"),
            ..Challenge::default()
        },
    );

    let worker_claims = ScopedMcpClaims::worker("ws1", "chall-X", "run-1", 100, 600);
    let server = McpServer::new(backend, worker_claims);

    let init_2025 = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(1)),
        method: String::from("initialize"),
        params: Some(json!({ "protocolVersion": MCP_PROTOCOL_2025_11_25 })),
    });
    assert!(init_2025.error.is_none());
    assert_eq!(
        init_2025
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some(MCP_PROTOCOL_2025_11_25)
    );

    let init_2026 = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(2)),
        method: String::from("initialize"),
        params: Some(json!({ "protocolVersion": MCP_PROTOCOL_2026_07_28 })),
    });
    assert_eq!(
        init_2026
            .result
            .as_ref()
            .and_then(|r| r.get("protocolVersion"))
            .and_then(Value::as_str),
        Some(MCP_PROTOCOL_2026_07_28)
    );

    let tools_resp = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(3)),
        method: String::from("tools/list"),
        params: None,
    });
    let tools_arr = tools_resp
        .result
        .as_ref()
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array);
    assert_eq!(tools_arr.map(Vec::len), Some(18));

    let resources_resp = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(4)),
        method: String::from("resources/list"),
        params: None,
    });
    let res_arr = resources_resp
        .result
        .as_ref()
        .and_then(|r| r.get("resources"))
        .and_then(Value::as_array);
    assert_eq!(res_arr.map(Vec::len), Some(5));

    let own_ok = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(5)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_get_challenge",
            "arguments": { "challenge_id": "chall-X" }
        })),
    });
    assert!(own_ok.error.is_none());

    let cross_denied = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(6)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_get_challenge",
            "arguments": { "challenge_id": "chall-Y" }
        })),
    });
    assert_eq!(
        cross_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );

    let coord_tool_denied = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(7)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_scheduler_status",
            "arguments": {}
        })),
    });
    assert_eq!(
        coord_tool_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );

    let cross_resource_denied = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(8)),
        method: String::from("resources/read"),
        params: Some(json!({ "uri": "ctf://challenge/chall-Y/brief" })),
    });
    assert_eq!(
        cross_resource_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );

    let coord_resource_denied = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(9)),
        method: String::from("resources/read"),
        params: Some(json!({ "uri": "ctf://scheduler/queue" })),
    });
    assert_eq!(
        coord_resource_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );

    let own_resource_ok = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(10)),
        method: String::from("resources/read"),
        params: Some(json!({ "uri": "ctf://challenge/chall-X/brief" })),
    });
    assert!(own_resource_ok.error.is_none());

    let coord_server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::coordinator("ws1", "coord-1", 100, 600),
    );
    let coord_tools = coord_server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(101)),
        method: String::from("tools/list"),
        params: None,
    });
    assert_eq!(
        coord_tools
            .result
            .as_ref()
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(20)
    );
    let coord_resources = coord_server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(102)),
        method: String::from("resources/list"),
        params: None,
    });
    assert_eq!(
        coord_resources
            .result
            .as_ref()
            .and_then(|r| r.get("resources"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(7)
    );

    let coord_ok = coord_server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(11)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_cancel_worker",
            "arguments": { "challenge_id": "chall-Y", "reason": "solved_by_teammate" }
        })),
    });
    assert!(coord_ok.error.is_none());
    Ok(())
}

#[tokio::test]
async fn mcp_stdio_roundtrip_and_draft_2020_12_schema() -> CtfResult<()> {
    let server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c1", "r1", 100, 600),
    );
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n"
    );
    let mut out_buf: Vec<u8> = Vec::new();
    server
        .serve_stdio(tokio::io::BufReader::new(input.as_bytes()), &mut out_buf)
        .await?;

    let text = String::from_utf8_lossy(&out_buf);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let second: Value = serde_json::from_str(lines.get(1).copied().unwrap_or("{}"))
        .map_err(|e| CtfError::internal(e.to_string()))?;
    let first_schema = second
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|tool| tool.get("inputSchema"))
        .and_then(|s| s.get("$schema"))
        .and_then(Value::as_str);
    assert_eq!(
        first_schema,
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    Ok(())
}

fn call_tool(
    server: &McpServer<InMemoryMcpBackend>,
    id: i64,
    name: &str,
    arguments: Value,
) -> JsonRpcResponse {
    server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(id)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": name,
            "arguments": arguments,
        })),
    })
}

fn structured_content(resp: &JsonRpcResponse) -> Option<&Value> {
    resp.result
        .as_ref()
        .and_then(|r| r.get("structuredContent"))
}

#[test]
fn bot_coordination_tools_enforce_r1_stale_epoch_r3_urgent_veto_and_r4_rebuttal_limit() {
    let server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "chall-A", "run-1", 100, 600),
    );

    let prop1 = call_tool(
        &server,
        1,
        "ctf_propose_technique",
        json!({
            "challenge_id": "chall-A",
            "technique_summary": "Brute force 64-bit AES key",
            "expected_complexity": "O(2^64)",
            "estimated_seconds": 999999
        }),
    );
    assert!(prop1.error.is_none());
    let p1_sc = structured_content(&prop1);
    assert_eq!(
        p1_sc.and_then(|v| v.get("epoch")).and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        p1_sc.and_then(|v| v.get("seq")).and_then(Value::as_u64),
        Some(1)
    );
    assert!(p1_sc.and_then(|v| v.get("urgent_veto")).is_none());

    let stale_verdict = call_tool(
        &server,
        2,
        "ctf_submit_scout_verdict",
        json!({
            "challenge_id": "chall-A",
            "epoch": 99,
            "feasible": false,
            "reason": "stale epoch check",
            "evidence": "epoch 99 does not match epoch 1"
        }),
    );
    assert!(stale_verdict.error.is_none());
    let stale_sc = structured_content(&stale_verdict);
    assert_eq!(
        stale_sc
            .and_then(|v| v.get("stale_epoch"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        stale_sc
            .and_then(|v| v.get("veto_issued"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(server.backend().pending_veto(&ChallengeId::from("chall-A")).is_none());
    assert!(server.backend().list_hypotheses(&ChallengeId::from("chall-A")).is_empty());

    let veto = call_tool(
        &server,
        3,
        "ctf_submit_scout_verdict",
        json!({
            "challenge_id": "chall-A",
            "epoch": 1,
            "feasible": false,
            "estimated_seconds": 1000000,
            "reason": "2^64 brute force infeasible within budget",
            "evidence": "key derivation uses full 64-bit entropy",
            "suggested_pivot": "exploit ECB oracle padding leak"
        }),
    );
    assert!(veto.error.is_none());
    let veto_sc = structured_content(&veto);
    assert_eq!(
        veto_sc
            .and_then(|v| v.get("stale_epoch"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        veto_sc
            .and_then(|v| v.get("veto_issued"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        server.backend().list_hypotheses(&ChallengeId::from("chall-A")).len(),
        1
    );

    let finding_resp = call_tool(
        &server,
        4,
        "ctf_record_finding",
        json!({
            "challenge_id": "chall-A",
            "artifact_blake3": "deadbeef",
            "summary": "ECB block size 16"
        }),
    );
    assert_eq!(
        structured_content(&finding_resp)
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let hyp_resp = call_tool(
        &server,
        5,
        "ctf_record_hypothesis",
        json!({
            "challenge_id": "chall-A",
            "hypothesis": "CBC IV reuse",
            "evidence": "Cipher mode is ECB"
        }),
    );
    assert_eq!(
        structured_content(&hyp_resp)
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let verify_resp = call_tool(
        &server,
        6,
        "ctf_verify_solver",
        json!({
            "challenge_id": "chall-A",
            "source_code": "print('ok')\n"
        }),
    );
    assert_eq!(
        structured_content(&verify_resp)
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let inst_resp = call_tool(
        &server,
        7,
        "ctf_instance_status",
        json!({ "challenge_id": "chall-A" }),
    );
    assert_eq!(
        structured_content(&inst_resp)
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let poll_compact = call_tool(
        &server,
        80,
        "ctf_poll_bus",
        json!({ "challenge_id": "chall-A", "since_seq": 0 }),
    );
    let poll_compact_sc = structured_content(&poll_compact);
    assert!(poll_compact_sc.and_then(|v| v.get("events")).is_none());
    assert!(poll_compact_sc.and_then(|v| v.get("bus_seq")).is_none());
    assert!(poll_compact_sc.and_then(|v| v.get("latest_seq")).is_some());
    assert!(
        poll_compact_sc
            .and_then(|v| v.get("peer_delta"))
            .and_then(Value::as_array)
            .is_some()
    );

    let poll_resp = call_tool(
        &server,
        8,
        "ctf_poll_bus",
        json!({ "challenge_id": "chall-A", "since_seq": 0, "compact": false }),
    );
    let poll_sc = structured_content(&poll_resp);
    assert_eq!(
        poll_sc
            .and_then(|v| v.get("events"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        poll_sc
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let prop_unack = call_tool(
        &server,
        9,
        "ctf_propose_technique",
        json!({
            "challenge_id": "chall-A",
            "technique_summary": "Still ignoring veto"
        }),
    );
    assert_eq!(
        structured_content(&prop_unack)
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );

    let stale_after_advance = call_tool(
        &server,
        10,
        "ctf_submit_scout_verdict",
        json!({
            "challenge_id": "chall-A",
            "epoch": 1,
            "feasible": true,
            "reason": "late verdict for epoch 1",
            "evidence": "arrived after epoch 2"
        }),
    );
    assert_eq!(
        structured_content(&stale_after_advance)
            .and_then(|v| v.get("stale_epoch"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let empty_proof = call_tool(
        &server,
        11,
        "ctf_respond_veto",
        json!({
            "challenge_id": "chall-A",
            "epoch": 1,
            "accepted": false,
            "proof": "   "
        }),
    );
    assert_eq!(
        empty_proof.error.as_ref().map(|e| e.code),
        Some(ERR_INVALID_PARAMS)
    );

    let first_rebuttal = call_tool(
        &server,
        12,
        "ctf_respond_veto",
        json!({
            "challenge_id": "chall-A",
            "epoch": 1,
            "accepted": false,
            "proof": "Key seed is truncated to 20 bits in init_key()"
        }),
    );
    assert!(first_rebuttal.error.is_none());
    assert_eq!(
        structured_content(&first_rebuttal)
            .and_then(|v| v.get("rebuttal_count"))
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        structured_content(&first_rebuttal)
            .and_then(|v| v.get("veto_cleared"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(
        structured_content(&first_rebuttal)
            .and_then(|v| v.get("urgent_veto"))
            .is_none()
    );

    let second_rebuttal = call_tool(
        &server,
        13,
        "ctf_respond_veto",
        json!({
            "challenge_id": "chall-A",
            "epoch": 1,
            "accepted": false,
            "proof": "Another rebuttal on the same epoch"
        }),
    );
    assert_eq!(
        second_rebuttal.error.as_ref().map(|e| e.code),
        Some(ERR_INVALID_PARAMS)
    );

    let accept_veto = call_tool(
        &server,
        14,
        "ctf_respond_veto",
        json!({
            "challenge_id": "chall-A",
            "epoch": 1,
            "accepted": true,
            "next_technique": "ECB byte-at-a-time oracle"
        }),
    );
    assert!(accept_veto.error.is_none());
    let accept_sc = structured_content(&accept_veto);
    assert_eq!(
        accept_sc
            .and_then(|v| v.get("veto_cleared"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        accept_sc
            .and_then(|v| v.get("next_epoch"))
            .and_then(Value::as_u64),
        Some(3)
    );

    let after_clear = call_tool(
        &server,
        15,
        "ctf_record_finding",
        json!({
            "challenge_id": "chall-A",
            "artifact_blake3": "cafebabe",
            "summary": "Oracle leaks 1 byte per request"
        }),
    );
    assert!(
        structured_content(&after_clear)
            .and_then(|v| v.get("urgent_veto"))
            .is_none()
    );

    let poll_delta = call_tool(
        &server,
        16,
        "ctf_poll_bus",
        json!({ "challenge_id": "chall-A", "since_seq": 3, "compact": false }),
    );
    let delta_events = structured_content(&poll_delta)
        .and_then(|v| v.get("events"))
        .and_then(Value::as_array);
    assert_eq!(delta_events.map(Vec::len), Some(3));
}

#[test]
fn bot_coordination_tools_enforce_32003_cross_challenge_isolation() {
    let server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "chall-X", "run-1", 100, 600),
    );

    let calls = [
        (
            "ctf_propose_technique",
            json!({ "challenge_id": "chall-Y", "technique_summary": "x" }),
        ),
        (
            "ctf_submit_scout_verdict",
            json!({
                "challenge_id": "chall-Y",
                "epoch": 1,
                "feasible": false,
                "reason": "no",
                "evidence": "proof"
            }),
        ),
        ("ctf_poll_bus", json!({ "challenge_id": "chall-Y" })),
        (
            "ctf_respond_veto",
            json!({ "challenge_id": "chall-Y", "epoch": 1, "accepted": true }),
        ),
    ];

    for (idx, (tool, args)) in calls.into_iter().enumerate() {
        let resp = call_tool(
            &server,
            i64::try_from(idx.saturating_add(1)).unwrap_or(1),
            tool,
            args,
        );
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(ERR_FORBIDDEN_SCOPE)
        );
    }
}

#[tokio::test]
async fn mcp_serve_stdio_rejects_overlong_frame_and_continues() -> CtfResult<()> {
    let server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c1", "r1", 100, 600),
    );
    let mut input = Vec::with_capacity(MAX_MCP_STDIO_LINE_BYTES + 256);
    input.resize(MAX_MCP_STDIO_LINE_BYTES + 128, b'a');
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
    input.push(b'\n');

    let mut out_buf: Vec<u8> = Vec::new();
    server
        .serve_stdio(tokio::io::BufReader::new(input.as_slice()), &mut out_buf)
        .await?;

    let text = String::from_utf8_lossy(&out_buf);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: Value = serde_json::from_str(lines.first().copied().unwrap_or("{}"))
        .map_err(|e| CtfError::internal(e.to_string()))?;
    assert_eq!(
        first.pointer("/error/code").and_then(Value::as_i64),
        Some(i64::from(ERR_INVALID_REQUEST))
    );
    let second: Value = serde_json::from_str(lines.get(1).copied().unwrap_or("{}"))
        .map_err(|e| CtfError::internal(e.to_string()))?;
    assert_eq!(second.get("id").and_then(Value::as_i64), Some(7));
    assert!(second.get("error").is_none());
    Ok(())
}

#[tokio::test]
async fn mcp_serve_stdio_exits_cleanly_on_idle_timeout() -> CtfResult<()> {
    let server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c1", "r1", 100, 600),
    );
    let (_tx, rx) = tokio::io::duplex(128);
    let mut out_buf: Vec<u8> = Vec::new();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        server.serve_stdio_with_idle_timeout(
            tokio::io::BufReader::new(rx),
            &mut out_buf,
            Some(std::time::Duration::from_millis(40)),
        ),
    )
    .await
    .map_err(|_| CtfError::internal("idle timeout did not fire"))?;
    res?;
    assert!(out_buf.is_empty());
    Ok(())
}

#[test]
fn bot_bus_state_handles_auto_scout_force_pivot_and_multi_slot_epochs() -> CtfResult<()> {
    let mut state = BotBusState::default();
    let cid = ChallengeId::from("chall-ms");

    state.apply_event(BotBusEvent {
        seq: 1,
        epoch: 1,
        challenge_id: cid.clone(),
        kind: String::from("auto_scout_triggered"),
        actor: String::from("orchestrator"),
        timestamp_unix: 1_000,
        payload: json!({ "slot_index": 0, "epoch": 1 }),
    });
    assert_eq!(state.current_epoch, 1);
    assert!(state.is_epoch_active(1));

    let (verdict_res, _, _) = state.submit_scout_verdict(
        &SubmitScoutVerdictParams {
            challenge_id: cid.clone(),
            epoch: 1,
            feasible: false,
            estimated_seconds: None,
            reason: String::from("infeasible"),
            evidence: String::from("2^80"),
            suggested_pivot: Some(String::from("use lattice")),
            slot_index: Some(0),
            actor: None,
        },
        1_005,
    )?;
    assert!(!verdict_res.stale_epoch);
    assert!(verdict_res.veto_issued);
    assert_eq!(state.active_veto.as_ref().map(|v| v.epoch), Some(1));

    state.apply_event(BotBusEvent {
        seq: 3,
        epoch: 2,
        challenge_id: cid.clone(),
        kind: String::from("technique_proposed"),
        actor: String::from("solver"),
        timestamp_unix: 1_010,
        payload: json!({ "slot_index": 1, "summary": "slot 1 orthogonal approach" }),
    });
    assert_eq!(state.current_epoch, 2);
    assert!(state.is_epoch_active(1));
    assert!(state.is_epoch_active(2));

    state.apply_event(BotBusEvent {
        seq: 4,
        epoch: 1,
        challenge_id: cid.clone(),
        kind: String::from("force_pivot"),
        actor: String::from("orchestrator"),
        timestamp_unix: 1_020,
        payload: json!({ "slot_index": 0, "reason": "veto timeout" }),
    });
    assert!(state.active_veto.is_none());
    assert_eq!(state.current_epoch, 3);
    assert!(!state.is_epoch_active(1));
    assert!(state.is_epoch_active(2));

    let (slot1_verdict, _, _) = state.submit_scout_verdict(
        &SubmitScoutVerdictParams {
            challenge_id: cid,
            epoch: 2,
            feasible: true,
            estimated_seconds: Some(10),
            reason: String::from("slot 1 feasible"),
            evidence: String::from("O(n)"),
            suggested_pivot: None,
            slot_index: Some(1),
            actor: None,
        },
        1_025,
    )?;
    assert!(!slot1_verdict.stale_epoch);
    assert!(slot1_verdict.accepted_verdict);
    Ok(())
}

#[test]
fn bus_flock_concurrent_appends_atomic_compaction_and_cursor_inode_reset() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let bus_path = dir.path().join("bus.jsonl");

    let claim_ev = serde_json::to_string(&BotBusEvent {
        seq: 1,
        epoch: 1,
        challenge_id: ChallengeId::from("c1"),
        kind: String::from("surface_claim"),
        actor: String::from("slot_0"),
        timestamp_unix: 100,
        payload: json!({
            "slot_index": 0,
            "surface": "cipher.py",
            "attack_class": "lattice",
            "summary": "LLL on small root",
            "released": false
        }),
    })
    .map_err(|e| CtfError::internal(e.to_string()))?;
    let dead_end_ev = serde_json::to_string(&BotBusEvent {
        seq: 2,
        epoch: 1,
        challenge_id: ChallengeId::from("c1"),
        kind: String::from("dead_end"),
        actor: String::from("slot_1"),
        timestamp_unix: 101,
        payload: json!({
            "slot_index": 1,
            "hypothesis": "naive brute force",
            "reason": "2^128 keyspace"
        }),
    })
    .map_err(|e| CtfError::internal(e.to_string()))?;
    append_bus_lines_locked(&bus_path, &[claim_ev, dead_end_ev])?;

    let mut cursor = BusCursor::default();
    let initial = read_bus_lines_from_cursor(&bus_path, &mut cursor)?;
    assert_eq!(initial.len(), 2);
    let pre_compact_offset = cursor.offset;
    assert!(pre_compact_offset > 0);

    let mut threads = Vec::new();
    for t in 0..8usize {
        let p = bus_path.clone();
        threads.push(std::thread::spawn(move || -> CtfResult<()> {
            for i in 0..25usize {
                append_bus_lines_locked(&p, &[format!("{{\"t\":{t},\"i\":{i}}}")])?;
            }
            Ok(())
        }));
    }
    for handle in threads {
        handle
            .join()
            .map_err(|_| CtfError::internal("bus writer thread panicked"))??;
    }

    let delta = read_bus_lines_from_cursor(&bus_path, &mut cursor)?;
    assert_eq!(delta.len(), 8 * 25);

    let bulk: Vec<String> = (0..BUS_MAX_EVENTS)
        .map(|i| format!("{{\"bulk\":{i}}}"))
        .collect();
    append_bus_lines_locked(&bus_path, &bulk)?;

    let after_compact = read_bus_lines_from_cursor(&bus_path, &mut cursor)?;
    assert_eq!(after_compact.len(), BUS_COMPACT_KEEP_EVENTS + 2);
    assert!(after_compact.iter().any(|l| l.contains("\"surface_claim\"")));
    assert!(after_compact.iter().any(|l| l.contains("\"dead_end\"")));
    Ok(())
}

#[test]
fn paired_slots_isolate_epochs_vetos_and_support_verdict_alias_and_role_tools() -> CtfResult<()> {
    let backend = std::sync::Arc::new(InMemoryMcpBackend::default());

    struct SharedBackend(std::sync::Arc<InMemoryMcpBackend>);
    impl McpBackend for SharedBackend {
        fn workspace_summary(&self) -> Value {
            self.0.workspace_summary()
        }
        fn get_challenge(&self, challenge_id: &ChallengeId) -> Option<Challenge> {
            self.0.get_challenge(challenge_id)
        }
        fn get_triage(&self, challenge_id: &ChallengeId) -> Option<TriageReport> {
            self.0.get_triage(challenge_id)
        }
        fn record_finding(&self, challenge_id: &ChallengeId, finding: SharedFinding) -> CtfResult<()> {
            self.0.record_finding(challenge_id, finding)
        }
        fn record_hypothesis(&self, challenge_id: &ChallengeId, hypothesis: DisprovedHypothesis) -> CtfResult<()> {
            self.0.record_hypothesis(challenge_id, hypothesis)
        }
        fn list_findings(&self, challenge_id: &ChallengeId) -> Vec<SharedFinding> {
            self.0.list_findings(challenge_id)
        }
        fn list_hypotheses(&self, challenge_id: &ChallengeId) -> Vec<DisprovedHypothesis> {
            self.0.list_hypotheses(challenge_id)
        }
        fn hoard_flag(&self, challenge_id: &ChallengeId, flag: &str) -> CtfResult<()> {
            self.0.hoard_flag(challenge_id, flag)
        }
        fn instance_status(&self, challenge_id: &ChallengeId) -> Value {
            self.0.instance_status(challenge_id)
        }
        fn scheduler_status(&self) -> SchedulerSnapshot {
            self.0.scheduler_status()
        }
        fn cancel_worker(&self, challenge_id: &ChallengeId, reason: CancelReason) -> CtfResult<bool> {
            self.0.cancel_worker(challenge_id, reason)
        }
        fn propose_technique(&self, params: &ProposeTechniqueParams) -> CtfResult<TechniqueProposalResult> {
            self.0.propose_technique(params)
        }
        fn submit_scout_verdict(&self, params: &SubmitScoutVerdictParams) -> CtfResult<ScoutVerdictResult> {
            self.0.submit_scout_verdict(params)
        }
        fn poll_bus(&self, challenge_id: &ChallengeId, since_seq: u64) -> CtfResult<Vec<BotBusEvent>> {
            self.0.poll_bus(challenge_id, since_seq)
        }
        fn respond_veto(&self, params: &RespondVetoParams) -> CtfResult<VetoResponseResult> {
            self.0.respond_veto(params)
        }
        fn pending_veto(&self, challenge_id: &ChallengeId) -> Option<BotVetoNotice> {
            self.0.pending_veto(challenge_id)
        }
        fn pending_veto_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>) -> Option<BotVetoNotice> {
            self.0.pending_veto_for_slot(challenge_id, slot_index)
        }
        fn bus_hints(&self, challenge_id: &ChallengeId, since_seq: u64, exclude_actor: Option<&str>, slot_index: Option<usize>) -> BusHints {
            self.0.bus_hints(challenge_id, since_seq, exclude_actor, slot_index)
        }
        fn poll_bus_with_veto(&self, challenge_id: &ChallengeId, since_seq: u64) -> CtfResult<(Vec<BotBusEvent>, Option<BotVetoNotice>)> {
            self.0.poll_bus_with_veto(challenge_id, since_seq)
        }
        fn save_stage_plan_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>, plan: &StagePlan) -> CtfResult<()> {
            self.0.save_stage_plan_for_slot(challenge_id, slot_index, plan)
        }
        fn get_stage_plan_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>) -> CtfResult<Option<StagePlan>> {
            self.0.get_stage_plan_for_slot(challenge_id, slot_index)
        }
        fn record_stage_witness_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>, record: &StageWitnessRecord) -> CtfResult<()> {
            self.0.record_stage_witness_for_slot(challenge_id, slot_index, record)
        }
        fn list_stage_witnesses_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>) -> CtfResult<Vec<StageWitnessRecord>> {
            self.0.list_stage_witnesses_for_slot(challenge_id, slot_index)
        }
    }

    let claims_s0 = ScopedMcpClaims::worker("ws", "c1", "r1", 100, 600)
        .with_slot(Some(0), McpWorkerSubrole::Solver);
    let claims_c0 = ScopedMcpClaims::worker("ws", "c1", "r1", 100, 600)
        .with_slot(Some(0), McpWorkerSubrole::Scout);
    let claims_s1 = ScopedMcpClaims::worker("ws", "c1", "r1", 100, 600)
        .with_slot(Some(1), McpWorkerSubrole::Solver);

    let srv_s0 = McpServer::new(SharedBackend(std::sync::Arc::clone(&backend)), claims_s0)
        .with_worker_context(Some(99), McpWorkerSubrole::Scout, Some(String::from("slot_0")));
    assert_eq!(srv_s0.slot_index(), Some(0));
    assert_eq!(srv_s0.subrole(), McpWorkerSubrole::Solver);

    let srv_c0 = McpServer::new(SharedBackend(std::sync::Arc::clone(&backend)), claims_c0)
        .with_worker_context(None, McpWorkerSubrole::Any, Some(String::from("scout_0_slot_0")));
    let srv_s1 = McpServer::new(SharedBackend(std::sync::Arc::clone(&backend)), claims_s1)
        .with_worker_context(None, McpWorkerSubrole::Any, Some(String::from("slot_1")));

    let solver_tools = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(1)),
        method: String::from("tools/list"),
        params: None,
    });
    assert_eq!(
        solver_tools
            .result
            .as_ref()
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(17)
    );
    let scout_tools = srv_c0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(2)),
        method: String::from("tools/list"),
        params: None,
    });
    assert_eq!(
        scout_tools
            .result
            .as_ref()
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(9)
    );

    let p0 = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(3)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_propose_technique",
            "arguments": { "technique_summary": "slot 0 rsa trial division" }
        })),
    });
    assert!(p0.error.is_none());
    let p1 = srv_s1.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(4)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_propose_technique",
            "arguments": { "technique_summary": "slot 1 coppersmith" }
        })),
    });
    assert!(p1.error.is_none());

    let v0 = srv_c0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(5)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_submit_scout_verdict",
            "arguments": {
                "epoch": 1,
                "verdict": "INFEASIBLE",
                "reason": "2048-bit modulus",
                "evidence": "trial division cannot factor N"
            }
        })),
    });
    assert!(v0.error.is_none());
    assert_eq!(
        structured_content(&v0)
            .and_then(|v| v.get("stale_epoch"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        structured_content(&v0)
            .and_then(|v| v.get("veto_issued"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let s1_triage = srv_s1.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(6)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_get_triage",
            "arguments": {}
        })),
    });
    assert!(
        structured_content(&s1_triage)
            .and_then(|v| v.get("urgent_veto"))
            .is_none()
    );

    let s0_triage = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(7)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_get_triage",
            "arguments": {}
        })),
    });
    assert_eq!(
        structured_content(&s0_triage)
            .and_then(|v| v.pointer("/urgent_veto/epoch"))
            .and_then(Value::as_u64),
        Some(1)
    );
    Ok(())
}

#[test]
fn mcp_escalate_preflight_stage_plan_verify_and_playbook_resource() -> CtfResult<()> {
    let backend = InMemoryMcpBackend::default();
    backend.playbooks.insert(
        String::from("crypto"),
        String::from("# Crypto Playbook\nUse lattice reduction for small roots."),
    );

    let solver_claims = ScopedMcpClaims::worker("ws1", "c-dag", "run-1", 100, 600)
        .with_slot(Some(0), McpWorkerSubrole::Solver);
    let server = McpServer::new(backend, solver_claims);

    let pf_ok = call_tool(
        &server,
        1,
        "ctf_escalate_preflight",
        json!({
            "task": {
                "type": "modular_linear",
                "modulus": 257,
                "A": [[1, 2], [3, 4]],
                "b": [5, 11],
                "description": "Authorized CTF RSA token binary system"
            }
        }),
    );
    assert!(pf_ok.error.is_none());
    assert_eq!(
        structured_content(&pf_ok)
            .and_then(|v| v.pointer("/report/ok"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let pf_bad = call_tool(
        &server,
        2,
        "ctf_escalate_preflight",
        json!({
            "policy": "strict_math_only",
            "task": {
                "id": "rec-1",
                "kind": "python_recipe",
                "spec": {},
                "description": "build shellcode"
            }
        }),
    );
    assert!(pf_bad.error.is_none());
    assert_eq!(
        structured_content(&pf_bad)
            .and_then(|v| v.pointer("/report/ok"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let cyclic_plan = call_tool(
        &server,
        3,
        "ctf_stage_plan",
        json!({
            "plan": {
                "plan_id": "bad-cycle",
                "policy": "truthful_quarantine",
                "stages": [
                    {
                        "stage_id": "a",
                        "depends_on": ["b"],
                        "task": { "id": "ta", "kind": "modular_linear", "spec": {} }
                    },
                    {
                        "stage_id": "b",
                        "depends_on": ["a"],
                        "task": { "id": "tb", "kind": "modular_linear", "spec": {} }
                    }
                ]
            }
        }),
    );
    assert!(cyclic_plan.error.is_none());
    assert_eq!(
        structured_content(&cyclic_plan)
            .and_then(|v| v.get("saved"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let save_plan = call_tool(
        &server,
        4,
        "ctf_stage_plan",
        json!({
            "plan": {
                "plan_id": "rsa-two-stage",
                "policy": "truthful_quarantine",
                "stages": [
                    {
                        "stage_id": "factor_n",
                        "label": "Recover p and q",
                        "depends_on": [],
                        "shared_vars": ["p"],
                        "task": {
                            "id": "t-factor",
                            "kind": "partial_factor",
                            "spec": { "n": "143", "require_complete": true }
                        }
                    },
                    {
                        "stage_id": "linear_recover",
                        "label": "Solve modular linear system",
                        "depends_on": ["factor_n"],
                        "shared_vars": ["p"],
                        "task": {
                            "id": "t-lin",
                            "kind": "modular_linear",
                            "spec": {
                                "modulus": "11",
                                "matrix": [[2]],
                                "rhs": [6],
                                "bounds": [{ "min": 0, "max": 10 }]
                            }
                        }
                    }
                ]
            }
        }),
    );
    assert!(save_plan.error.is_none());
    assert_eq!(
        structured_content(&save_plan)
            .and_then(|v| v.get("saved"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        structured_content(&save_plan)
            .and_then(|v| v.pointer("/stage_statuses/0/status"))
            .and_then(Value::as_str),
        Some("pending")
    );
    assert_eq!(
        structured_content(&save_plan)
            .and_then(|v| v.pointer("/stage_statuses/1/status"))
            .and_then(Value::as_str),
        Some("blocked_on_deps")
    );

    let blocked = call_tool(
        &server,
        5,
        "ctf_stage_verify",
        json!({
            "stage_id": "linear_recover",
            "candidate": { "x": [3] }
        }),
    );
    assert!(blocked.error.is_none());
    assert_eq!(
        structured_content(&blocked)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        structured_content(&blocked)
            .and_then(|v| v.pointer("/feedback/failure_class"))
            .and_then(Value::as_str),
        Some("dependency_unverified")
    );

    let fail_s1 = call_tool(
        &server,
        6,
        "ctf_stage_verify",
        json!({
            "stage_id": "factor_n",
            "candidate": { "factors": [{ "prime": "11", "exp": 1 }] },
            "turn": 1
        }),
    );
    assert!(fail_s1.error.is_none());
    assert_eq!(
        structured_content(&fail_s1)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        structured_content(&fail_s1)
            .and_then(|v| v.pointer("/feedback/failure_class"))
            .and_then(Value::as_str),
        Some("constraint_mismatch")
    );

    let inspect_failed = call_tool(&server, 7, "ctf_stage_plan", json!({}));
    assert_eq!(
        structured_content(&inspect_failed)
            .and_then(|v| v.pointer("/stage_statuses/0/status"))
            .and_then(Value::as_str),
        Some("failed")
    );

    let ok_s1 = call_tool(
        &server,
        8,
        "ctf_stage_verify",
        json!({
            "stage_id": "factor_n",
            "candidate": {
                "factors": [
                    { "prime": "11", "exp": 1 },
                    { "prime": "13", "exp": 1 }
                ]
            }
        }),
    );
    assert!(ok_s1.error.is_none());
    assert_eq!(
        structured_content(&ok_s1)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let bus_events = server
        .backend()
        .poll_bus(&ChallengeId::from("c-dag"), 0)?;
    assert!(bus_events.iter().any(|ev| ev.kind == "stage_planned"));
    assert!(
        bus_events
            .iter()
            .any(|ev| ev.kind == "stage_witness_verified"
                && ev.payload.get("stage_id").and_then(Value::as_str) == Some("factor_n"))
    );

    let bounds_fail_s2 = call_tool(
        &server,
        9,
        "ctf_stage_verify",
        json!({
            "stage_id": "linear_recover",
            "candidate": { "x": [14] },
            "turn": 2
        }),
    );
    assert_eq!(
        structured_content(&bounds_fail_s2)
            .and_then(|v| v.pointer("/feedback/failure_class"))
            .and_then(Value::as_str),
        Some("bounds_violation")
    );

    let ok_s2 = call_tool(
        &server,
        10,
        "ctf_stage_verify",
        json!({
            "stage_id": "linear_recover",
            "candidate": { "x": [3] }
        }),
    );
    assert_eq!(
        structured_content(&ok_s2)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let final_plan = call_tool(&server, 11, "ctf_stage_plan", json!({}));
    assert_eq!(
        structured_content(&final_plan)
            .and_then(|v| v.pointer("/stage_statuses/0/status"))
            .and_then(Value::as_str),
        Some("verified")
    );
    assert_eq!(
        structured_content(&final_plan)
            .and_then(|v| v.pointer("/stage_statuses/1/status"))
            .and_then(Value::as_str),
        Some("verified")
    );

    let pb_resp = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(12)),
        method: String::from("resources/read"),
        params: Some(json!({ "uri": "ctf://playbook/crypto" })),
    });
    assert!(pb_resp.error.is_none());
    let pb_text = pb_resp
        .result
        .as_ref()
        .and_then(|r| r.pointer("/contents/0/text"))
        .and_then(Value::as_str)
        .unwrap_or("{}");
    let pb_json: Value =
        serde_json::from_str(pb_text).map_err(|e| CtfError::internal(e.to_string()))?;
    assert_eq!(pb_json.get("found").and_then(Value::as_bool), Some(true));
    assert!(
        pb_json
            .get("playbook")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("Crypto Playbook"))
    );

    let scout_server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c-dag", "run-1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Scout),
    );
    let scout_pf = call_tool(
        &scout_server,
        13,
        "ctf_escalate_preflight",
        json!({
            "task": { "type": "modular_linear", "modulus": 17, "A": [[1]], "b": [1] }
        }),
    );
    assert!(scout_pf.error.is_none());

    let scout_plan_denied = call_tool(&scout_server, 14, "ctf_stage_plan", json!({}));
    assert_eq!(
        scout_plan_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );
    let scout_verify_denied = call_tool(
        &scout_server,
        15,
        "ctf_stage_verify",
        json!({ "stage_id": "s1", "candidate": {} }),
    );
    assert_eq!(
        scout_verify_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );
    Ok(())
}

#[test]
fn subrole_authorization_enforced_on_tools_call_and_unknown_returns_method_not_found() {
    let solver_server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c-auth", "run-1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Solver),
    );
    let scout_server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c-auth", "run-1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Scout),
    );

    assert!(!is_tool_allowed_for(
        "ctf_submit_scout_verdict",
        McpRole::Worker,
        Some(McpWorkerSubrole::Solver)
    ));
    assert!(!is_tool_allowed_for(
        "ctf_hoard_flag",
        McpRole::Worker,
        Some(McpWorkerSubrole::Scout)
    ));
    assert!(is_tool_allowed_for(
        "ctf_scheduler_status",
        McpRole::Coordinator,
        None
    ));
    assert!(!is_tool_allowed_for(
        "ctf_scheduler_status",
        McpRole::Worker,
        None
    ));

    for forbidden_for_solver in [
        "ctf_submit_scout_verdict",
        "ctf_scheduler_status",
        "ctf_cancel_worker",
    ] {
        let resp = call_tool(&solver_server, 1, forbidden_for_solver, json!({}));
        assert_eq!(resp.error.as_ref().map(|e| e.code), Some(ERR_FORBIDDEN_SCOPE));
    }

    for forbidden_for_scout in [
        "ctf_hoard_flag",
        "ctf_verify_solver",
        "ctf_record_hypothesis",
        "ctf_propose_technique",
        "ctf_respond_veto",
        "ctf_escalate_verify",
        "ctf_stage_plan",
        "ctf_stage_verify",
        "ctf_instance_status",
        "ctf_scheduler_status",
        "ctf_cancel_worker",
    ] {
        let resp = call_tool(&scout_server, 2, forbidden_for_scout, json!({}));
        assert_eq!(resp.error.as_ref().map(|e| e.code), Some(ERR_FORBIDDEN_SCOPE));
    }

    let unknown_scout = call_tool(&scout_server, 3, "ctf_nonexistent_tool", json!({}));
    assert_eq!(
        unknown_scout.error.as_ref().map(|e| e.code),
        Some(ERR_METHOD_NOT_FOUND)
    );
    let unknown_solver = call_tool(&solver_server, 4, "ctf_nonexistent_tool", json!({}));
    assert_eq!(
        unknown_solver.error.as_ref().map(|e| e.code),
        Some(ERR_METHOD_NOT_FOUND)
    );
}

#[test]
fn slot_stage_isolation_stale_plan_rejection_verified_non_clobber_and_preflight_parity()
-> CtfResult<()> {
    let shared = std::sync::Arc::new(InMemoryMcpBackend::default());

    struct ArcBackend(std::sync::Arc<InMemoryMcpBackend>);
    impl McpBackend for ArcBackend {
        fn workspace_summary(&self) -> Value {
            self.0.workspace_summary()
        }
        fn get_challenge(&self, challenge_id: &ChallengeId) -> Option<Challenge> {
            self.0.get_challenge(challenge_id)
        }
        fn get_triage(&self, challenge_id: &ChallengeId) -> Option<TriageReport> {
            self.0.get_triage(challenge_id)
        }
        fn record_finding(&self, challenge_id: &ChallengeId, finding: SharedFinding) -> CtfResult<()> {
            self.0.record_finding(challenge_id, finding)
        }
        fn record_hypothesis(&self, challenge_id: &ChallengeId, hypothesis: DisprovedHypothesis) -> CtfResult<()> {
            self.0.record_hypothesis(challenge_id, hypothesis)
        }
        fn list_findings(&self, challenge_id: &ChallengeId) -> Vec<SharedFinding> {
            self.0.list_findings(challenge_id)
        }
        fn list_hypotheses(&self, challenge_id: &ChallengeId) -> Vec<DisprovedHypothesis> {
            self.0.list_hypotheses(challenge_id)
        }
        fn hoard_flag(&self, challenge_id: &ChallengeId, flag: &str) -> CtfResult<()> {
            self.0.hoard_flag(challenge_id, flag)
        }
        fn instance_status(&self, challenge_id: &ChallengeId) -> Value {
            self.0.instance_status(challenge_id)
        }
        fn scheduler_status(&self) -> SchedulerSnapshot {
            self.0.scheduler_status()
        }
        fn cancel_worker(&self, challenge_id: &ChallengeId, reason: CancelReason) -> CtfResult<bool> {
            self.0.cancel_worker(challenge_id, reason)
        }
        fn propose_technique(&self, params: &ProposeTechniqueParams) -> CtfResult<TechniqueProposalResult> {
            self.0.propose_technique(params)
        }
        fn submit_scout_verdict(&self, params: &SubmitScoutVerdictParams) -> CtfResult<ScoutVerdictResult> {
            self.0.submit_scout_verdict(params)
        }
        fn poll_bus(&self, challenge_id: &ChallengeId, since_seq: u64) -> CtfResult<Vec<BotBusEvent>> {
            self.0.poll_bus(challenge_id, since_seq)
        }
        fn respond_veto(&self, params: &RespondVetoParams) -> CtfResult<VetoResponseResult> {
            self.0.respond_veto(params)
        }
        fn pending_veto(&self, challenge_id: &ChallengeId) -> Option<BotVetoNotice> {
            self.0.pending_veto(challenge_id)
        }
        fn pending_veto_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>) -> Option<BotVetoNotice> {
            self.0.pending_veto_for_slot(challenge_id, slot_index)
        }
        fn bus_hints(&self, challenge_id: &ChallengeId, since_seq: u64, exclude_actor: Option<&str>, slot_index: Option<usize>) -> BusHints {
            self.0.bus_hints(challenge_id, since_seq, exclude_actor, slot_index)
        }
        fn save_stage_plan_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>, plan: &StagePlan) -> CtfResult<()> {
            self.0.save_stage_plan_for_slot(challenge_id, slot_index, plan)
        }
        fn get_stage_plan_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>) -> CtfResult<Option<StagePlan>> {
            self.0.get_stage_plan_for_slot(challenge_id, slot_index)
        }
        fn record_stage_witness_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>, record: &StageWitnessRecord) -> CtfResult<()> {
            self.0.record_stage_witness_for_slot(challenge_id, slot_index, record)
        }
        fn list_stage_witnesses_for_slot(&self, challenge_id: &ChallengeId, slot_index: Option<usize>) -> CtfResult<Vec<StageWitnessRecord>> {
            self.0.list_stage_witnesses_for_slot(challenge_id, slot_index)
        }
    }

    let srv_s0 = McpServer::new(
        ArcBackend(std::sync::Arc::clone(&shared)),
        ScopedMcpClaims::worker("ws1", "c-iso", "r1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Solver),
    );
    let srv_s1 = McpServer::new(
        ArcBackend(std::sync::Arc::clone(&shared)),
        ScopedMcpClaims::worker("ws1", "c-iso", "r1", 100, 600)
            .with_slot(Some(1), McpWorkerSubrole::Solver),
    );

    let preflight_blocked = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(1)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_plan",
            "arguments": {
                "policy": "strict_math_only",
                "stages": [
                    { "stage_id": "bad_recipe", "kind": "python_recipe", "spec": {} }
                ]
            }
        })),
    });
    assert!(preflight_blocked.error.is_none());
    assert_eq!(
        structured_content(&preflight_blocked)
            .and_then(|v| v.get("saved"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        structured_content(&preflight_blocked)
            .and_then(|v| v.pointer("/preflight/ok"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let save_flat = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(2)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_plan",
            "arguments": {
                "stages": [
                    {
                        "stage_id": "s1",
                        "kind": "modular_linear",
                        "spec": { "q": "11", "A": [[2]], "b": [6] }
                    },
                    {
                        "stage_id": "s2",
                        "depends_on": ["s1"],
                        "kind": "modular_linear",
                        "spec": { "modulus": "11", "matrix": [[3]], "rhs": [9] }
                    }
                ]
            }
        })),
    });
    assert_eq!(
        structured_content(&save_flat)
            .and_then(|v| v.get("saved"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        structured_content(&save_flat)
            .and_then(|v| v.get("plan_id"))
            .and_then(Value::as_str),
        Some("plan-1")
    );
    assert!(structured_content(&save_flat).and_then(|v| v.get("plan")).is_none());

    let s1_inspect = srv_s1.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(3)),
        method: String::from("tools/call"),
        params: Some(json!({ "name": "ctf_stage_plan", "arguments": {} })),
    });
    assert_eq!(
        structured_content(&s1_inspect)
            .and_then(|v| v.get("found"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let v1_ok = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(4)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_verify",
            "arguments": { "stage_id": "s1", "candidate": { "integers": [3] } }
        })),
    });
    let v1_sc = structured_content(&v1_ok);
    assert_eq!(v1_sc.and_then(|v| v.get("verified")).and_then(Value::as_bool), Some(true));
    assert!(v1_sc.and_then(|v| v.get("record")).is_none());
    assert!(v1_sc.and_then(|v| v.get("verdict")).is_none());

    let v1_bad_retry = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(5)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_verify",
            "arguments": { "stage_id": "s1", "candidate": { "x": [4] } }
        })),
    });
    assert_eq!(
        structured_content(&v1_bad_retry)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let inspect_compact = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(6)),
        method: String::from("tools/call"),
        params: Some(json!({ "name": "ctf_stage_plan", "arguments": {} })),
    });
    assert_eq!(
        structured_content(&inspect_compact)
            .and_then(|v| v.pointer("/stage_statuses/0/status"))
            .and_then(Value::as_str),
        Some("verified")
    );
    assert!(
        structured_content(&inspect_compact)
            .and_then(|v| v.get("plan"))
            .is_none()
    );
    assert!(
        structured_content(&inspect_compact)
            .and_then(|v| v.pointer("/witnesses/0/witness"))
            .is_none()
    );

    let inspect_full = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(7)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_plan",
            "arguments": { "include_specs": true, "include_witness_values": true }
        })),
    });
    assert!(
        structured_content(&inspect_full)
            .and_then(|v| v.get("plan"))
            .is_some()
    );
    assert!(
        structured_content(&inspect_full)
            .and_then(|v| v.pointer("/witnesses/0/witness"))
            .is_some()
    );

    let save_new_plan = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(8)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_plan",
            "arguments": {
                "plan_id": "plan-2",
                "stages": [
                    {
                        "stage_id": "s1",
                        "kind": "modular_linear",
                        "spec": { "modulus": "11", "matrix": [[2]], "rhs": [6] }
                    },
                    {
                        "stage_id": "s2",
                        "depends_on": ["s1"],
                        "kind": "modular_linear",
                        "spec": { "modulus": "11", "matrix": [[3]], "rhs": [9] }
                    }
                ]
            }
        })),
    });
    assert_eq!(
        structured_content(&save_new_plan)
            .and_then(|v| v.pointer("/stage_statuses/0/status"))
            .and_then(Value::as_str),
        Some("pending")
    );

    let blocked_by_stale = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(9)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_verify",
            "arguments": { "stage_id": "s2", "candidate": { "x": [3] } }
        })),
    });
    assert_eq!(
        structured_content(&blocked_by_stale)
            .and_then(|v| v.pointer("/feedback/failure_class"))
            .and_then(Value::as_str),
        Some("dependency_unverified")
    );

    let missing_stage = srv_s0.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(10)),
        method: String::from("tools/call"),
        params: Some(json!({
            "name": "ctf_stage_verify",
            "arguments": { "stage_id": "nope", "candidate": {} }
        })),
    });
    assert_eq!(
        missing_stage.error.as_ref().map(|e| e.code),
        Some(ERR_INVALID_PARAMS)
    );
    assert!(
        missing_stage
            .error
            .as_ref()
            .is_some_and(|e| e.message.contains("s1") && e.message.contains("Hint:"))
    );
    Ok(())
}

#[test]
fn single_call_stage_verify_inline_upsert_spec_patch_and_compat_ergonomics() -> CtfResult<()> {
    let backend = InMemoryMcpBackend::default();
    backend.challenges.insert(
        ChallengeId::from("crypto/sub/1"),
        Challenge {
            id: ChallengeId::from("crypto/sub/1"),
            name: String::from("Nested Slash"),
            description: String::from("Flag format is CUSTOMCTF{...}"),
            ..Challenge::default()
        },
    );
    backend.solver_files.insert(
        (
            ChallengeId::from("crypto/sub/1"),
            Some(0),
            String::from("solve.py"),
        ),
        String::from("def solve(secret):\n    print('CUSTOMCTF{' + secret.hex() + '}')\n"),
    );
    backend.triages.insert(
        ChallengeId::from("crypto/sub/1"),
        TriageReport {
            signals: (0..40).map(|i| format!("sig_{i}")).collect(),
            ..TriageReport::default()
        },
    );

    let server = McpServer::new(
        backend,
        ScopedMcpClaims::worker("ws1", "crypto/sub/1", "r1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Solver),
    );

    let one_call_s1 = call_tool(
        &server,
        1,
        "ctf_stage_verify",
        json!({
            "stage_id": "factor_stage",
            "task": { "kind": "partial_factor", "spec": { "n": "143", "require_complete": true } },
            "candidate": { "factors": [{ "prime": "11", "exp": 1 }, { "prime": "13", "exp": 1 }] }
        }),
    );
    assert!(one_call_s1.error.is_none());
    assert_eq!(
        structured_content(&one_call_s1)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let one_call_s2_init = call_tool(
        &server,
        2,
        "ctf_stage_verify",
        json!({
            "stage_id": "mod_stage",
            "depends_on": ["factor_stage"],
            "task": { "type": "modular_linear", "modulus": "7", "A": [[2]], "b": [6] },
            "candidate": { "x": [3] }
        }),
    );
    assert_eq!(
        structured_content(&one_call_s2_init)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let patched_s2 = call_tool(
        &server,
        3,
        "ctf_stage_verify",
        json!({
            "stage_id": "mod_stage",
            "spec_patch": { "modulus": "11", "rhs": [8] },
            "candidate": { "integers": [4] }
        }),
    );
    assert_eq!(
        structured_content(&patched_s2)
            .and_then(|v| v.get("verified"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let v1_esc = call_tool(
        &server,
        4,
        "ctf_escalate_verify",
        json!({
            "task": { "type": "modular_linear", "modulus": 257, "A": [[1, 2], [3, 4]], "b": [5, 11] },
            "candidate": { "integers": [1, 2] }
        }),
    );
    assert_eq!(
        structured_content(&v1_esc)
            .and_then(|v| v.pointer("/verdict/verified"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let pf_both = call_tool(
        &server,
        5,
        "ctf_escalate_preflight",
        json!({
            "task": {
                "id": "t1",
                "kind": "modular_linear",
                "policy": "strict_math_only",
                "spec": { "modulus": 17, "matrix": [[1]], "rhs": [1] }
            },
            "plan": { "bad": true }
        }),
    );
    assert!(pf_both.error.is_none());
    assert_eq!(
        structured_content(&pf_both)
            .and_then(|v| v.pointer("/report/ok"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        structured_content(&pf_both)
            .and_then(|v| v.pointer("/report/policy"))
            .and_then(Value::as_str),
        Some("strict_math_only")
    );

    let verify_default = call_tool(&server, 6, "ctf_verify_solver", json!({}));
    assert!(verify_default.error.is_none());
    let vd_sc = structured_content(&verify_default);
    assert_eq!(
        vd_sc.and_then(|v| v.get("resolved_path")).and_then(Value::as_str),
        Some("slot_0/solve.py")
    );
    assert_eq!(
        vd_sc.and_then(|v| v.get("is_template")).and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        vd_sc.and_then(|v| v.pointer("/audit/clean")).and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        vd_sc
            .and_then(|v| v.get("solver_blake3"))
            .and_then(Value::as_str)
            .is_some_and(|h| h.len() == 64)
    );

    let verify_tmpl = call_tool(
        &server,
        7,
        "ctf_verify_solver",
        json!({ "source_code": "def solve():\n    # TODO implement\n    raise NotImplementedError\n" }),
    );
    assert_eq!(
        structured_content(&verify_tmpl)
            .and_then(|v| v.get("is_template"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        structured_content(&verify_tmpl)
            .and_then(|v| v.pointer("/audit/clean"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let verify_synth = call_tool(
        &server,
        71,
        "ctf_verify_solver",
        json!({
            "source_code": "def solve(secret):\n    print('UNKNOWNPREFIX{' + secret.hex() + '}')\n",
            "flag_regex": r"^[A-Za-z0-9_-]+\{.+\}$"
        }),
    );
    assert_eq!(
        structured_content(&verify_synth)
            .and_then(|v| v.pointer("/audit/clean"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let huge_src = "x = 1\n".repeat(750_000);
    let verify_huge = call_tool(
        &server,
        72,
        "ctf_verify_solver",
        json!({ "source_code": huge_src }),
    );
    assert_eq!(
        verify_huge.error.as_ref().map(|e| e.code),
        Some(ERR_INVALID_PARAMS)
    );

    let kinds_resp = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(8)),
        method: String::from("resources/read"),
        params: Some(json!({ "uri": "ctf://escalate/kinds" })),
    });
    assert!(kinds_resp.error.is_none());
    let kinds_text = kinds_resp
        .result
        .as_ref()
        .and_then(|r| r.pointer("/contents/0/text"))
        .and_then(Value::as_str)
        .unwrap_or("{}");
    let kinds_json: Value =
        serde_json::from_str(kinds_text).map_err(|e| CtfError::internal(e.to_string()))?;
    assert_eq!(
        kinds_json.get("count").and_then(Value::as_u64),
        Some(u64::try_from(crate::escalate::VerifierKind::ALL.len()).unwrap_or(0))
    );
    let kinds_arr = kinds_json
        .get("kinds")
        .and_then(Value::as_array)
        .ok_or_else(|| CtfError::internal("missing kinds array"))?;
    assert_eq!(kinds_arr.len(), 22);
    assert!(
        kinds_arr
            .iter()
            .any(|entry| entry.get("kind").and_then(Value::as_str) == Some("finite_field_system"))
    );
    for entry in kinds_arr {
        assert!(
            entry
                .get("hint")
                .and_then(Value::as_str)
                .is_some_and(|h| !h.is_empty()),
            "missing hint in kinds resource entry: {entry}"
        );
    }

    let slash_res = server.handle_request(JsonRpcRequest {
        jsonrpc: String::from("2.0"),
        id: Some(json!(9)),
        method: String::from("resources/read"),
        params: Some(json!({ "uri": "ctf://challenge/crypto/sub/1/brief" })),
    });
    assert!(slash_res.error.is_none());

    let fact_alias = call_tool(
        &server,
        10,
        "ctf_record_finding",
        json!({ "fact": "modulus is composite" }),
    );
    assert!(fact_alias.error.is_none());
    let fact_two = call_tool(
        &server,
        101,
        "ctf_record_finding",
        json!({ "summary": "second finding" }),
    );
    assert!(fact_two.error.is_none());
    let empty_fact = call_tool(&server, 11, "ctf_record_finding", json!({ "summary": "   " }));
    assert_eq!(empty_fact.error.as_ref().map(|e| e.code), Some(ERR_INVALID_PARAMS));

    let limited = call_tool(&server, 12, "ctf_list_shared_findings", json!({ "limit": 1 }));
    assert_eq!(
        structured_content(&limited)
            .and_then(|v| v.get("total"))
            .and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        structured_content(&limited)
            .and_then(|v| v.get("truncated"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        structured_content(&limited)
            .and_then(|v| v.get("findings"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    let triage_compact = call_tool(&server, 13, "ctf_get_triage", json!({}));
    assert_eq!(
        structured_content(&triage_compact)
            .and_then(|v| v.pointer("/triage/signals"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(24)
    );
    assert_eq!(
        structured_content(&triage_compact)
            .and_then(|v| v.pointer("/triage/truncated"))
            .and_then(Value::as_bool),
        Some(true)
    );
    let triage_full = call_tool(&server, 14, "ctf_get_triage", json!({ "compact": false }));
    assert_eq!(
        structured_content(&triage_full)
            .and_then(|v| v.pointer("/triage/signals"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(40)
    );
    Ok(())
}

#[test]
fn bus_state_records_disproved_directions_only_after_acceptance_or_force_pivot() -> CtfResult<()> {
    let mut state = BotBusState::default();
    let cid = ChallengeId::from("c-bus-disp");
    let _ = state.propose_technique(
        &ProposeTechniqueParams {
            challenge_id: cid.clone(),
            technique_summary: String::from("trial division"),
            expected_complexity: None,
            estimated_seconds: None,
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        },
        100,
    )?;
    let _ = state.submit_scout_verdict(
        &SubmitScoutVerdictParams {
            challenge_id: cid.clone(),
            epoch: 1,
            feasible: false,
            estimated_seconds: None,
            reason: String::from("too slow"),
            evidence: String::from("2048-bit N"),
            suggested_pivot: Some(String::from("Wiener")),
            slot_index: Some(0),
            actor: Some(String::from("scout_0")),
        },
        101,
    )?;
    assert!(state.disproved_directions.is_empty());
    assert!(state.pending_veto_for_slot(Some(0)).is_some());

    let _ = state.respond_veto(
        &RespondVetoParams {
            challenge_id: cid.clone(),
            epoch: None,
            accepted: false,
            proof: Some(String::from("small factor exists")),
            next_technique: None,
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        },
        102,
    )?;
    assert!(state.disproved_directions.is_empty());
    assert!(state.pending_veto_for_slot(Some(0)).is_none());

    let _ = state.respond_veto(
        &RespondVetoParams {
            challenge_id: cid,
            epoch: None,
            accepted: true,
            proof: None,
            next_technique: None,
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        },
        103,
    )?;
    assert_eq!(state.disproved_directions.len(), 1);
    assert_eq!(
        state
            .disproved_directions
            .first()
            .map(|d| d.direction.as_str()),
        Some("trial division")
    );
    Ok(())
}

#[test]
fn record_hypothesis_and_bus_state_accept_optional_disproved_kind() -> CtfResult<()> {
    let server = McpServer::new(
        InMemoryMcpBackend::default(),
        ScopedMcpClaims::worker("ws1", "c-kind", "r1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Solver),
    );

    let legacy = call_tool(
        &server,
        1,
        "ctf_record_hypothesis",
        json!({
            "hypothesis": "padding oracle",
            "evidence": "MAC checked before decrypt"
        }),
    );
    assert!(legacy.error.is_none());
    assert_eq!(
        structured_content(&legacy)
            .and_then(|v| v.get("kind"))
            .and_then(Value::as_str),
        Some("disproved_conditional")
    );
    assert_eq!(
        server
            .backend()
            .hypothesis_kinds
            .get(&(ChallengeId::from("c-kind"), String::from("padding oracle")))
            .map(|v| *v),
        Some(crate::prompt::DisprovedKind::DisprovedConditional)
    );

    let math = call_tool(
        &server,
        2,
        "ctf_record_hypothesis",
        json!({
            "hypothesis": "small e cube root",
            "evidence": "m^3 > N verified symbolically",
            "kind": "disproved_mathematical"
        }),
    );
    assert!(math.error.is_none());
    assert_eq!(
        structured_content(&math)
            .and_then(|v| v.get("kind"))
            .and_then(Value::as_str),
        Some("disproved_mathematical")
    );
    assert_eq!(
        server
            .backend()
            .hypothesis_kinds
            .get(&(ChallengeId::from("c-kind"), String::from("small e cube root")))
            .map(|v| *v),
        Some(crate::prompt::DisprovedKind::DisprovedMathematical)
    );

    let mut bus = BotBusState::default();
    bus.apply_event(BotBusEvent {
        seq: 1,
        epoch: 1,
        challenge_id: ChallengeId::from("c-kind"),
        kind: String::from("dead_end"),
        actor: String::from("slot_0"),
        timestamp_unix: 100,
        payload: json!({
            "hypothesis": "timing leak",
            "reason": "constant time compare",
            "kind": "tried_miss"
        }),
    });
    assert_eq!(
        bus.disproved_directions.first().and_then(|d| d.kind),
        Some(crate::prompt::DisprovedKind::TriedMiss)
    );
    let hints = bus.collect_bus_hints(0, None, None);
    assert!(
        hints
            .peer_delta
            .iter()
            .any(|line| line.contains("[dead_end:tried_miss]"))
    );
    Ok(())
}

#[test]
fn mcp_binary_cache_get_put_merge_path_resolve_and_scout_access() -> CtfResult<()> {
    let dir = tempfile::tempdir().map_err(|e| CtfError::io("tempdir", e))?;
    let bin_bytes = b"\x7fELF\x02\x01\x01\x00fake-binary-payload";
    std::fs::write(dir.path().join("vuln"), bin_bytes)
        .map_err(|e| CtfError::io("write vuln", e))?;
    let expected_hash = blake3::hash(bin_bytes).to_hex().to_string();

    let backend = InMemoryMcpBackend::default();
    backend.challenges.insert(
        ChallengeId::from("c-pwn"),
        Challenge {
            id: ChallengeId::from("c-pwn"),
            name: String::from("Vault"),
            local_dir: Some(dir.path().to_string_lossy().into_owned()),
            ..Challenge::default()
        },
    );

    let solver = McpServer::new(
        backend,
        ScopedMcpClaims::worker("ws1", "c-pwn", "r1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Solver),
    );

    let miss = call_tool(&solver, 1, "ctf_bin_cache_get", json!({ "binary_path": "vuln" }));
    assert!(miss.error.is_none());
    let miss_sc = structured_content(&miss);
    assert_eq!(miss_sc.and_then(|v| v.get("found")).and_then(Value::as_bool), Some(false));
    assert_eq!(
        miss_sc.and_then(|v| v.get("blake3")).and_then(Value::as_str),
        Some(expected_hash.as_str())
    );

    let bad_hash = call_tool(&solver, 2, "ctf_bin_cache_get", json!({ "blake3": "not-hex" }));
    assert_eq!(
        bad_hash.error.as_ref().map(|e| e.code),
        Some(ERR_INVALID_PARAMS)
    );

    let put1 = call_tool(
        &solver,
        3,
        "ctf_bin_cache_put",
        json!({
            "binary_path": "vuln",
            "arch": "x86_64",
            "format": "elf",
            "protections": { "nx": "yes", "pie": "no" },
            "symbols": [{ "name": "win", "address": "0x401234", "kind": "func" }],
            "interesting_strings": ["/bin/sh"],
            "notes": ["stack bof at +0x48"]
        }),
    );
    assert!(put1.error.is_none());
    let put1_sc = structured_content(&put1);
    assert_eq!(put1_sc.and_then(|v| v.get("stored")).and_then(Value::as_bool), Some(true));
    assert_eq!(
        put1_sc.and_then(|v| v.pointer("/outcome/created")).and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        put1_sc.and_then(|v| v.get("binary_name")).and_then(Value::as_str),
        Some("vuln")
    );

    let put2 = call_tool(
        &solver,
        4,
        "ctf_bin_cache_put",
        json!({
            "blake3": format!("blake3:{}", expected_hash.to_ascii_uppercase()),
            "gadgets": [{ "address": "0x401555", "instruction": "pop rdi; ret" }],
            "seccomp_rules": ["deny execve"],
            "notes": ["stack bof at +0x48", "use ORW chain"]
        }),
    );
    assert!(put2.error.is_none());
    let put2_sc = structured_content(&put2);
    assert_eq!(
        put2_sc.and_then(|v| v.pointer("/outcome/created")).and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        put2_sc.and_then(|v| v.pointer("/outcome/gadgets_added")).and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        put2_sc.and_then(|v| v.pointer("/outcome/seccomp_added")).and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        put2_sc.and_then(|v| v.pointer("/outcome/notes_added")).and_then(Value::as_u64),
        Some(1)
    );

    let hit = call_tool(&solver, 5, "ctf_bin_cache_get", json!({ "blake3": expected_hash }));
    assert!(hit.error.is_none());
    let hit_sc = structured_content(&hit);
    assert_eq!(hit_sc.and_then(|v| v.get("found")).and_then(Value::as_bool), Some(true));
    assert_eq!(
        hit_sc.and_then(|v| v.pointer("/entry/symbols/0/name")).and_then(Value::as_str),
        Some("win")
    );
    assert_eq!(
        hit_sc.and_then(|v| v.pointer("/entry/gadgets/0/instruction")).and_then(Value::as_str),
        Some("pop rdi; ret")
    );

    let cross_denied = call_tool(
        &solver,
        6,
        "ctf_bin_cache_get",
        json!({ "challenge_id": "other-chall", "blake3": expected_hash }),
    );
    assert_eq!(
        cross_denied.error.as_ref().map(|e| e.code),
        Some(ERR_FORBIDDEN_SCOPE)
    );

    let scout_backend = InMemoryMcpBackend::default();
    let scout = McpServer::new(
        scout_backend,
        ScopedMcpClaims::worker("ws1", "c-pwn", "r1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Scout),
    );
    assert!(is_tool_allowed_for(
        "ctf_bin_cache_get",
        McpRole::Worker,
        Some(McpWorkerSubrole::Scout)
    ));
    assert!(is_tool_allowed_for(
        "ctf_bin_cache_put",
        McpRole::Worker,
        Some(McpWorkerSubrole::Scout)
    ));
    let scout_put = call_tool(
        &scout,
        7,
        "ctf_bin_cache_put",
        json!({
            "blake3": expected_hash,
            "binary_name": "vuln",
            "notes": ["scout static check"]
        }),
    );
    assert!(scout_put.error.is_none());
    let scout_get = call_tool(
        &scout,
        8,
        "ctf_bin_cache_get",
        json!({ "blake3": expected_hash }),
    );
    assert!(scout_get.error.is_none());
    assert_eq!(
        structured_content(&scout_get)
            .and_then(|v| v.get("found"))
            .and_then(Value::as_bool),
        Some(true)
    );
    Ok(())
}

#[test]
fn mcp_stage_plan_preserves_exec_metadata_and_enforces_strict_preflight() -> CtfResult<()> {
    let backend = InMemoryMcpBackend::default();
    let claims = ScopedMcpClaims::worker("ws1", "c-stage-meta", "r1", 100, 600)
        .with_slot(Some(0), McpWorkerSubrole::Solver);
    let server = McpServer::new(backend, claims);

    let art_hash = blake3::hash(b"artifact-v1").to_hex().to_string();
    let strict_blocked = call_tool(
        &server,
        1,
        "ctf_stage_plan",
        json!({
            "plan": {
                "plan_id": "strict-ew",
                "policy": "strict_math_only",
                "stages": [
                    {
                        "stage_id": "s1",
                        "produces": ["key"],
                        "exec_witness": { "runner": "python3", "harness_relpath": "scratch/h.py" },
                        "kind": "modular_linear",
                        "spec": { "modulus": 17, "matrix": [[1]], "rhs": [2] }
                    }
                ]
            }
        }),
    );
    assert!(strict_blocked.error.is_none());
    assert_eq!(
        structured_content(&strict_blocked)
            .and_then(|v| v.get("saved"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        structured_content(&strict_blocked)
            .and_then(|v| v.pointer("/preflight/ok"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let save_ok = call_tool(
        &server,
        2,
        "ctf_stage_plan",
        json!({
            "plan": {
                "plan_id": "meta-preserve",
                "policy": "truthful_quarantine",
                "stages": [
                    {
                        "stage_id": "s1",
                        "produces": ["k1"],
                        "artifact_blake3": art_hash,
                        "isolated_dispatch": true,
                        "exec_witness": { "runner": "sage", "harness_relpath": "scratch/h.sage" },
                        "kind": "finite_field_system",
                        "spec": {
                            "degree": 8,
                            "irreducible_poly": "0x11b",
                            "matrix": [["0x57"]],
                            "rhs": ["0x83"]
                        }
                    },
                    {
                        "stage_id": "s2",
                        "depends_on": ["s1"],
                        "consumes": ["k1"],
                        "kind": "modular_linear",
                        "spec": { "modulus": 17, "matrix": [[1]], "rhs": [2] }
                    }
                ]
            }
        }),
    );
    assert!(save_ok.error.is_none());
    assert_eq!(
        structured_content(&save_ok)
            .and_then(|v| v.get("saved"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let inspect = call_tool(
        &server,
        3,
        "ctf_stage_plan",
        json!({ "include_specs": true }),
    );
    let sc = structured_content(&inspect);
    assert_eq!(
        sc.and_then(|v| v.pointer("/plan/stages/0/produces/0"))
            .and_then(Value::as_str),
        Some("k1")
    );
    assert_eq!(
        sc.and_then(|v| v.pointer("/plan/stages/0/isolated_dispatch"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        sc.and_then(|v| v.pointer("/plan/stages/0/exec_witness/runner"))
            .and_then(Value::as_str),
        Some("sage")
    );
    assert_eq!(
        sc.and_then(|v| v.pointer("/plan/stages/0/artifact_blake3"))
            .and_then(Value::as_str),
        Some(art_hash.as_str())
    );
    assert_eq!(
        sc.and_then(|v| v.pointer("/plan/stages/1/consumes/0"))
            .and_then(Value::as_str),
        Some("k1")
    );
    Ok(())
}

#[test]
fn bus_state_preserves_suggested_pivot_across_veto_events_and_summaries() -> CtfResult<()> {
    let parsed = super::bus_state::BusVetoEventPayload::from_value(&json!({
        "feasible": false,
        "reason": "keyspace 2^96 infeasible",
        "evidence": "full random 96-bit salt",
        "suggested_pivot": "  recover nonce bias via LLL  ",
        "slot_index": 0
    }));
    assert_eq!(
        parsed.suggested_pivot.as_deref(),
        Some("recover nonce bias via LLL")
    );

    let parsed_missing = super::bus_state::BusVetoEventPayload::from_value(&json!({
        "feasible": false,
        "reason": "dead end",
        "evidence": "proof"
    }));
    assert!(parsed_missing.suggested_pivot.is_none());

    let mut state = BotBusState::default();
    let cid = ChallengeId::from("c-pivot");
    let _ = state.propose_technique(
        &ProposeTechniqueParams {
            challenge_id: cid.clone(),
            technique_summary: String::from("brute force salt"),
            expected_complexity: None,
            estimated_seconds: None,
            slot_index: Some(0),
            actor: Some(String::from("slot_0")),
        },
        100,
    )?;
    let _ = state.submit_scout_verdict(
        &SubmitScoutVerdictParams {
            challenge_id: cid.clone(),
            epoch: 1,
            feasible: false,
            estimated_seconds: None,
            reason: String::from("infeasible brute force"),
            evidence: String::from("96-bit entropy"),
            suggested_pivot: Some(String::from("use Coppersmith on short pad")),
            slot_index: Some(0),
            actor: Some(String::from("scout_0")),
        },
        101,
    )?;

    let veto = state
        .active_veto_for_slot(Some(0))
        .ok_or_else(|| CtfError::internal("expected active veto"))?;
    assert_eq!(
        veto.suggested_pivot.as_deref(),
        Some("use Coppersmith on short pad")
    );
    let summary = super::bus_state::format_veto_notice_summary(&veto);
    assert!(summary.contains("use Coppersmith on short pad"));

    let hints = state.collect_bus_hints(0, Some("slot_0"), Some(0));
    assert!(
        hints
            .peer_delta
            .iter()
            .any(|line| line.contains("use Coppersmith on short pad")),
        "expected suggested_pivot in peer_delta: {:?}",
        hints.peer_delta
    );

    state.apply_event(BotBusEvent {
        seq: 10,
        epoch: 1,
        challenge_id: cid.clone(),
        kind: String::from("veto_issued"),
        actor: String::from("scout_0"),
        timestamp_unix: 102,
        payload: json!({
            "slot_index": 0,
            "reason": "redundant attempt",
            "evidence": "checked",
            "suggested_pivot": "inspect /admin SSRF"
        }),
    });
    let hints2 = state.collect_bus_hints(2, Some("slot_0"), Some(0));
    assert!(
        hints2
            .peer_delta
            .iter()
            .any(|line| line.contains("[veto_issued ep=1]") && line.contains("inspect /admin SSRF")),
        "expected veto_issued pivot in peer_delta: {:?}",
        hints2.peer_delta
    );

    state.apply_event(BotBusEvent {
        seq: 11,
        epoch: 1,
        challenge_id: cid,
        kind: String::from("force_pivot"),
        actor: String::from("orchestrator"),
        timestamp_unix: 103,
        payload: json!({
            "slot_index": 0,
            "reason": "timeout",
            "suggested_pivot": "switch to heap feng shui"
        }),
    });
    let hints3 = state.collect_bus_hints(10, Some("slot_0"), Some(0));
    assert!(
        hints3
            .peer_delta
            .iter()
            .any(|line| line.contains("[force_pivot ep=1]")
                && line.contains("switch to heap feng shui")),
        "expected force_pivot suggested_pivot in peer_delta: {:?}",
        hints3.peer_delta
    );
    Ok(())
}

#[test]
fn mcp_verify_solver_live_modes_isolated_full_and_ast_fast_fail() -> CtfResult<()> {
    let dir = crate::sandbox::create_ssd_tempdir("ctf-mcp-live-test-", None)
        .map_err(|e| CtfError::io("tempdir", e))?;
    let hex_flag: String = "CTF{mcp_live_ok}"
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(dir.path().join("cipher.hex"), &hex_flag)
        .map_err(|e| CtfError::io("write cipher.hex", e))?;
    std::fs::write(dir.path().join("flag.txt"), "CTF{must_not_read}\n")
        .map_err(|e| CtfError::io("write flag.txt", e))?;

    let backend = InMemoryMcpBackend::default();
    backend.challenges.insert(
        ChallengeId::from("c-live"),
        Challenge {
            id: ChallengeId::from("c-live"),
            name: String::from("Live Verify"),
            description: String::from("Flag format is CTF{...}"),
            local_dir: Some(dir.path().to_string_lossy().into_owned()),
            ..Challenge::default()
        },
    );

    let server = McpServer::new(
        backend,
        ScopedMcpClaims::worker("ws1", "c-live", "r1", 100, 600)
            .with_slot(Some(0), McpWorkerSubrole::Solver),
    );

    let bad_mode = call_tool(
        &server,
        1,
        "ctf_verify_solver",
        json!({ "mode": "bogus", "source_code": "print(1)\n" }),
    );
    assert_eq!(
        bad_mode.error.as_ref().map(|e| e.code),
        Some(ERR_INVALID_PARAMS)
    );

    let ast_fail = call_tool(
        &server,
        2,
        "ctf_verify_solver",
        json!({
            "mode": "isolated",
            "source_code": "print('CTF{hardcoded_mcp_cheat}')\n"
        }),
    );
    assert!(ast_fail.error.is_none());
    let ast_sc = structured_content(&ast_fail);
    assert_eq!(ast_sc.and_then(|v| v.get("passed")).and_then(Value::as_bool), Some(false));
    assert_eq!(ast_sc.and_then(|v| v.get("mode")).and_then(Value::as_str), Some("isolated"));
    assert_eq!(
        ast_sc
            .and_then(|v| v.pointer("/diagnosis/kind"))
            .and_then(Value::as_str),
        Some("ast_violation")
    );

    let crash_resp = call_tool(
        &server,
        3,
        "ctf_verify_solver",
        json!({
            "mode": "isolated",
            "timeout_secs": 10,
            "source_code": "raise ValueError('bad_mcp_val')\n"
        }),
    );
    assert!(crash_resp.error.is_none());
    let crash_sc = structured_content(&crash_resp);
    assert_eq!(crash_sc.and_then(|v| v.get("passed")).and_then(Value::as_bool), Some(false));
    assert_eq!(
        crash_sc
            .and_then(|v| v.get("flag_detected"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        crash_sc
            .and_then(|v| v.pointer("/diagnosis/kind"))
            .and_then(Value::as_str),
        Some("isolated_runtime_error")
    );
    assert!(
        crash_sc
            .and_then(|v| v.pointer("/diagnosis/stderr_excerpt"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("bad_mcp_val"))
    );

    let mismatch_resp = call_tool(
        &server,
        4,
        "ctf_verify_solver",
        json!({
            "mode": "isolated",
            "timeout_secs": 10,
            "source_code": "print('almost_flag_output')\n"
        }),
    );
    assert!(mismatch_resp.error.is_none());
    let mis_sc = structured_content(&mismatch_resp);
    assert_eq!(mis_sc.and_then(|v| v.get("passed")).and_then(Value::as_bool), Some(false));
    assert_eq!(
        mis_sc
            .and_then(|v| v.pointer("/diagnosis/kind"))
            .and_then(Value::as_str),
        Some("flag_format_mismatch")
    );
    assert!(
        mis_sc
            .and_then(|v| v.pointer("/diagnosis/stdout_excerpt"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("almost_flag_output"))
    );

    let good_src =
        "raw = open('cipher.hex').read().strip()\nprint(bytes.fromhex(raw).decode())\n";
    let iso_ok = call_tool(
        &server,
        5,
        "ctf_verify_solver",
        json!({
            "mode": "isolated",
            "timeout_secs": 15,
            "source_code": good_src
        }),
    );
    assert!(iso_ok.error.is_none());
    let iso_sc = structured_content(&iso_ok);
    assert_eq!(iso_sc.and_then(|v| v.get("passed")).and_then(Value::as_bool), Some(true));
    assert_eq!(
        iso_sc
            .and_then(|v| v.get("flag_detected"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(iso_sc.and_then(|v| v.get("diagnosis")).is_some_and(Value::is_null));
    assert!(
        iso_sc
            .and_then(|v| v.get("summary"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("CTF{mcp_live_ok}"))
    );

    let full_ok = call_tool(
        &server,
        6,
        "ctf_verify_solver",
        json!({
            "mode": "full",
            "timeout_secs": 15,
            "source_code": good_src
        }),
    );
    assert!(full_ok.error.is_none());
    let full_sc = structured_content(&full_ok);
    assert_eq!(full_sc.and_then(|v| v.get("passed")).and_then(Value::as_bool), Some(true));
    assert_eq!(full_sc.and_then(|v| v.get("mode")).and_then(Value::as_str), Some("full"));
    assert_eq!(
        full_sc
            .and_then(|v| v.get("flag_detected"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let cf_fail = call_tool(
        &server,
        7,
        "ctf_verify_solver",
        json!({
            "mode": "full",
            "timeout_secs": 15,
            "source_code": "n = sum(range(10))\nprint('CTF{' + f'const_{n}' + '}')\n"
        }),
    );
    assert!(cf_fail.error.is_none());
    let cf_sc = structured_content(&cf_fail);
    assert_eq!(cf_sc.and_then(|v| v.get("passed")).and_then(Value::as_bool), Some(false));
    assert_eq!(
        cf_sc
            .and_then(|v| v.pointer("/diagnosis/kind"))
            .and_then(Value::as_str),
        Some("counterfactual_input_independent")
    );

    let req = super::server::LiveVerifyRequest {
        solver_path: dir.path().join("solve.py"),
        challenge_dir: dir.path().to_path_buf(),
        mode: String::from("isolated"),
        timeout_secs: Some(15),
    };
    let req_json = serde_json::to_value(&req).map_err(|e| CtfError::internal(e.to_string()))?;
    let roundtrip: super::server::LiveVerifyRequest =
        serde_json::from_value(req_json).map_err(|e| CtfError::internal(e.to_string()))?;
    assert_eq!(roundtrip, req);
    Ok(())
}
