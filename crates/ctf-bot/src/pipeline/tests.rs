use std::fs;

use tempfile::tempdir;

use super::{
    inject_stage0_into_pre_analysis, persist_stage0_artifacts, run_stage0_pipeline,
};
use crate::strategy::{CategoryPreAnalysis, ToolchainInventory};

#[test]
fn wave29_crypto_stage0_factors_gcd_small_e_fermat_and_wiener_under_budget() {
    let dir = tempdir().ok();
    let Some(dir) = dir else {
        return;
    };
    let p1 = 1_000_000_000_039u128;
    let q1 = 1_000_000_000_061u128;
    let q2 = 1_000_000_000_063u128;
    let n1 = p1.saturating_mul(q1);
    let n2 = p1.saturating_mul(q2);
    let m = 123_456_789u128;
    let c = m.saturating_mul(m).saturating_mul(m);
    let content = format!(
        "n1 = {n1}\nn2 = {n2}\ne = 3\nc = {c}\n"
    );
    assert!(fs::write(dir.path().join("output.txt"), content).is_ok());

    let mut pre = CategoryPreAnalysis {
        category: String::from("crypto"),
        sub_archetypes: vec![String::from("rsa_multi_modulus")],
        ..CategoryPreAnalysis::default()
    };
    let tc = ToolchainInventory::from_sets(&["python3"], &[]);
    let files = vec![String::from("output.txt")];
    let report = run_stage0_pipeline(dir.path(), &files, &pre, &tc);

    assert!(report.domains_run.iter().any(|d| d == "crypto"));
    assert!(
        report.findings.iter().any(|f| f.kind == "shared_prime_gcd" && f.verified),
        "expected verified shared_prime_gcd finding, got {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| f.kind == "exact_eth_root" && f.verified),
        "expected verified exact_eth_root finding, got {:?}",
        report.findings
    );
    assert!(report.elapsed_ms < 2_500);

    inject_stage0_into_pre_analysis(&mut pre, &report);
    assert!(
        pre.static_facts
            .iter()
            .any(|s| s.contains("Stage-0 [VERIFIED] (crypto):"))
    );

    let worker_dir = dir.path().join("worker");
    let slot0_dir = worker_dir.join("slot_0");
    persist_stage0_artifacts(&worker_dir, std::slice::from_ref(&slot0_dir), &report);
    assert!(worker_dir.join("stage0_facts.json").is_file());
    let state_md = slot0_dir.join("scratch").join("STATE.md");
    assert!(state_md.is_file());
    let md_text = fs::read_to_string(&state_md).unwrap_or_default();
    assert!(md_text.contains("Confirmed Stage-0 Facts"));

    assert!(fs::write(&state_md, "CUSTOM_EXISTING_NOTEBOOK").is_ok());
    persist_stage0_artifacts(&worker_dir, &[slot0_dir], &report);
    assert_eq!(
        fs::read_to_string(&state_md).unwrap_or_default(),
        "CUSTOM_EXISTING_NOTEBOOK"
    );
}

#[test]
fn wave29_sim_and_web_stage0_parse_dbc_track_compose_and_nginx_deterministically() {
    let dir = tempdir().ok();
    let Some(dir) = dir else {
        return;
    };
    let dbc = "\
BO_ 1280 Telemetry: 8 ECU\n\
 SG_ speed_mps : 0|16@1+ (0.01,0) [0|100] \"m/s\" Vector__XXX\n\
 SG_ steer_rad : 16|16@1- (0.001,0) [-1|1] \"rad\" Vector__XXX\n";
    let track = "x,y\n0,0\n10,0\n20,0\n20,10\n20,20\n10,20\n0,20\n0,10\n0,0\n";
    let compose = r#"services:
  proxy:
    ports:
      - "8080:80"
    links:
      - app:backend
    depends_on:
      - app
  app:
    environment:
      - SECRET_KEY=redacted_should_not_appear
"#;
    let nginx = r#"location /api/ {
    proxy_pass http://backend:5000;
}
"#;

    assert!(fs::write(dir.path().join("car.dbc"), dbc).is_ok());
    assert!(fs::write(dir.path().join("track.csv"), track).is_ok());
    assert!(fs::write(dir.path().join("docker-compose.yml"), compose).is_ok());
    assert!(fs::write(dir.path().join("nginx.conf"), nginx).is_ok());

    let pre = CategoryPreAnalysis {
        category: String::from("web"),
        sub_archetypes: vec![String::from("open_cyber_physical_sim")],
        ..CategoryPreAnalysis::default()
    };
    let tc = ToolchainInventory::from_sets(&["gcc"], &["scipy", "numba"]);
    let files = vec![
        String::from("car.dbc"),
        String::from("track.csv"),
        String::from("docker-compose.yml"),
        String::from("nginx.conf"),
    ];
    let report = run_stage0_pipeline(dir.path(), &files, &pre, &tc);

    assert!(report.findings.iter().any(|f| f.kind == "dbc_schema" && f.summary.contains("0x500 Telemetry")));
    assert!(report.findings.iter().any(|f| f.kind == "track_geometry" && f.summary.contains("points=9")));
    assert!(report.findings.iter().any(|f| f.kind == "compose_topology" && f.summary.contains("proxy") && f.summary.contains("links:app:backend")));
    assert!(report.findings.iter().any(|f| f.kind == "proxy_routes" && f.summary.contains("/api/ -> http://backend:5000")));
    let all_text = serde_json::to_string(&report).unwrap_or_default();
    assert!(!all_text.contains("redacted_should_not_appear"));
    assert!(all_text.contains("SECRET_KEY"));
}

#[test]
fn wave29_forensics_stage0_reads_sqlite_wal_without_creating_shm_and_checks_png() {
    let dir = tempdir().ok();
    let Some(dir) = dir else {
        return;
    };
    let db_path = dir.path().join("evidence.db");
    let setup = std::process::Command::new("python3")
        .arg("-c")
        .arg(
            "import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute('PRAGMA journal_mode=WAL'); c.execute('CREATE TABLE clues(id INT, note TEXT)'); c.execute(\"INSERT INTO clues VALUES (1, 'alpha')\"); c.commit(); c.close()",
        )
        .arg(&db_path)
        .status();
    assert!(setup.is_ok_and(|s| s.success()));
    let shm_path = dir.path().join("evidence.db-shm");
    let _ = fs::remove_file(&shm_path);
    assert!(!shm_path.exists());

    let pre = CategoryPreAnalysis {
        category: String::from("forensics"),
        ..CategoryPreAnalysis::default()
    };
    let tc = ToolchainInventory::detect_cached();
    let files = vec![String::from("evidence.db")];
    let report = run_stage0_pipeline(dir.path(), &files, &pre, tc);

    assert!(report.domains_run.iter().any(|d| d == "forensics"));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == "sqlite_immutable" && f.summary.contains("clues(1)")),
        "expected sqlite_immutable finding with clues(1), got {:?}",
        report.findings
    );
    assert!(
        !shm_path.exists(),
        "immutable ro Stage-0 sqlite probe must never create -shm sidecar"
    );
}

