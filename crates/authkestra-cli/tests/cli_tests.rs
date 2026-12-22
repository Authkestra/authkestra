use authkestra_cli::add::AddTarget;
use authkestra_cli::config::{
    AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend,
};
use authkestra_cli::prompt::{prompt_add, prompt_config};
use authkestra_cli::templates::{render_auth_rs, render_cargo_toml, render_init_files, render_new_files};
use authkestra_cli::write_files;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

#[test]
fn feature_resolution_handles_actix_macros_and_sql_mcp_memory() {
    let cfg = ProjectConfig {
        framework: Framework::Actix,
        mode: AuthMode::Sessions,
        store: StoreBackend::Postgres,
        auth_methods: vec![AuthMethod::Github, AuthMethod::Webauthn],
        capabilities: vec![Capability::Mcp],
    };
    let feats = cfg.cargo_features();
    assert!(feats.contains(&"actix"));
    assert!(feats.contains(&"macros"));
    assert!(feats.contains(&"sql-postgres"));
    assert!(feats.contains(&"memory"));
    assert!(feats.contains(&"github"));
    assert!(feats.contains(&"webauthn"));
    assert!(feats.contains(&"mcp"));
}

#[test]
fn cargo_add_includes_store_sqlx_for_op_with_sql() {
    let cfg = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Both,
        store: StoreBackend::Sqlite,
        auth_methods: vec![],
        capabilities: vec![Capability::Op],
    };
    let cmd = cfg.cargo_add_command();
    assert!(cmd.contains("cargo add authkestra --features axum,sql-sqlite,op"));
    assert!(cmd.contains("cargo add authkestra-store-sqlx --features sqlite"));
}

#[test]
fn prompt_parses_interactive_selections_and_defaults() {
    let input = "2\n3\n3\n1,5\n1,2\n";
    let mut reader = Cursor::new(input);
    let mut out = Vec::new();
    let cfg = prompt_config(&mut reader, &mut out).expect("prompt should succeed");
    assert_eq!(cfg.framework, Framework::Actix);
    assert_eq!(cfg.mode, AuthMode::Both);
    assert_eq!(cfg.store, StoreBackend::Postgres);
    assert_eq!(cfg.auth_methods, vec![AuthMethod::Github, AuthMethod::Webauthn]);
    assert_eq!(cfg.capabilities, vec![Capability::Mcp, Capability::Policy]);

    let mut default_reader = Cursor::new("\n\n\n\n\n");
    let mut out2 = Vec::new();
    let def_cfg = prompt_config(&mut default_reader, &mut out2).expect("default prompt");
    assert_eq!(def_cfg, ProjectConfig::default());
}

#[test]
fn generated_state_derives_include_facade_crate_anchor() {
    let axum_cfg = ProjectConfig {
        framework: Framework::Axum,
        ..Default::default()
    };
    assert!(render_auth_rs(&axum_cfg).contains("#[authkestra(crate = ::authkestra::axum)]"));

    let actix_cfg = ProjectConfig {
        framework: Framework::Actix,
        ..Default::default()
    };
    assert!(render_auth_rs(&actix_cfg).contains("#[authkestra(crate = ::authkestra::actix)]"));
}

#[test]
fn write_files_respects_dry_run_and_force() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ProjectConfig::default();
    let files = render_init_files(&cfg);

    let dry = write_files(tmp.path(), &files, true, false).unwrap();
    assert_eq!(dry.written.len(), 2);
    assert!(!tmp.path().join("src/auth.rs").exists());

    write_files(tmp.path(), &files, false, false).unwrap();
    assert!(tmp.path().join("src/auth.rs").exists());
    assert!(tmp.path().join(".env.example").exists());

    let err = write_files(tmp.path(), &files, false, false).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    write_files(tmp.path(), &files, false, true).unwrap();
}

#[test]
fn render_new_files_uses_path_override_and_includes_manifest() {
    let cfg = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Sessions,
        store: StoreBackend::Memory,
        auth_methods: vec![AuthMethod::Github],
        capabilities: vec![Capability::Mcp],
    };
    let files = render_new_files("demo-app", &cfg, Some(Path::new("/abs/crates/authkestra")));
    let paths: Vec<_> = files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        vec!["Cargo.toml", "src/main.rs", "src/auth.rs", ".env.example", "README.md"]
    );
    let cargo = render_cargo_toml("demo-app", &cfg, Some(Path::new("/abs/crates/authkestra")));
    assert!(cargo.contains("path = \"/abs/crates/authkestra\""));
    assert!(cargo.contains("tower-cookies = \"0.11\""));
}

#[test]
fn cli_binary_features_and_init_dry_run() {
    let bin = env!("CARGO_BIN_EXE_ak");
    let out = Command::new(bin)
        .args([
            "features",
            "--framework",
            "actix",
            "--mode",
            "sessions",
            "--store",
            "redis",
            "--auth",
            "google",
            "--cap",
            "mcp",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.trim(),
        "cargo add authkestra --features actix,macros,redis,memory,google,mcp"
    );

    let tmp = tempfile::tempdir().unwrap();
    let init_out = Command::new(bin)
        .args([
            "init",
            "--framework",
            "axum",
            "--mode",
            "stateless",
            "--store",
            "memory",
            "--auth",
            "github",
            "--dry-run",
            "--dir",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success());
    let init_stdout = String::from_utf8(init_out.stdout).unwrap();
    assert!(init_stdout.contains("Dry run"));
    assert!(!tmp.path().join("src/auth.rs").exists());
}

#[test]
fn prompt_add_supports_numbers_names_and_recaps() {
    let input = "webauthn,2\n2\n";
    let mut reader = Cursor::new(input);
    let mut out = Vec::new();
    let (items, fw) = prompt_add(&mut reader, &mut out, Framework::Axum).expect("prompt_add");
    assert_eq!(items, vec![AddTarget::Webauthn, AddTarget::Mcp]);
    assert_eq!(fw, Framework::Actix);
    let printed = String::from_utf8(out).unwrap();
    assert!(printed.contains("[1/2]"));
    assert!(printed.contains("[2/2]"));
}

#[test]
fn prompt_config_prints_numbered_steps_and_summary() {
    let input = "\n\n\n\n\n";
    let mut reader = Cursor::new(input);
    let mut out = Vec::new();
    let _ = prompt_config(&mut reader, &mut out).expect("prompt_config");
    let printed = String::from_utf8(out).unwrap();
    assert!(printed.contains("[1/5] HTTP framework"));
    assert!(printed.contains("[5/5] Capabilities"));
    assert!(printed.contains("✔ Framework"));
    assert!(printed.contains("✔ Capabilities"));
}

#[test]
fn cli_binary_add_outputs_features_env_and_snippet() {
    let bin = env!("CARGO_BIN_EXE_ak");
    let out = Command::new(bin)
        .args(["add", "webauthn", "mcp", "--framework", "axum"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("cargo add authkestra --features axum,webauthn,mcp,memory"));
    assert!(stdout.contains("WEBAUTHN_RP_ID=localhost"));
    assert!(stdout.contains("mcp_axum_router"));
}
