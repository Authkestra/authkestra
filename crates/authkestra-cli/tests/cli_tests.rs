use authkestra_cli::add::{build_add_plan, detect_framework, AddTarget};
use authkestra_cli::config::{
    AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend,
};
use authkestra_cli::probe::{
    render_gitignore, sanitize_crate_name, validate_package_name, ProjectProbe,
};
use authkestra_cli::prompt::{prompt_add, prompt_config};
use authkestra_cli::templates::{
    render_auth_files, render_auth_mod_rs, render_cargo_toml, render_config_rs, render_env_example,
    render_init_files, render_main_rs, render_new_files, render_readme, render_routes_rs,
    render_store_rs, GeneratedFile,
};
use authkestra_cli::tui::{
    detect_crate_name, format_collapsed_fitted, format_collapsed_line, format_option_row_fitted,
    format_question_line, format_rail_line, print_intro, print_outro_init,
    print_outro_wizard_with_conflicts, truncate_to_width, viewport_window,
};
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
fn cargo_add_includes_store_sqlx_for_op_with_sql_and_jsonwebtoken_for_ssf() {
    let cfg = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Both,
        store: StoreBackend::Sqlite,
        auth_methods: vec![],
        capabilities: vec![Capability::Op, Capability::Policy, Capability::Ssf],
    };
    let cmd = cfg.cargo_add_command();
    assert!(cmd.contains("cargo add authkestra --features axum,sql-sqlite,resource,op,policy,ssf"));
    assert!(cmd.contains("cargo add authkestra-store-sqlx --features sqlite"));
    assert!(cmd.contains("cargo add jsonwebtoken --features rust_crypto"));
}

#[test]
fn existing_project_sql_init_suggests_direct_dependencies() {
    for store in [
        StoreBackend::Sqlite,
        StoreBackend::Postgres,
        StoreBackend::Mysql,
    ] {
        let cfg = ProjectConfig {
            framework: Framework::Axum,
            mode: AuthMode::Sessions,
            store,
            ..Default::default()
        };
        assert!(render_store_rs(&cfg).contains("time::OffsetDateTime::now_utc()"));
        let cmd = cfg.cargo_add_command();
        let driver = store.sqlx_driver().unwrap();
        assert!(cmd.contains(&format!(
            "cargo add sqlx@0.8 --features runtime-tokio,{driver},time,json"
        )));
        assert!(cmd.contains("cargo add async-trait@0.1"));
        assert!(cmd.contains("cargo add time@0.3"));

        let tmp = tempfile::tempdir().unwrap();
        let manifest = "[package]\nname = \"existing-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nchrono = \"0.4\"\n";
        std::fs::write(tmp.path().join("Cargo.toml"), manifest).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_ak"))
            .args([
                "init",
                "--dir",
                tmp.path().to_str().unwrap(),
                "--framework",
                "axum",
                "--mode",
                "sessions",
                "--store",
                store.as_str(),
                "--yes",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains(&format!(
            "cargo add sqlx@0.8 --features runtime-tokio,{driver},time,json"
        )));
        assert!(stdout.contains("cargo add async-trait@0.1"));
        assert!(stdout.contains("cargo add time@0.3"));
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("Cargo.toml")).unwrap(),
            manifest
        );
    }
    let cfg = ProjectConfig {
        store: StoreBackend::Memory,
        ..Default::default()
    };
    let cmd = cfg.cargo_add_command();
    assert!(!cmd.contains("cargo add sqlx@"));
    assert!(!cmd.contains("cargo add async-trait@"));
    assert!(!cmd.contains("cargo add time@0.3"));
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
    assert_eq!(
        cfg.auth_methods,
        vec![AuthMethod::Github, AuthMethod::Webauthn]
    );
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
    assert!(render_auth_mod_rs(&axum_cfg).contains("#[authkestra(crate = ::authkestra::axum)]"));

    let actix_cfg = ProjectConfig {
        framework: Framework::Actix,
        ..Default::default()
    };
    assert!(render_auth_mod_rs(&actix_cfg).contains("#[authkestra(crate = ::authkestra::actix)]"));
}

#[test]
fn write_files_respects_dry_run_and_force() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = ProjectConfig::default();
    let files = render_init_files(&cfg);

    let dry = write_files(tmp.path(), &files, true, false).unwrap();
    assert_eq!(dry.written.len(), 5);
    assert!(!tmp.path().join("src/auth/mod.rs").exists());

    write_files(tmp.path(), &files, false, false).unwrap();
    assert!(tmp.path().join("src/auth/mod.rs").exists());
    assert!(tmp.path().join("src/auth/config.rs").exists());
    assert!(tmp.path().join("src/auth/store.rs").exists());
    assert!(tmp.path().join("src/auth/routes.rs").exists());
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
        vec![
            "Cargo.toml",
            "src/main.rs",
            "src/auth/mod.rs",
            "src/auth/config.rs",
            "src/auth/store.rs",
            "src/auth/routes.rs",
            ".env.example",
            "README.md"
        ]
    );
    let cargo = render_cargo_toml("demo-app", &cfg, Some(Path::new("/abs/crates/authkestra")));
    assert!(cargo.contains("path = \"/abs/crates/authkestra\""));
    assert!(cargo.contains("tower-cookies = \"0.11\""));

    let engine_only = ProjectConfig {
        framework: Framework::None,
        ..cfg
    };
    let engine_paths: Vec<_> = render_auth_files(&engine_only)
        .into_iter()
        .map(|f| f.path)
        .collect();
    assert_eq!(
        engine_paths,
        vec!["src/auth/mod.rs", "src/auth/config.rs", "src/auth/store.rs"]
    );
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
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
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
    assert!(!tmp.path().join("src/auth/mod.rs").exists());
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
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("cargo add authkestra --features axum,webauthn,mcp,memory"));
    assert!(stdout.contains("WEBAUTHN_RP_ID=localhost"));
    assert!(stdout.contains("mcp_axum_router"));
}

#[test]
fn tui_helpers_truncate_format_and_window_cleanly() {
    assert_eq!(truncate_to_width("hello", 10), "hello");
    assert_eq!(truncate_to_width("hello world", 8), "hello...");
    assert_eq!(truncate_to_width("abc", 2), "..");
    assert_eq!(
        format_collapsed_line("Store", "PostgreSQL (sqlx)"),
        "◇  Store · PostgreSQL (sqlx)"
    );

    assert_eq!(viewport_window(5, 2, 8), (0, 5));
    assert_eq!(viewport_window(19, 0, 8), (0, 8));
    assert_eq!(viewport_window(19, 10, 8), (6, 14));
    assert_eq!(viewport_window(19, 18, 8), (11, 19));
}

#[test]
fn tui_detect_crate_name_and_rail_output() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(detect_crate_name(tmp.path()), None);
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"acme-api\"\nversion = \"0.1.0\"\n\n[dependencies]\nname = \"not-me\"\n",
    )
    .unwrap();
    assert_eq!(detect_crate_name(tmp.path()), Some("acme-api".to_string()));

    std::env::set_var("NO_COLOR", "1");
    let mut buf = Vec::new();
    print_intro(&mut buf, "Detected existing Cargo.toml (acme-api)").unwrap();
    print_outro_init(
        &mut buf,
        &[tmp.path().join("src/auth/mod.rs")],
        "cargo add authkestra --features axum,memory",
        true,
    )
    .unwrap();
    std::env::remove_var("NO_COLOR");
    let rendered = String::from_utf8(buf).unwrap();
    assert!(rendered.contains("authkestra v0.16"));
    assert!(rendered.contains("Detected existing Cargo.toml (acme-api)"));
    assert!(rendered.contains("Dry run"));
    assert!(rendered.contains("cargo add authkestra --features axum,memory"));
}

#[test]
fn probe_detects_all_four_states_and_parent_git_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // 1. Neither Cargo nor Git
    let p_none = ProjectProbe::inspect(root);
    assert!(!p_none.has_cargo_toml);
    assert!(!p_none.has_git_repo);
    assert!(!p_none.has_gitignore);
    assert_eq!(
        p_none.summary_line(false, None),
        "No Cargo.toml · No Git repo"
    );

    // 2. Cargo only
    std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo-svc\"\n").unwrap();
    let p_cargo = ProjectProbe::inspect(root);
    assert!(p_cargo.has_cargo_toml);
    assert_eq!(p_cargo.crate_name.as_deref(), Some("demo-svc"));
    assert!(!p_cargo.has_git_repo);
    assert_eq!(
        p_cargo.summary_line(false, None),
        "Detected Cargo.toml (demo-svc) · No Git repo"
    );

    // 3. Cargo + Git + .gitignore
    std::fs::create_dir(root.join(".git")).unwrap();
    std::fs::write(root.join(".gitignore"), "/target\n").unwrap();
    let p_both = ProjectProbe::inspect(root);
    assert!(p_both.has_cargo_toml);
    assert!(p_both.has_git_repo);
    assert!(p_both.has_gitignore);
    assert_eq!(
        p_both.summary_line(false, None),
        "Detected Cargo.toml (demo-svc) · Git repo"
    );

    // 4. Nested directory with no Cargo.toml inside parent Git repo
    let sub = root.join("services/api");
    std::fs::create_dir_all(&sub).unwrap();
    let p_git_only = ProjectProbe::inspect(&sub);
    assert!(!p_git_only.has_cargo_toml);
    assert!(p_git_only.has_git_repo);
    assert_eq!(
        p_git_only.summary_line(false, None),
        "No Cargo.toml · Git repo"
    );
    assert_eq!(
        p_git_only.summary_line(true, Some("api")),
        "Scaffolding new crate (api) · Inside existing Git repo"
    );

    assert_eq!(
        sanitize_crate_name(Path::new("/tmp/My App.API")),
        "my-app-api"
    );
    assert_eq!(sanitize_crate_name(Path::new("/tmp/123api")), "app-123api");
}

#[test]
fn cli_init_cargo_and_git_flags_initialize_full_repo() {
    let bin = env!("CARGO_BIN_EXE_ak");
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(bin)
        .args([
            "init",
            "--cargo-init",
            "--git",
            "--yes",
            "--dir",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp.path().join("Cargo.toml").is_file());
    assert!(tmp.path().join("src/main.rs").is_file());
    assert!(tmp.path().join("src/auth/mod.rs").is_file());
    assert!(tmp.path().join("src/auth/config.rs").is_file());
    assert!(tmp.path().join("src/auth/store.rs").is_file());
    assert!(tmp.path().join("src/auth/routes.rs").is_file());
    assert!(tmp.path().join(".env.example").is_file());
    assert!(tmp.path().join(".gitignore").is_file());
    assert!(tmp.path().join(".git").is_dir());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Initialized Git repository"));
}

#[test]
fn detect_framework_ignores_comments_and_inspects_manifest_declarations() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n# previously used actix-web\n[dependencies]\naxum = \"0.8\"\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::Axum);

    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n[dependencies]\nauthkestra = { version = \"0.16\", features = [\"actix\"] }\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::Actix);

    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\ndescription = \"not axum or actix-web\"\n[dependencies]\nserde = \"1\"\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::None);

    // Target-specific dependencies should also be checked.
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n[target.'cfg(unix)'.dependencies]\nactix-web = \"4\"\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::Actix);

    // Renamed dependencies via `package = "..."` should also be detected.
    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n[dependencies]\nweb = { package = \"actix-web\", version = \"4\" }\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::Actix);

    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n[dependencies]\nak = { package = \"authkestra\", version = \"0.16\", features = [\"actix\"] }\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::Actix);

    std::fs::write(
        tmp.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\n[dependencies]\nrouter = { package = \"axum\", version = \"0.8\" }\n",
    )
    .unwrap();
    assert_eq!(detect_framework(tmp.path()), Framework::Axum);
}

#[test]
fn build_add_plan_includes_sqlx_deduplicates_imports_orders_pool_and_wires_mcp() {
    let op_sqlite = build_add_plan(&[AddTarget::Op, AddTarget::Sqlite], Framework::Axum);
    assert!(op_sqlite
        .cargo_add
        .contains("cargo add sqlx --features runtime-tokio,sqlite"));
    assert!(op_sqlite
        .cargo_add
        .contains("cargo add authkestra-store-sqlx --features sqlite"));
    let pool_pos = op_sqlite.snippet.find("SqlitePoolOptions").unwrap();
    let op_pos = op_sqlite
        .snippet
        .find("SqlxOpStore::new(pool.clone())")
        .unwrap();
    assert!(
        pool_pos < op_pos,
        "pool must be initialized before SqlxOpStore:\n{}",
        op_sqlite.snippet
    );

    let pg = build_add_plan(&[AddTarget::Postgres], Framework::Axum);
    assert!(pg
        .cargo_add
        .contains("cargo add sqlx --features runtime-tokio,postgres"));

    let my = build_add_plan(&[AddTarget::Mysql], Framework::Axum);
    assert!(my
        .cargo_add
        .contains("cargo add sqlx --features runtime-tokio,mysql"));

    let oauth = build_add_plan(
        &[
            AddTarget::Github,
            AddTarget::Google,
            AddTarget::Discord,
            AddTarget::Oidc,
        ],
        Framework::Axum,
    );
    assert_eq!(
        oauth
            .snippet
            .matches("use authkestra::core::OAuth2Flow;")
            .count(),
        1
    );

    let mcp_axum = build_add_plan(&[AddTarget::Mcp], Framework::Axum);
    assert!(mcp_axum
        .snippet
        .contains("#[authkestra(store)] pub mcp: Arc<McpRouter>"));
    assert!(mcp_axum.snippet.contains("McpRouter::builder"));
    assert!(mcp_axum.snippet.contains("use std::sync::Arc;"));

    let mcp_actix = build_add_plan(&[AddTarget::Mcp], Framework::Actix);
    assert!(mcp_actix
        .snippet
        .contains("#[authkestra(store)] pub mcp: Arc<McpRouter>"));
    assert!(mcp_actix.snippet.contains("McpRouter::builder"));
}

#[test]
fn write_files_enforces_exclusive_create_and_rolls_back_on_mid_loop_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let dup = vec![
        GeneratedFile {
            path: "a.txt".to_string(),
            content: "first".to_string(),
        },
        GeneratedFile {
            path: "a.txt".to_string(),
            content: "second".to_string(),
        },
    ];
    let err = write_files(tmp.path(), &dup, false, false).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(
        !tmp.path().join("a.txt").exists(),
        "partial file should be rolled back on exclusive-create failure"
    );

    // Parent directory creation failure (parent exists as a regular file) also rolls back.
    let tmp2 = tempfile::tempdir().unwrap();
    std::fs::write(tmp2.path().join("bad"), "not a directory").unwrap();
    let files = vec![
        GeneratedFile {
            path: "a.txt".to_string(),
            content: "first".to_string(),
        },
        GeneratedFile {
            path: "bad/x.txt".to_string(),
            content: "second".to_string(),
        },
    ];
    assert!(write_files(tmp2.path(), &files, false, false).is_err());
    assert!(
        !tmp2.path().join("a.txt").exists(),
        "partial file should be rolled back when create_dir_all fails"
    );
}

#[test]
fn cli_omitted_auth_keeps_default_and_no_auth_clears_it() {
    let bin = env!("CARGO_BIN_EXE_ak");
    let out_default = Command::new(bin)
        .args(["features", "--store", "redis", "--yes"])
        .output()
        .unwrap();
    assert!(out_default.status.success());
    let stdout_default = String::from_utf8(out_default.stdout).unwrap();
    assert!(
        stdout_default.contains("github"),
        "stdout: {stdout_default}"
    );

    let out_none = Command::new(bin)
        .args(["features", "--store", "redis", "--no-auth"])
        .output()
        .unwrap();
    assert!(out_none.status.success());
    let stdout_none = String::from_utf8(out_none.stdout).unwrap();
    assert!(!stdout_none.contains("github"), "stdout: {stdout_none}");

    let cfg = ProjectConfig {
        auth_methods: vec![],
        ..Default::default()
    };
    assert!(cfg.ak_new_command("demo").contains("--no-auth"));
}

#[test]
fn cli_init_includes_target_dir_and_preserves_existing_env() {
    let bin = env!("CARGO_BIN_EXE_ak");
    let tmp = tempfile::tempdir().unwrap();

    // 1. init --cargo-init --dir <tmp> with existing .env
    std::fs::write(tmp.path().join(".env"), "EXISTING=1\n").unwrap();
    let out_cargo = Command::new(bin)
        .args([
            "init",
            "--dir",
            tmp.path().to_str().unwrap(),
            "--cargo-init",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(out_cargo.status.success());
    let stdout_cargo = String::from_utf8(out_cargo.stdout).unwrap();
    assert!(stdout_cargo.contains(&format!("cd {} &&", tmp.path().display())));
    assert!(!stdout_cargo.contains(&format!("cd {}\n", tmp.path().display())));
    assert!(!stdout_cargo.contains("cp .env.example .env"));

    // 2. init --dir <tmp> on existing Cargo.toml includes cd <dir> && cargo add
    let out_existing = Command::new(bin)
        .args([
            "init",
            "--dir",
            tmp.path().to_str().unwrap(),
            "--force",
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(out_existing.status.success());
    let stdout_existing = String::from_utf8(out_existing.stdout).unwrap();
    assert!(stdout_existing.contains(&format!(
        "cd {} && cargo add authkestra",
        tmp.path().display()
    )));

    // 3. new with pre-existing .env does not emit cp .env.example .env and chains cd with &&
    let tmp_parent = tempfile::tempdir().unwrap();
    let app_dir = tmp_parent.path().join("demo");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join(".env"), "SECRET=keep\n").unwrap();
    let out_new = Command::new(bin)
        .args(["new", app_dir.to_str().unwrap(), "--yes"])
        .output()
        .unwrap();
    assert!(out_new.status.success());
    let stdout_new = String::from_utf8(out_new.stdout).unwrap();
    assert!(stdout_new.contains(&format!("cd {} &&", app_dir.display())));
    assert!(!stdout_new.contains(&format!("cd {}\n", app_dir.display())));
    assert!(!stdout_new.contains("cp .env.example .env"));
}

#[test]
fn cli_new_rejects_invalid_package_names_before_writing() {
    assert!(validate_package_name("my_app-1").is_ok());
    assert!(validate_package_name("my\"app").is_err());
    assert!(validate_package_name("123app").is_err());
    assert!(validate_package_name("fn").is_err());
    assert!(validate_package_name("build").is_err());
    assert!(validate_package_name("deps").is_err());
    assert!(validate_package_name("examples").is_err());
    assert_eq!(
        sanitize_crate_name(Path::new("/tmp/examples")),
        "app-examples"
    );

    let bin = env!("CARGO_BIN_EXE_ak");
    let tmp = tempfile::tempdir().unwrap();
    let bad_path = tmp.path().join("my\"app");
    let out = Command::new(bin)
        .args(["new", bad_path.to_str().unwrap(), "--yes"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!bad_path.exists());

    let bad_digit = tmp.path().join("123app");
    let out2 = Command::new(bin)
        .args(["new", bad_digit.to_str().unwrap(), "--yes"])
        .output()
        .unwrap();
    assert!(!out2.status.success());
    assert!(!bad_digit.exists());

    let bad_reserved = tmp.path().join("build");
    let out3 = Command::new(bin)
        .args(["new", bad_reserved.to_str().unwrap(), "--yes"])
        .output()
        .unwrap();
    assert!(!out3.status.success());
    assert!(!bad_reserved.exists());
}

#[test]
fn prompt_returns_unexpected_eof_on_truncated_input() {
    let mut reader = Cursor::new("");
    let mut out = Vec::new();
    let err = prompt_config(&mut reader, &mut out).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    let mut reader2 = Cursor::new("");
    let mut out2 = Vec::new();
    let err2 = prompt_add(&mut reader2, &mut out2, Framework::Axum).unwrap_err();
    assert_eq!(err2.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn render_cargo_toml_escapes_windows_and_quoted_paths() {
    let cfg = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Both,
        store: StoreBackend::Sqlite,
        auth_methods: vec![],
        capabilities: vec![Capability::Op],
    };

    for raw in [r"C:\Users\me\authkestra", r#"my"dir/authkestra"#] {
        let rendered = render_cargo_toml("demo", &cfg, Some(Path::new(raw)));
        let parsed: toml::Table =
            toml::from_str(&rendered).expect("rendered Cargo.toml must be valid TOML");
        let deps = parsed["dependencies"].as_table().unwrap();
        assert_eq!(deps["authkestra"]["path"].as_str().unwrap(), raw);
        let expected_sqlx = Path::new(raw)
            .parent()
            .unwrap_or(Path::new(raw))
            .join("authkestra-store-sqlx");
        assert_eq!(
            deps["authkestra-store-sqlx"]["path"].as_str().unwrap(),
            expected_sqlx.to_str().unwrap()
        );
    }
}

#[test]
fn templates_cover_redis_placeholder_sql_shared_pool_config_routes_and_security() {
    // 1. Redis credential placeholder never reports fake write success.
    let redis_cfg = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Sessions,
        store: StoreBackend::Redis,
        auth_methods: vec![AuthMethod::Webauthn, AuthMethod::Totp],
        capabilities: vec![],
    };
    let redis_store = render_store_rs(&redis_cfg);
    assert!(redis_store.contains("PlaceholderCredentialStore"));
    assert!(!redis_store.contains("Ok(())"));
    assert!(!redis_store.contains("Ok(vec![])"));
    assert_eq!(
        redis_store
            .matches("Err(authkestra::core::AuthError::Unsupported)")
            .count(),
        5
    );

    // 2. All SQL backends share one pool, use typed AppConfig, zero `.expect(`,
    //    support `--migrate` / `AUTHKESTRA_AUTO_MIGRATE`, and wire capabilities.
    for (store, del_expired) in [
        (
            StoreBackend::Postgres,
            "DELETE FROM ak_sessions WHERE id = $1 AND expires_at <= $2",
        ),
        (
            StoreBackend::Sqlite,
            "DELETE FROM ak_sessions WHERE id = ? AND expires_at <= ?",
        ),
        (
            StoreBackend::Mysql,
            "DELETE FROM ak_sessions WHERE id = ? AND expires_at <= ?",
        ),
    ] {
        let cfg = ProjectConfig {
            framework: Framework::Axum,
            mode: AuthMode::Both,
            store,
            auth_methods: vec![
                AuthMethod::Github,
                AuthMethod::Google,
                AuthMethod::Discord,
                AuthMethod::Oidc,
                AuthMethod::Webauthn,
                AuthMethod::Totp,
            ],
            capabilities: vec![
                Capability::Op,
                Capability::Mcp,
                Capability::Policy,
                Capability::Ssf,
            ],
        };

        let store_rs = render_store_rs(&cfg);
        let cargo = render_cargo_toml("demo-app", &cfg, None);
        assert!(!cargo.contains("chrono"));
        assert!(cargo.contains("time = \"0.3\""));
        assert!(!store_rs.contains("chrono::"));
        assert!(store_rs.contains("session.expires_at.unix_timestamp()"));
        assert!(store_rs.contains("time::OffsetDateTime::now_utc()"));
        assert_eq!(store_rs.matches("PoolOptions::new()").count(), 1);
        assert!(store_rs.contains("SqlxCredentialStore"));
        assert!(store_rs.contains(".migrate().await?;"));
        assert!(store_rs.contains("SqlxOpStore"));
        assert!(store_rs.contains("pool.clone()"));
        assert!(store_rs.contains(del_expired));
        assert!(!store_rs.contains("self.delete_session(id)"));
        assert!(store_rs.contains("AUTHKESTRA_AUTO_MIGRATE=false"));
        assert!(store_rs.contains("pub async fn migrate_database("));
        if store == StoreBackend::Sqlite {
            assert!(store_rs.contains("pub fn is_sqlite_in_memory("));
            assert!(store_rs.contains(".min_connections(1)"));
            assert!(store_rs.contains(".idle_timeout(None)"));
            assert!(store_rs.contains(".max_lifetime(None)"));
            assert!(store_rs.contains(".test_before_acquire(false)"));
            assert!(store_rs.contains("cannot be used with an ephemeral SQLite :memory: database"));
        }
        assert!(!store_rs.contains(".expect("));

        let config_rs = render_config_rs(&cfg);
        assert!(config_rs.contains("pub struct ConfigError"));
        assert!(config_rs.contains("pub fn from_env() -> Result<Self, ConfigError>"));
        assert!(config_rs.contains("DB_MAX_CONNECTIONS"));
        assert!(config_rs.contains("DB_ACQUIRE_TIMEOUT_SECS"));
        assert!(config_rs.contains("AUTHKESTRA_AUTO_MIGRATE"));
        assert!(config_rs.contains("AUTHKESTRA_OP_SIGNING_KEY_PATH"));
        assert!(config_rs.contains("AUTHKESTRA_OP_SIGNING_KEY_PEM"));
        assert!(config_rs.contains("AUTHKESTRA_OP_SIGNING_KID"));
        assert!(config_rs.contains("optional_var(\"AUTHKESTRA_OP_SIGNING_KID\", \"op-key-1\")"));
        assert!(config_rs.contains("authkestra::core::TokenManager::new_asymmetric("));
        assert!(!config_rs.contains("AUTHKESTRA_TOKEN_SECRET"));
        assert!(config_rs.contains("SSF_ISSUER"));
        assert!(config_rs.contains("SSF_ALGORITHM"));
        assert!(config_rs.contains("SSF_VERIFICATION_KEY"));
        assert!(config_rs.contains("WEBAUTHN_ORIGIN"));
        assert!(!config_rs.contains(".expect("));

        let mod_rs = render_auth_mod_rs(&cfg);
        assert!(!mod_rs.contains("PoolOptions::new()"));
        assert!(!mod_rs.contains("std::env::var"));
        assert!(!mod_rs.contains(".expect("));
        assert!(mod_rs.contains("TokenManager::new_asymmetric("));
        assert!(mod_rs.contains(".iat_leeway(iat_leeway)"));
        assert!(mod_rs.contains("max_age + iat_leeway * 2"));
        assert!(mod_rs.contains("LoggingHandler"));
        assert!(mod_rs.contains("202 Accepted"));
        assert!(mod_rs.contains("HumanApproved tool"));
        assert!(mod_rs.contains("pub fn build_policy_guard()"));
        assert!(mod_rs.contains("pub fn build_ssf_receiver("));
        assert!(mod_rs.contains("pub async fn build_state("));

        let axum_routes = render_routes_rs(&cfg);
        assert!(axum_routes.contains("/healthz"));
        assert!(axum_routes.contains("/api/protected"));
        assert!(axum_routes.contains("AuthPolicyGuard"));
        assert!(axum_routes.contains("state.op_axum_router()"));
        assert!(axum_routes.contains("ssf_axum_router"));
        assert!(axum_routes.contains("mcp_identity_handoff"));
        assert!(!axum_routes.contains(".expect("));

        let axum_main = render_main_rs(&cfg);
        assert!(axum_main.contains("--migrate"));
        if store == StoreBackend::Sqlite {
            assert!(
                axum_main.contains("cannot run standalone --migrate against an ephemeral SQLite")
            );
        }
        assert!(axum_main.contains("auth::AppConfig::from_env()?"));
        assert!(axum_main.contains("auth::build_state(&cfg).await?"));
        assert!(axum_main.contains("with_graceful_shutdown"));
        assert!(!axum_main.contains(".expect("));

        let env_ex = render_env_example(&cfg);
        assert!(env_ex.contains("AUTHKESTRA_AUTO_MIGRATE=true"));
        assert!(env_ex.contains("DB_MAX_CONNECTIONS=5"));
        assert!(env_ex.contains("DB_ACQUIRE_TIMEOUT_SECS=10"));
        assert!(env_ex.contains("AUTHKESTRA_OP_SIGNING_KEY_PATH="));
        assert!(env_ex.contains("SSF_ISSUER="));

        let cargo_toml = render_cargo_toml("demo", &cfg, None);
        assert!(cargo_toml.contains("jsonwebtoken = { version = \"12\""));
        assert!(cargo_toml.contains("\"resource\""));

        let mut actix_cfg = cfg.clone();
        actix_cfg.framework = Framework::Actix;
        let actix_routes = render_routes_rs(&actix_cfg);
        assert!(actix_routes.contains("/healthz"));
        assert!(actix_routes.contains("/api/protected"));
        assert!(actix_routes.contains("state.configure_op_routes(cfg);"));
        assert!(!actix_routes.contains("op_actix_scope"));
        assert!(actix_routes.contains("configure_ssf_routes(cfg, state.ssf_receiver.clone());"));
        assert!(!actix_routes.contains("ssf_actix_scope"));
        assert!(actix_routes.contains("mcp_identity_handoff"));
        assert!(!actix_routes.contains(".expect("));

        let actix_main = render_main_rs(&actix_cfg);
        assert!(actix_main.contains("--migrate"));
        assert!(actix_main.contains("auth::AppConfig::from_env()?"));
        assert!(actix_main.contains("shutdown_timeout(30)"));
        assert!(!actix_main.contains(".expect("));

        let mut engine_cfg = cfg.clone();
        engine_cfg.framework = Framework::None;
        let engine_main = render_main_rs(&engine_cfg);
        assert!(engine_main.contains("auth::init_runtime(&cfg).await?"));
        assert!(!engine_main.contains(".expect("));
        let engine_mod = render_auth_mod_rs(&engine_cfg);
        assert!(engine_mod.contains("pub struct AuthRuntime"));
    }

    let readme = render_readme("demo", &redis_cfg);
    assert!(readme.contains("otherwise merge new keys into your existing `.env`"));
    assert!(readme.contains("/healthz"));

    // 3. Stateless SQL with no creds/OP uses HMAC token secret and clean migrate_database no-op.
    let stateless_sql = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Stateless,
        store: StoreBackend::Postgres,
        auth_methods: vec![],
        capabilities: vec![Capability::Policy, Capability::Mcp],
    };
    assert!(render_config_rs(&stateless_sql).contains("replace-with-at-least-32-random-bytes"));
    assert!(render_store_rs(&stateless_sql).contains("no Authkestra SQL tables require migration"));
    assert!(render_routes_rs(&stateless_sql).contains("AuthToken"));
    assert!(render_routes_rs(&stateless_sql).contains("mcp_identity_handoff"));

    // 4. Stateless no-auth SQLite (no OP) omits the disabled-migration :memory: rejection.
    let stateless_sqlite = ProjectConfig {
        framework: Framework::Axum,
        mode: AuthMode::Stateless,
        store: StoreBackend::Sqlite,
        auth_methods: vec![],
        capabilities: vec![],
    };
    let stateless_sqlite_store = render_store_rs(&stateless_sqlite);
    assert!(stateless_sqlite_store.contains("pub fn is_sqlite_in_memory("));
    assert!(stateless_sqlite_store.contains("no Authkestra SQL tables require migration"));
    assert!(!stateless_sqlite_store
        .contains("cannot be used with an ephemeral SQLite :memory: database"));

    // 5. Generated .gitignore excludes the default OP signing key path.
    assert!(render_gitignore().content.contains("op-signing-key.pem"));
}

#[test]
fn write_files_refuses_legacy_auth_rs_even_with_force() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy = tmp.path().join("src/auth.rs");
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    std::fs::write(&legacy, "// user-edited legacy module\n").unwrap();

    let cfg = ProjectConfig::default();
    let files = render_init_files(&cfg);

    let dry = write_files(tmp.path(), &files, true, true).unwrap();
    assert!(dry.skipped.contains(&legacy));
    assert!(dry.legacy_conflicts.contains(&legacy));
    assert!(dry.written.is_empty());
    assert!(!tmp.path().join("src/auth/mod.rs").exists());

    for force in [false, true] {
        let err = write_files(tmp.path(), &files, false, force).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("E0761"));
        assert_eq!(
            std::fs::read_to_string(&legacy).unwrap(),
            "// user-edited legacy module\n"
        );
        assert!(!tmp.path().join("src/auth/mod.rs").exists());
    }

    // CLI non-TUI dry-run reports the legacy conflict and does not list src/auth/mod.rs under "would write".
    let bin = env!("CARGO_BIN_EXE_ak");
    let out = Command::new(bin)
        .args([
            "init",
            "--dry-run",
            "--yes",
            "--dir",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("blocked by conflicting legacy module"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("auth.rs"), "stdout: {stdout}");
    assert!(!stdout.contains("would write"), "stdout: {stdout}");

    // TUI dry-run outro surfaces both legacy and existing conflicts.
    std::env::set_var("NO_COLOR", "1");
    let mut buf = Vec::new();
    let existing = tmp.path().join(".env.example");
    print_outro_wizard_with_conflicts(
        &mut buf,
        &[],
        std::slice::from_ref(&legacy),
        std::slice::from_ref(&existing),
        None,
        "cargo add authkestra",
        true,
    )
    .unwrap();
    std::env::remove_var("NO_COLOR");
    let tui_out = String::from_utf8(buf).unwrap();
    assert!(
        tui_out.contains("blocked by legacy module"),
        "tui_out: {tui_out}"
    );
    assert!(tui_out.contains("auth.rs"), "tui_out: {tui_out}");
    assert!(
        tui_out.contains("blocked by existing file"),
        "tui_out: {tui_out}"
    );
    assert!(tui_out.contains(".env.example"), "tui_out: {tui_out}");
    assert!(!tui_out.contains("would write"), "tui_out: {tui_out}");
}

#[test]
fn add_plan_enables_resource_for_policy_and_jsonwebtoken_for_ssf() {
    let plan = build_add_plan(&[AddTarget::Policy, AddTarget::Ssf], Framework::Axum);
    assert!(plan.features.contains(&"resource"));
    assert!(plan.features.contains(&"policy"));
    assert!(plan.features.contains(&"ssf"));
    assert!(plan
        .cargo_add
        .contains("cargo add jsonwebtoken --features rust_crypto"));
    assert!(plan.env_vars.iter().any(|(k, _)| *k == "SSF_ISSUER"));
    assert!(plan.snippet.contains("src/auth/"));
}

#[test]
fn cli_git_init_failure_exits_nonzero_with_retry_hint() {
    let bin = env!("CARGO_BIN_EXE_ak");
    let tmp = tempfile::tempdir().unwrap();
    let empty_path = tempfile::tempdir().unwrap();

    let out = Command::new(bin)
        .env("PATH", empty_path.path())
        .args([
            "init",
            "--cargo-init",
            "--git",
            "--yes",
            "--dir",
            tmp.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(tmp.path().join("Cargo.toml").is_file());
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("retry with `git"));
}

#[test]
fn tui_narrow_width_never_wraps_rows() {
    for width in [12, 20, 30] {
        let opt = format_option_row_fitted(
            "●",
            "PostgreSQL (sqlx)",
            "Normalized tables + migrations",
            20,
            width,
        );
        assert!(
            opt.chars().count() <= width,
            "width={width}: option row overflowed: {opt:?}"
        );

        let collapsed = format_collapsed_fitted("Capabilities", "MCP tool guard, Cedar", width);
        assert!(
            collapsed.chars().count() <= width,
            "width={width}: collapsed line overflowed: {collapsed:?}"
        );

        let q = format_question_line("Auth methods & providers", 4, 5, width);
        assert!(
            q.chars().count() <= width,
            "width={width}: question line overflowed: {q:?}"
        );

        let foot = format_rail_line(
            "└",
            "↑↓ move · Enter select · Backspace back · Esc cancel",
            width,
        );
        assert!(
            foot.chars().count() <= width,
            "width={width}: footer line overflowed: {foot:?}"
        );
    }
}
