use authkestra_cli::config::{
    AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend,
};
use authkestra_cli::templates::render_new_files;
use authkestra_cli::write_files;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn scaffolded_projects_compile_across_matrix() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("authkestra-cli must live under <workspace>/crates/authkestra-cli");
    let facade_path = workspace_root.join("crates/authkestra");

    let matrix: Vec<(&str, ProjectConfig)> = vec![
        (
            "axum_default",
            ProjectConfig {
                framework: Framework::Axum,
                mode: AuthMode::Sessions,
                store: StoreBackend::Memory,
                auth_methods: vec![AuthMethod::Github],
                capabilities: vec![],
            },
        ),
        (
            "axum_full_sqlite",
            ProjectConfig {
                framework: Framework::Axum,
                mode: AuthMode::Both,
                store: StoreBackend::Sqlite,
                auth_methods: vec![AuthMethod::Github, AuthMethod::Webauthn, AuthMethod::Totp],
                capabilities: vec![
                    Capability::Op,
                    Capability::Mcp,
                    Capability::Policy,
                    Capability::Ssf,
                ],
            },
        ),
        (
            "axum_stateless_postgres",
            ProjectConfig {
                framework: Framework::Axum,
                mode: AuthMode::Stateless,
                store: StoreBackend::Postgres,
                auth_methods: vec![AuthMethod::Oidc, AuthMethod::Discord],
                capabilities: vec![Capability::Mcp, Capability::Policy],
            },
        ),
        (
            "axum_op_memory",
            ProjectConfig {
                framework: Framework::Axum,
                mode: AuthMode::Sessions,
                store: StoreBackend::Memory,
                auth_methods: vec![AuthMethod::Github],
                capabilities: vec![Capability::Op],
            },
        ),
        (
            "actix_full_sqlite",
            ProjectConfig {
                framework: Framework::Actix,
                mode: AuthMode::Both,
                store: StoreBackend::Sqlite,
                auth_methods: vec![AuthMethod::Github, AuthMethod::Webauthn, AuthMethod::Totp],
                capabilities: vec![
                    Capability::Op,
                    Capability::Mcp,
                    Capability::Policy,
                    Capability::Ssf,
                ],
            },
        ),
        (
            "actix_redis_op",
            ProjectConfig {
                framework: Framework::Actix,
                mode: AuthMode::Sessions,
                store: StoreBackend::Redis,
                auth_methods: vec![AuthMethod::Google, AuthMethod::Totp],
                capabilities: vec![Capability::Op, Capability::Mcp],
            },
        ),
        (
            "actix_stateless_mysql",
            ProjectConfig {
                framework: Framework::Actix,
                mode: AuthMode::Stateless,
                store: StoreBackend::Mysql,
                auth_methods: vec![AuthMethod::Discord],
                capabilities: vec![Capability::Policy, Capability::Ssf],
            },
        ),
        (
            "axum_stateless_sqlite_no_auth",
            ProjectConfig {
                framework: Framework::Axum,
                mode: AuthMode::Stateless,
                store: StoreBackend::Sqlite,
                auth_methods: vec![],
                capabilities: vec![],
            },
        ),
        (
            "engine_full_sqlite",
            ProjectConfig {
                framework: Framework::None,
                mode: AuthMode::Both,
                store: StoreBackend::Sqlite,
                auth_methods: vec![AuthMethod::Github, AuthMethod::Webauthn, AuthMethod::Totp],
                capabilities: vec![
                    Capability::Op,
                    Capability::Mcp,
                    Capability::Policy,
                    Capability::Ssf,
                ],
            },
        ),
    ];

    let tmp = tempfile::tempdir().expect("failed to create tempdir for scaffold matrix");
    let mut members = Vec::new();

    for (name, cfg) in &matrix {
        let project_dir = tmp.path().join(name);
        let files = render_new_files(name, cfg, Some(&facade_path));

        let mut pool_inits = 0usize;
        for file in &files {
            if file.path.ends_with(".rs") {
                assert!(
                    !file.content.contains(".expect("),
                    "{name}/{}: generated code must not use .expect(",
                    file.path
                );
                pool_inits += file.content.matches("PoolOptions::new()").count();
            }
        }
        if cfg.store.is_sql() {
            assert_eq!(
                pool_inits, 1,
                "{name}: expected exactly 1 SQL pool initializer across generated sources, found {pool_inits}"
            );
        } else {
            assert_eq!(
                pool_inits, 0,
                "{name}: non-SQL scaffold should not initialize a SQL pool"
            );
        }

        write_files(&project_dir, &files, false, false)
            .unwrap_or_else(|e| panic!("failed to write scaffold {name}: {e}"));
        members.push(format!("\"{name}\""));
    }

    let workspace_manifest = format!(
        "[workspace]\nresolver = \"2\"\nmembers = [{}]\n",
        members.join(", ")
    );
    fs::write(tmp.path().join("Cargo.toml"), workspace_manifest)
        .expect("failed to write temp workspace Cargo.toml");

    fs::copy(
        workspace_root.join("Cargo.lock"),
        tmp.path().join("Cargo.lock"),
    )
    .expect("failed to copy workspace Cargo.lock");

    let base_target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let matrix_target_dir = base_target_dir.join("ak-scaffold-matrix");

    let run_check = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(tmp.path())
            .env("RUSTFLAGS", "-D warnings")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("LLVM_PROFILE_FILE")
            .args(["check", "--workspace"]);
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--target-dir")
            .arg(&matrix_target_dir)
            .output()
            .expect("failed to run cargo check on scaffold matrix")
    };

    let mut output = run_check(true);
    if !output.status.success() && std::env::var_os("CARGO_NET_OFFLINE").is_none() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let cache_miss = stderr.contains("--offline")
            || stderr.contains("offline mode")
            || stderr.contains("not found in the cache")
            || stderr.contains("failed to select a version")
            || stderr.contains("no matching package");
        if cache_miss {
            output = run_check(false);
        }
    }

    assert!(
        output.status.success(),
        "scaffold matrix cargo check failed:\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
