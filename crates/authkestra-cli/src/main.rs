use authkestra_cli::add::{build_add_plan, detect_framework, AddTarget};
use authkestra_cli::config::{
    AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend,
};
use authkestra_cli::probe::{
    render_gitignore, run_git_init, sanitize_crate_name, validate_package_name, ProjectProbe,
};
use authkestra_cli::prompt::{prompt_add, prompt_config};
use authkestra_cli::templates::{render_init_files, render_new_files};
use authkestra_cli::tui::{
    print_outro_add, print_outro_wizard, print_outro_wizard_with_conflicts, prompt_add_tui,
    prompt_wizard_tui, GitNote, WizardOptions, WizardResult,
};
use authkestra_cli::write_files;
use clap::{Args, Parser, Subcommand};
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'@' | b'+' | b'-')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn format_env_run_steps(has_env: bool) -> [&'static str; 2] {
    if has_env {
        [
            "# Merge .env.example into your existing .env (preserving existing values)",
            "cargo run",
        ]
    } else {
        [
            "cp .env.example .env  # edit .env with real secrets before running",
            "cargo run",
        ]
    }
}

fn format_init_next_cmd(
    dir: &Path,
    init_cargo: bool,
    has_env: bool,
    cfg: &ProjectConfig,
) -> String {
    if dir == Path::new(".") {
        if init_cargo {
            format_env_run_steps(has_env).join("\n")
        } else {
            cfg.cargo_add_command()
        }
    } else {
        let q = shell_quote(&dir.display().to_string());
        if init_cargo {
            if has_env {
                format!("# Merge .env.example into existing .env in {q}, then run:\ncd {q} && cargo run")
            } else {
                format!(
                    "cd {q} && cp .env.example .env  # edit .env with real secrets, then run: cargo run"
                )
            }
        } else {
            format!(
                "cd {q} && {}",
                cfg.cargo_add_command().replace('\n', " && ")
            )
        }
    }
}

fn git_retry_cmd(dir: &Path) -> String {
    if dir == Path::new(".") {
        "git init".to_string()
    } else {
        format!("git -C {} init", shell_quote(&dir.display().to_string()))
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "ak",
    version,
    about = "Authkestra project scaffolder and feature configurator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone)]
struct ConfigArgs {
    #[arg(long, value_enum)]
    framework: Option<Framework>,

    #[arg(long, value_enum)]
    mode: Option<AuthMode>,

    #[arg(long, value_enum)]
    store: Option<StoreBackend>,

    #[arg(long, value_enum, value_delimiter = ',')]
    auth: Option<Vec<AuthMethod>>,

    /// Configure with no default authentication providers
    #[arg(long, conflicts_with = "auth")]
    no_auth: bool,

    #[arg(long, value_enum, value_delimiter = ',')]
    cap: Vec<Capability>,
}

impl ConfigArgs {
    fn has_any_flag(&self) -> bool {
        self.framework.is_some()
            || self.mode.is_some()
            || self.store.is_some()
            || self.auth.is_some()
            || self.no_auth
            || !self.cap.is_empty()
    }

    fn resolve(
        self,
        yes: bool,
        subtitle: &str,
        opts: WizardOptions,
    ) -> io::Result<(WizardResult, bool)> {
        if !self.has_any_flag() && !yes && io::stdin().is_terminal() {
            if io::stdout().is_terminal() {
                return Ok((prompt_wizard_tui(subtitle, opts)?, true));
            }
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut stdout = io::stdout();
            return Ok((
                WizardResult {
                    config: prompt_config(&mut reader, &mut stdout)?,
                    init_cargo: false,
                    init_git: false,
                },
                false,
            ));
        }

        let defaults = ProjectConfig::default();
        Ok((
            WizardResult {
                config: ProjectConfig {
                    framework: self.framework.unwrap_or(defaults.framework),
                    mode: self.mode.unwrap_or(defaults.mode),
                    store: self.store.unwrap_or(defaults.store),
                    auth_methods: if self.no_auth {
                        Vec::new()
                    } else if let Some(auth) = self.auth {
                        auth
                    } else {
                        defaults.auth_methods
                    },
                    capabilities: self.cap,
                },
                init_cargo: false,
                init_git: false,
            },
            false,
        ))
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Add Authkestra wiring (src/auth/ and .env.example) to an existing Rust project
    Init {
        #[command(flatten)]
        config: ConfigArgs,

        /// Target directory (defaults to current directory)
        #[arg(long, default_value = ".")]
        dir: PathBuf,

        /// Print planned files and commands without writing anything
        #[arg(long)]
        dry_run: bool,

        /// Overwrite existing files
        #[arg(long)]
        force: bool,

        /// Skip interactive prompts and use defaults for omitted flags
        #[arg(short, long)]
        yes: bool,

        /// Scaffold a full Cargo crate (Cargo.toml, src/main.rs, src/auth/) when Cargo.toml is missing
        #[arg(long)]
        cargo_init: bool,

        /// Skip Cargo crate scaffolding prompt even if Cargo.toml is missing
        #[arg(long)]
        no_cargo_init: bool,

        /// Initialize a Git repository and add .gitignore when not inside a Git repo
        #[arg(long)]
        git: bool,

        /// Skip Git initialization prompt and do not run git init
        #[arg(long)]
        no_git: bool,

        /// Use a local path for the `authkestra` facade crate when scaffolding Cargo.toml
        #[arg(long)]
        authkestra_path: Option<PathBuf>,
    },

    /// Scaffold a new runnable Authkestra project
    New {
        /// Project directory and crate name
        name: String,

        #[command(flatten)]
        config: ConfigArgs,

        /// Print planned files and commands without writing anything
        #[arg(long)]
        dry_run: bool,

        /// Overwrite existing files
        #[arg(long)]
        force: bool,

        /// Skip interactive prompts and use defaults for omitted flags
        #[arg(short, long)]
        yes: bool,

        /// Initialize a Git repository and add .gitignore when not inside a Git repo
        #[arg(long)]
        git: bool,

        /// Skip Git initialization prompt and do not run git init
        #[arg(long)]
        no_git: bool,

        /// Use a local path for the `authkestra` facade crate in Cargo.toml
        #[arg(long)]
        authkestra_path: Option<PathBuf>,
    },

    /// Add auth methods, stores, or capabilities to an existing Authkestra project
    Add {
        /// Feature(s) to add (omit for interactive selection)
        #[arg(value_enum)]
        items: Vec<AddTarget>,

        /// HTTP framework adapter (auto-detected from Cargo.toml when omitted)
        #[arg(long, value_enum)]
        framework: Option<Framework>,

        /// Project directory (defaults to current directory)
        #[arg(long, default_value = ".")]
        dir: PathBuf,

        /// Skip interactive prompts and use defaults
        #[arg(short, long)]
        yes: bool,
    },

    /// Print the exact `cargo add authkestra --features ...` command
    Features {
        #[command(flatten)]
        config: ConfigArgs,

        /// Skip interactive prompts and use defaults for omitted flags
        #[arg(short, long)]
        yes: bool,
    },
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Features { config, yes } => {
            let (res, used_tui) =
                config.resolve(yes, "Feature flag configurator", WizardOptions::default())?;
            let cfg = res.config;
            if used_tui {
                let mut stdout = io::stdout();
                print_outro_wizard(&mut stdout, &[], None, &cfg.cargo_add_command(), false)?;
            } else {
                println!("{}", cfg.cargo_add_command());
            }
        }
        Commands::Add {
            items,
            framework,
            dir,
            yes,
        } => {
            let detected = framework.unwrap_or_else(|| detect_framework(&dir));
            let (selected_items, selected_fw, used_tui) = if items.is_empty() {
                if !yes && io::stdin().is_terminal() {
                    if io::stdout().is_terminal() {
                        let subtitle = format!("Detected HTTP adapter: {detected}");
                        let (chosen, fw) = prompt_add_tui(detected, &subtitle)?;
                        (chosen, fw, true)
                    } else {
                        let stdin = io::stdin();
                        let mut reader = stdin.lock();
                        let mut stdout = io::stdout();
                        let (chosen, fw) = prompt_add(&mut reader, &mut stdout, detected)?;
                        (chosen, fw, false)
                    }
                } else {
                    (vec![AddTarget::Mcp], detected, false)
                }
            } else {
                (items, detected, false)
            };

            let plan = build_add_plan(&selected_items, selected_fw);
            if used_tui {
                let mut stdout = io::stdout();
                print_outro_add(&mut stdout, &plan)?;
            } else {
                println!("Dependencies:\n  {}", plan.cargo_add.replace('\n', "\n  "));
                if !plan.env_vars.is_empty() {
                    println!("\nEnvironment variables (.env):");
                    for (k, v) in &plan.env_vars {
                        println!("  {k}={v}");
                    }
                }
                println!("\n{}", plan.snippet);
            }
        }
        Commands::Init {
            config,
            dir,
            dry_run,
            force,
            yes,
            cargo_init,
            no_cargo_init,
            git,
            no_git,
            authkestra_path,
        } => {
            let probe = ProjectProbe::inspect(&dir);
            let subtitle = probe.summary_line(false, None);
            let ask_cargo_init = !probe.has_cargo_toml && !cargo_init && !no_cargo_init;
            let ask_git_init = !probe.has_git_repo && !git && !no_git;

            let (res, used_tui) = config.resolve(
                yes,
                &subtitle,
                WizardOptions {
                    ask_cargo_init,
                    ask_git_init,
                },
            )?;
            let cfg = res.config;
            let init_cargo = !probe.has_cargo_toml
                && !no_cargo_init
                && (cargo_init || (used_tui && res.init_cargo));
            let init_git = !probe.has_git_repo && !no_git && (git || (used_tui && res.init_git));

            let mut files = if init_cargo {
                let pkg = sanitize_crate_name(&dir);
                render_new_files(&pkg, &cfg, authkestra_path.as_deref())
            } else {
                render_init_files(&cfg)
            };
            if init_git && !probe.has_gitignore {
                files.push(render_gitignore());
            }

            let report = write_files(&dir, &files, dry_run, force)?;

            let mut git_failed: Option<String> = None;
            let git_note = if init_git {
                if dry_run {
                    Some(GitNote::Ok("Dry run — would run git init".to_string()))
                } else {
                    match run_git_init(&dir) {
                        Ok(()) => Some(GitNote::Ok("Initialized Git repository".to_string())),
                        Err(err) => {
                            let retry = git_retry_cmd(&dir);
                            let msg = format!(
                                "Failed to initialize Git repository: {err} (retry with `{retry}` without rewriting files)"
                            );
                            git_failed = Some(msg.clone());
                            Some(GitNote::Warn(msg))
                        }
                    }
                }
            } else {
                None
            };

            let next_cmd = format_init_next_cmd(&dir, init_cargo, probe.has_env, &cfg);

            let existing_conflicts: Vec<PathBuf> = report
                .skipped
                .iter()
                .filter(|p| !report.legacy_conflicts.contains(p))
                .cloned()
                .collect();

            if used_tui {
                let mut stdout = io::stdout();
                print_outro_wizard_with_conflicts(
                    &mut stdout,
                    &report.written,
                    &report.legacy_conflicts,
                    &existing_conflicts,
                    git_note.as_ref(),
                    &next_cmd,
                    dry_run,
                )?;
            } else {
                if !report.written.is_empty() || !dry_run {
                    if dry_run {
                        println!("Dry run — would write:");
                    } else {
                        println!("Initialized Authkestra in {}:", dir.display());
                    }
                    for path in &report.written {
                        println!("  {}", path.display());
                    }
                }
                if !report.legacy_conflicts.is_empty() {
                    println!(
                        "Dry run — blocked by conflicting legacy module file(s) (move or remove to avoid rustc E0761):"
                    );
                    for path in &report.legacy_conflicts {
                        println!("  {}", path.display());
                    }
                }
                if !existing_conflicts.is_empty() {
                    println!(
                        "Dry run — blocked by existing file(s) (re-run with --force to overwrite):"
                    );
                    for path in &existing_conflicts {
                        println!("  {}", path.display());
                    }
                }
                if let Some(note) = git_note {
                    match note {
                        GitNote::Ok(msg) | GitNote::Warn(msg) => println!("  {msg}"),
                    }
                }
                println!("\nNext, run:\n  {}", next_cmd.replace('\n', "\n  "));
            }

            if let Some(msg) = git_failed {
                return Err(msg.into());
            }
        }
        Commands::New {
            name,
            config,
            dry_run,
            force,
            yes,
            git,
            no_git,
            authkestra_path,
        } => {
            let dir = PathBuf::from(&name);
            let pkg_name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("invalid project directory name '{name}'"))?;
            validate_package_name(pkg_name)?;
            let probe = ProjectProbe::inspect(&dir);
            let subtitle = probe.summary_line(true, Some(pkg_name));
            let ask_git_init = !probe.has_git_repo && !git && !no_git;

            let (res, used_tui) = config.resolve(
                yes,
                &subtitle,
                WizardOptions {
                    ask_cargo_init: false,
                    ask_git_init,
                },
            )?;
            let cfg = res.config;
            let init_git = !probe.has_git_repo && !no_git && (git || (used_tui && res.init_git));

            let mut files = render_new_files(pkg_name, &cfg, authkestra_path.as_deref());
            if init_git && !probe.has_gitignore {
                files.push(render_gitignore());
            }

            let report = write_files(&dir, &files, dry_run, force)?;

            let mut git_failed: Option<String> = None;
            let git_note = if init_git {
                if dry_run {
                    Some(GitNote::Ok("Dry run — would run git init".to_string()))
                } else {
                    match run_git_init(&dir) {
                        Ok(()) => Some(GitNote::Ok("Initialized Git repository".to_string())),
                        Err(err) => {
                            let retry = git_retry_cmd(&dir);
                            let msg = format!(
                                "Failed to initialize Git repository: {err} (retry with `{retry}` without rewriting files)"
                            );
                            git_failed = Some(msg.clone());
                            Some(GitNote::Warn(msg))
                        }
                    }
                }
            } else {
                None
            };

            let q = shell_quote(&name);
            let next_cmd = if probe.has_env {
                format!(
                    "# Merge .env.example into existing .env in {q}, then run:\ncd {q} && cargo run"
                )
            } else {
                format!(
                    "cd {q} && cp .env.example .env  # edit .env with real secrets, then run: cargo run"
                )
            };
            let existing_conflicts: Vec<PathBuf> = report
                .skipped
                .iter()
                .filter(|p| !report.legacy_conflicts.contains(p))
                .cloned()
                .collect();

            if used_tui {
                let mut stdout = io::stdout();
                print_outro_wizard_with_conflicts(
                    &mut stdout,
                    &report.written,
                    &report.legacy_conflicts,
                    &existing_conflicts,
                    git_note.as_ref(),
                    &next_cmd,
                    dry_run,
                )?;
            } else {
                if !report.written.is_empty() || !dry_run {
                    if dry_run {
                        println!("Dry run — would create:");
                    } else {
                        println!("Created project {name}:");
                    }
                    for path in &report.written {
                        println!("  {}", path.display());
                    }
                }
                if !report.legacy_conflicts.is_empty() {
                    println!(
                        "Dry run — blocked by conflicting legacy module file(s) (move or remove to avoid rustc E0761):"
                    );
                    for path in &report.legacy_conflicts {
                        println!("  {}", path.display());
                    }
                }
                if !existing_conflicts.is_empty() {
                    println!(
                        "Dry run — blocked by existing file(s) (re-run with --force to overwrite):"
                    );
                    for path in &existing_conflicts {
                        println!("  {}", path.display());
                    }
                }
                if let Some(note) = git_note {
                    match note {
                        GitNote::Ok(msg) | GitNote::Warn(msg) => println!("  {msg}"),
                    }
                }
                println!("\nNext steps:\n  {}", next_cmd.replace('\n', "\n  "));
            }

            if let Some(msg) = git_failed {
                return Err(msg.into());
            }
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if let Some(io_err) = err.downcast_ref::<io::Error>() {
                if io_err.kind() == io::ErrorKind::Interrupted {
                    return ExitCode::from(130);
                }
            }
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
