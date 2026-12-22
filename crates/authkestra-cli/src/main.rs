use authkestra_cli::add::{build_add_plan, detect_framework, AddTarget};
use authkestra_cli::config::{
    AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend,
};
use authkestra_cli::prompt::{prompt_add, prompt_config};
use authkestra_cli::templates::{render_init_files, render_new_files};
use authkestra_cli::write_files;
use clap::{Args, Parser, Subcommand};
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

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
    auth: Vec<AuthMethod>,

    #[arg(long, value_enum, value_delimiter = ',')]
    cap: Vec<Capability>,
}

impl ConfigArgs {
    fn has_any_flag(&self) -> bool {
        self.framework.is_some()
            || self.mode.is_some()
            || self.store.is_some()
            || !self.auth.is_empty()
            || !self.cap.is_empty()
    }

    fn resolve(self, yes: bool) -> io::Result<ProjectConfig> {
        if !self.has_any_flag() && !yes && io::stdin().is_terminal() {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut stdout = io::stdout();
            return prompt_config(&mut reader, &mut stdout);
        }

        let defaults = ProjectConfig::default();
        Ok(ProjectConfig {
            framework: self.framework.unwrap_or(defaults.framework),
            mode: self.mode.unwrap_or(defaults.mode),
            store: self.store.unwrap_or(defaults.store),
            auth_methods: if self.auth.is_empty() {
                if self.has_any_flag() {
                    Vec::new()
                } else {
                    defaults.auth_methods
                }
            } else {
                self.auth
            },
            capabilities: self.cap,
        })
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Add Authkestra wiring (src/auth.rs and .env.example) to an existing Rust project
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
            let cfg = config.resolve(yes)?;
            println!("{}", cfg.cargo_add_command());
        }
        Commands::Add {
            items,
            framework,
            dir,
            yes,
        } => {
            let detected = framework.unwrap_or_else(|| detect_framework(&dir));
            let (selected_items, selected_fw) = if items.is_empty() {
                if !yes && io::stdin().is_terminal() {
                    let stdin = io::stdin();
                    let mut reader = stdin.lock();
                    let mut stdout = io::stdout();
                    prompt_add(&mut reader, &mut stdout, detected)?
                } else {
                    (vec![AddTarget::Mcp], detected)
                }
            } else {
                (items, detected)
            };

            let plan = build_add_plan(&selected_items, selected_fw);
            println!("Dependencies:\n  {}", plan.cargo_add.replace('\n', "\n  "));
            if !plan.env_vars.is_empty() {
                println!("\nEnvironment variables (.env):");
                for (k, v) in &plan.env_vars {
                    println!("  {k}={v}");
                }
            }
            println!("\n{}", plan.snippet);
        }
        Commands::Init {
            config,
            dir,
            dry_run,
            force,
            yes,
        } => {
            let cfg = config.resolve(yes)?;
            let files = render_init_files(&cfg);
            let report = write_files(&dir, &files, dry_run, force)?;

            if dry_run {
                println!("Dry run — would write:");
            } else {
                println!("Initialized Authkestra in {}:", dir.display());
            }
            for path in report.written {
                println!("  {}", path.display());
            }
            println!("\nNext, run:\n  {}", cfg.cargo_add_command().replace('\n', "\n  "));
        }
        Commands::New {
            name,
            config,
            dry_run,
            force,
            yes,
            authkestra_path,
        } => {
            let cfg = config.resolve(yes)?;
            let dir = PathBuf::from(&name);
            let pkg_name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&name);
            let files = render_new_files(pkg_name, &cfg, authkestra_path.as_deref());
            let report = write_files(&dir, &files, dry_run, force)?;

            if dry_run {
                println!("Dry run — would create:");
            } else {
                println!("Created project {name}:");
            }
            for path in report.written {
                println!("  {}", path.display());
            }
            println!("\nNext steps:\n  cd {name}\n  cp .env.example .env\n  cargo run");
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
