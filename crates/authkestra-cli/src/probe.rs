use crate::templates::GeneratedFile;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectProbe {
    pub has_cargo_toml: bool,
    pub crate_name: Option<String>,
    pub has_git_repo: bool,
    pub has_gitignore: bool,
}

impl ProjectProbe {
    pub fn inspect(dir: &Path) -> Self {
        let cargo_path = dir.join("Cargo.toml");
        let has_cargo_toml = cargo_path.is_file();
        let crate_name = if has_cargo_toml {
            detect_crate_name(dir)
        } else {
            None
        };
        let has_git_repo = find_git_root(dir).is_some();
        let has_gitignore = dir.join(".gitignore").is_file();

        Self {
            has_cargo_toml,
            crate_name,
            has_git_repo,
            has_gitignore,
        }
    }

    pub fn summary_line(&self, is_new: bool, new_name: Option<&str>) -> String {
        if is_new {
            let name = new_name.unwrap_or("app");
            let git_label = if self.has_git_repo {
                "Inside existing Git repo"
            } else {
                "No Git repo"
            };
            return format!("Scaffolding new crate ({name}) · {git_label}");
        }

        let cargo_part = if self.has_cargo_toml {
            match &self.crate_name {
                Some(name) => format!("Detected Cargo.toml ({name})"),
                None => "Detected Cargo.toml".to_string(),
            }
        } else {
            "No Cargo.toml".to_string()
        };

        let git_part = if self.has_git_repo {
            "Git repo"
        } else {
            "No Git repo"
        };

        format!("{cargo_part} · {git_part}")
    }
}

fn resolve_abs(dir: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(dir) {
        return canon;
    }
    if dir.is_absolute() {
        return dir.to_path_buf();
    }
    env::current_dir()
        .map(|cwd| cwd.join(dir))
        .unwrap_or_else(|_| dir.to_path_buf())
}

fn find_git_root(dir: &Path) -> Option<PathBuf> {
    let abs = resolve_abs(dir);
    for ancestor in abs.ancestors() {
        if ancestor.join(".git").exists() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Parse `[package] name = "..."` from `<dir>/Cargo.toml` if present.
pub fn detect_crate_name(dir: &Path) -> Option<String> {
    let content = fs::read_to_string(dir.join("Cargo.toml")).ok()?;
    let mut in_package = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Derive a valid Cargo package name from a directory path's basename.
pub fn sanitize_crate_name(dir: &Path) -> String {
    let abs = resolve_abs(dir);
    let raw = abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("my-app");

    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' {
            out.push(lower);
            prev_dash = false;
        } else if (lower == '-' || lower == ' ' || lower == '.') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "my-app".to_string()
    } else if trimmed.starts_with(|c: char| c.is_ascii_digit()) {
        format!("app-{trimmed}")
    } else {
        trimmed.to_string()
    }
}

pub fn render_gitignore() -> GeneratedFile {
    GeneratedFile {
        path: ".gitignore".to_string(),
        content: "/target\n.env\n.env.local\n".to_string(),
    }
}

pub fn run_git_init(dir: &Path) -> io::Result<()> {
    let output = Command::new("git")
        .arg("init")
        .current_dir(dir)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let msg = if stderr.is_empty() {
        format!("git init exited with {}", output.status)
    } else {
        stderr
    };
    Err(io::Error::other(msg))
}
