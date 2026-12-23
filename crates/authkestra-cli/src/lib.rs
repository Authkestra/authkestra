pub mod add;
pub mod config;
pub mod probe;
pub mod prompt;
pub mod templates;
pub mod tui;

use crate::templates::GeneratedFile;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct WriteReport {
    pub written: Vec<PathBuf>,
    pub skipped: Vec<PathBuf>,
    pub legacy_conflicts: Vec<PathBuf>,
}

fn rollback_created(created: &[(PathBuf, Vec<u8>)]) {
    for (path, expected) in created {
        let is_regular = fs::symlink_metadata(path)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if is_regular && fs::read(path).ok().as_deref() == Some(expected.as_slice()) {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn write_files(
    base_dir: &Path,
    files: &[GeneratedFile],
    dry_run: bool,
    force: bool,
) -> Result<WriteReport, io::Error> {
    // Detect legacy single-file modules (e.g. `src/auth.rs`) before writing `src/auth/mod.rs`
    // so `mod auth;` does not fail to compile with rustc E0761. Never delete them silently.
    let mut legacy_conflicts = Vec::new();
    for file in files {
        let rel = Path::new(&file.path);
        if rel.file_name().and_then(|n| n.to_str()) == Some("mod.rs") {
            if let Some(parent) = rel.parent() {
                if !parent.as_os_str().is_empty() {
                    let legacy = base_dir.join(parent.with_extension("rs"));
                    if legacy.exists() {
                        legacy_conflicts.push(legacy);
                    }
                }
            }
        }
    }

    if !legacy_conflicts.is_empty() && !dry_run {
        let list = legacy_conflicts
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "conflicting legacy module file(s) found: {list}. Move or remove the legacy file(s) before scaffolding the modular layout to avoid rustc E0761."
            ),
        ));
    }

    let mut conflicts = Vec::new();
    for file in files {
        let dest = base_dir.join(&file.path);
        if dest.exists() && !force {
            conflicts.push(dest);
        }
    }

    if !conflicts.is_empty() && !dry_run {
        let list = conflicts
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to overwrite existing file(s): {list}. Re-run with --force to overwrite."
            ),
        ));
    }

    let mut written = Vec::new();
    let mut created: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let (skipped, reported_legacy) = if dry_run {
        let mut all = legacy_conflicts.clone();
        all.extend(conflicts.clone());
        (all, legacy_conflicts)
    } else {
        (Vec::new(), Vec::new())
    };

    if dry_run && (!reported_legacy.is_empty() || !conflicts.is_empty()) {
        return Ok(WriteReport {
            written,
            skipped,
            legacy_conflicts: reported_legacy,
        });
    }

    for file in files {
        let dest = base_dir.join(&file.path);
        if !dry_run {
            if let Some(parent) = dest.parent() {
                if let Err(err) = fs::create_dir_all(parent) {
                    if !force {
                        rollback_created(&created);
                    }
                    return Err(err);
                }
            }
            if force {
                fs::write(&dest, &file.content)?;
            } else {
                let mut f = match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)
                {
                    Ok(f) => f,
                    Err(err) => {
                        rollback_created(&created);
                        return Err(err);
                    }
                };
                if let Err(err) = f.write_all(file.content.as_bytes()) {
                    drop(f);
                    let is_regular = fs::symlink_metadata(&dest)
                        .map(|m| m.file_type().is_file())
                        .unwrap_or(false);
                    if is_regular {
                        let _ = fs::remove_file(&dest);
                    }
                    rollback_created(&created);
                    return Err(err);
                }
                created.push((dest.clone(), file.content.as_bytes().to_vec()));
            }
        }
        written.push(dest);
    }

    Ok(WriteReport {
        written,
        skipped,
        legacy_conflicts: reported_legacy,
    })
}
