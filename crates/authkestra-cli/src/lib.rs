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
    let skipped = if dry_run { conflicts } else { Vec::new() };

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

    Ok(WriteReport { written, skipped })
}
