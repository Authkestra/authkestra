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
    let skipped = if dry_run { conflicts } else { Vec::new() };

    for file in files {
        let dest = base_dir.join(&file.path);
        if !dry_run {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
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
                        for created in &written {
                            let _ = fs::remove_file(created);
                        }
                        return Err(err);
                    }
                };
                if let Err(err) = f.write_all(file.content.as_bytes()) {
                    drop(f);
                    let _ = fs::remove_file(&dest);
                    for created in &written {
                        let _ = fs::remove_file(created);
                    }
                    return Err(err);
                }
            }
        }
        written.push(dest);
    }

    Ok(WriteReport { written, skipped })
}
