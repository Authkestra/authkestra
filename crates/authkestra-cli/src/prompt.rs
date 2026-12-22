use crate::add::AddTarget;
use crate::config::{AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend};
use owo_colors::OwoColorize;
use std::io::{self, BufRead, Write};

fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

fn read_line<R: BufRead>(reader: &mut R) -> io::Result<String> {
    let mut buf = String::new();
    let n = reader.read_line(&mut buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "input ended before the prompt was answered",
        ));
    }
    Ok(buf.trim().to_string())
}

fn print_step<W: Write>(writer: &mut W, step: usize, total: usize, label: &str) -> io::Result<()> {
    let header = format!("[{step}/{total}] {label}");
    if use_color() {
        writeln!(writer, "\n{}", header.bold())
    } else {
        writeln!(writer, "\n{header}")
    }
}

fn prompt_single<R: BufRead, W: Write, T: Copy>(
    reader: &mut R,
    writer: &mut W,
    step: usize,
    total: usize,
    label: &str,
    options: &[(&str, T)],
    default_idx: usize,
) -> io::Result<T> {
    print_step(writer, step, total, label)?;
    for (idx, (name, _)) in options.iter().enumerate() {
        let marker = if idx == default_idx { " (default)" } else { "" };
        writeln!(writer, "  {}) {}{}", idx + 1, name, marker)?;
    }

    loop {
        write!(writer, "Select [{}]: ", default_idx + 1)?;
        writer.flush()?;
        let input = read_line(reader)?;
        if input.is_empty() {
            return Ok(options[default_idx].1);
        }
        if let Ok(num) = input.parse::<usize>() {
            if num >= 1 && num <= options.len() {
                return Ok(options[num - 1].1);
            }
        }
        writeln!(
            writer,
            "Please enter a number between 1 and {}, or press Enter for default.",
            options.len()
        )?;
    }
}

fn prompt_multi<R: BufRead, W: Write, T: Copy + PartialEq>(
    reader: &mut R,
    writer: &mut W,
    step: usize,
    total: usize,
    label: &str,
    options: &[(&str, T)],
    defaults: &[usize],
) -> io::Result<Vec<T>> {
    print_step(writer, step, total, label)?;
    for (idx, (name, _)) in options.iter().enumerate() {
        let marker = if defaults.contains(&idx) {
            " (default)"
        } else {
            ""
        };
        writeln!(writer, "  {}) {}{}", idx + 1, name, marker)?;
    }

    let default_label = if defaults.is_empty() {
        "none".to_string()
    } else {
        defaults
            .iter()
            .map(|i| (i + 1).to_string())
            .collect::<Vec<_>>()
            .join(",")
    };

    loop {
        write!(
            writer,
            "Select comma-separated numbers, 'none', or Enter [{default_label}]: "
        )?;
        writer.flush()?;
        let input = read_line(reader)?;
        if input.is_empty() {
            return Ok(defaults.iter().map(|&i| options[i].1).collect());
        }
        if input.eq_ignore_ascii_case("none") {
            return Ok(Vec::new());
        }

        let mut selected = Vec::new();
        let mut valid = true;
        for part in input.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<usize>() {
                Ok(num) if num >= 1 && num <= options.len() => {
                    let val = options[num - 1].1;
                    if !selected.contains(&val) {
                        selected.push(val);
                    }
                }
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            return Ok(selected);
        }
        writeln!(
            writer,
            "Invalid selection. Use numbers 1-{} separated by commas, or 'none'.",
            options.len()
        )?;
    }
}

pub fn prompt_config<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<ProjectConfig> {
    if use_color() {
        writeln!(writer, "{}", "Authkestra project configurator".bold())?;
    } else {
        writeln!(writer, "Authkestra project configurator")?;
    }

    let framework = prompt_single(
        reader,
        writer,
        1,
        5,
        "HTTP framework",
        &[
            ("Axum", Framework::Axum),
            ("Actix-web", Framework::Actix),
            ("Engine only (no HTTP adapter)", Framework::None),
        ],
        0,
    )?;

    let mode = prompt_single(
        reader,
        writer,
        2,
        5,
        "Auth mode",
        &[
            ("Sessions (cookie-backed)", AuthMode::Sessions),
            ("Stateless (JWT bearer tokens)", AuthMode::Stateless),
            ("Both (sessions + tokens)", AuthMode::Both),
        ],
        0,
    )?;

    let store = prompt_single(
        reader,
        writer,
        3,
        5,
        "Storage backend",
        &[
            ("Memory (local development)", StoreBackend::Memory),
            ("Redis", StoreBackend::Redis),
            ("PostgreSQL (sqlx)", StoreBackend::Postgres),
            ("SQLite (sqlx)", StoreBackend::Sqlite),
            ("MySQL (sqlx)", StoreBackend::Mysql),
        ],
        0,
    )?;

    let auth_methods = prompt_multi(
        reader,
        writer,
        4,
        5,
        "Auth methods & providers",
        &[
            ("GitHub OAuth2", AuthMethod::Github),
            ("Google OAuth2", AuthMethod::Google),
            ("Discord OAuth2", AuthMethod::Discord),
            ("OIDC discovery client", AuthMethod::Oidc),
            ("Passkeys (WebAuthn)", AuthMethod::Webauthn),
            ("TOTP authenticator apps", AuthMethod::Totp),
            ("Magic links", AuthMethod::MagicLink),
            ("Email/SMS OTP codes", AuthMethod::Otp),
            ("Recovery codes", AuthMethod::RecoveryCodes),
        ],
        &[0],
    )?;

    let capabilities = prompt_multi(
        reader,
        writer,
        5,
        5,
        "Capabilities",
        &[
            ("MCP tool guard (authkestra-mcp)", Capability::Mcp),
            (
                "Cedar policy engine (authkestra-policy)",
                Capability::Policy,
            ),
            ("OpenID Provider (authkestra-op)", Capability::Op),
            ("SSF / CAEP receiver (authkestra-ssf)", Capability::Ssf),
            ("Device signatures (authkestra-devsig)", Capability::Devsig),
            ("Bot protection (captcha)", Capability::Captcha),
        ],
        &[],
    )?;

    let auth_summary = if auth_methods.is_empty() {
        "none".to_string()
    } else {
        auth_methods
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let cap_summary = if capabilities.is_empty() {
        "none".to_string()
    } else {
        capabilities
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    writeln!(writer)?;
    writeln!(writer, "✔ Framework    {framework}")?;
    writeln!(writer, "✔ Mode         {mode}")?;
    writeln!(writer, "✔ Store        {store}")?;
    writeln!(writer, "✔ Auth         {auth_summary}")?;
    writeln!(writer, "✔ Capabilities {cap_summary}")?;

    Ok(ProjectConfig {
        framework,
        mode,
        store,
        auth_methods,
        capabilities,
    })
}

pub fn prompt_add<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    default_framework: Framework,
) -> io::Result<(Vec<AddTarget>, Framework)> {
    const OPTIONS: &[AddTarget] = &[
        AddTarget::Webauthn,
        AddTarget::Mcp,
        AddTarget::Policy,
        AddTarget::Totp,
        AddTarget::Github,
        AddTarget::Google,
        AddTarget::Discord,
        AddTarget::Oidc,
        AddTarget::MagicLink,
        AddTarget::Otp,
        AddTarget::RecoveryCodes,
        AddTarget::Op,
        AddTarget::Ssf,
        AddTarget::Devsig,
        AddTarget::Captcha,
        AddTarget::Redis,
        AddTarget::Postgres,
        AddTarget::Sqlite,
        AddTarget::Mysql,
    ];

    print_step(writer, 1, 2, "What do you want to add?")?;
    for (idx, target) in OPTIONS.iter().enumerate() {
        writeln!(
            writer,
            "  {:>2}) {} ({})",
            idx + 1,
            target.label(),
            target.as_str()
        )?;
    }

    let items = loop {
        write!(writer, "Select comma-separated numbers or names [1]: ")?;
        writer.flush()?;
        let input = read_line(reader)?;
        if input.is_empty() {
            break vec![OPTIONS[0]];
        }
        let mut selected = Vec::new();
        let mut valid = true;
        for part in input.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = if let Ok(num) = trimmed.parse::<usize>() {
                if num >= 1 && num <= OPTIONS.len() {
                    Some(OPTIONS[num - 1])
                } else {
                    None
                }
            } else {
                AddTarget::from_name(trimmed)
            };
            match parsed {
                Some(val) => {
                    if !selected.contains(&val) {
                        selected.push(val);
                    }
                }
                None => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && !selected.is_empty() {
            break selected;
        }
        writeln!(
            writer,
            "Invalid selection. Enter numbers 1-{} or feature names (e.g. webauthn,mcp).",
            OPTIONS.len()
        )?;
    };

    let fw_default = match default_framework {
        Framework::Axum => 0,
        Framework::Actix => 1,
        Framework::None => 2,
    };
    let framework = prompt_single(
        reader,
        writer,
        2,
        2,
        "Confirm HTTP adapter",
        &[
            ("Axum", Framework::Axum),
            ("Actix-web", Framework::Actix),
            ("Engine only (no HTTP adapter)", Framework::None),
        ],
        fw_default,
    )?;

    Ok((items, framework))
}
