use crate::add::{AddPlan, AddTarget};
use crate::config::{AuthMethod, AuthMode, Capability, Framework, ProjectConfig, StoreBackend};
pub use crate::probe::detect_crate_name;
use crossterm::cursor::{Hide, MoveToColumn, MoveUp, Show};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::queue;
use crossterm::style::{
    Attribute, Color, ResetColor, SetAttribute, SetBackgroundColor, SetForegroundColor,
};
use crossterm::terminal::{self, Clear, ClearType};
use std::io::{self, Write};
use std::path::PathBuf;

const MAX_VISIBLE_ROWS: usize = 8;

const COLOR_BADGE_BG: Color = Color::Rgb {
    r: 232,
    g: 93,
    b: 47,
}; // #e85d2f
const COLOR_RUST: Color = Color::Rgb {
    r: 244,
    g: 132,
    b: 95,
}; // #f4845f
const COLOR_EMERALD: Color = Color::Rgb {
    r: 52,
    g: 211,
    b: 153,
}; // #34d399
const COLOR_RAIL: Color = Color::Rgb {
    r: 82,
    g: 82,
    b: 91,
}; // #52525b
const COLOR_MUTED: Color = Color::Rgb {
    r: 161,
    g: 161,
    b: 170,
}; // #a1a1aa
const COLOR_HINT: Color = Color::Rgb {
    r: 113,
    g: 113,
    b: 122,
}; // #71717a
const COLOR_TEXT: Color = Color::Rgb {
    r: 250,
    g: 250,
    b: 250,
}; // #fafafa
const COLOR_WARN: Color = Color::Rgb {
    r: 250,
    g: 204,
    b: 21,
}; // #facc15

#[derive(Clone, Copy, Debug)]
struct SelectOption<T: Copy> {
    label: &'static str,
    hint: &'static str,
    value: T,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StepOutcome<T> {
    Confirm(T),
    Back,
}

struct RawModeGuard;

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let mut stdout = io::stdout();
        let _ = queue!(stdout, Hide);
        let _ = stdout.flush();
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        let _ = queue!(stdout, Show, ResetColor);
        let _ = stdout.flush();
        let _ = terminal::disable_raw_mode();
    }
}

fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

fn term_width() -> usize {
    terminal::size()
        .ok()
        .map(|(w, _)| w as usize)
        .filter(|&w| w > 0)
        .unwrap_or(80)
}

fn write_styled<W: Write>(
    out: &mut W,
    text: &str,
    fg: Option<Color>,
    bg: Option<Color>,
    bold: bool,
    color: bool,
) -> io::Result<()> {
    if !color {
        return write!(out, "{text}");
    }
    if bold {
        queue!(out, SetAttribute(Attribute::Bold))?;
    }
    if let Some(bg_col) = bg {
        queue!(out, SetBackgroundColor(bg_col))?;
    }
    if let Some(fg_col) = fg {
        queue!(out, SetForegroundColor(fg_col))?;
    }
    write!(out, "{text}")?;
    queue!(out, ResetColor, SetAttribute(Attribute::Reset))?;
    Ok(())
}

/// Truncate a string to fit within `max_chars`, appending `...` if shortened.
pub fn truncate_to_width(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return ".".repeat(max_chars);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Format a collapsed summary answer line (`<recap> · <value>`).
pub fn format_collapsed_line(recap: &str, value: &str) -> String {
    format!("◇  {recap} · {value}")
}

/// Compute the scrolling viewport `(start, end)` window for a list of `len` items.
pub fn viewport_window(len: usize, cursor: usize, max_visible: usize) -> (usize, usize) {
    if len <= max_visible {
        return (0, len);
    }
    let half = max_visible / 2;
    let start = if cursor < half {
        0
    } else if cursor + (max_visible - half) >= len {
        len - max_visible
    } else {
        cursor - half
    };
    (start, start + max_visible)
}

fn clear_lines<W: Write>(out: &mut W, lines: u16) -> io::Result<()> {
    if lines > 0 {
        queue!(out, MoveUp(lines))?;
    }
    queue!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown))?;
    Ok(())
}

fn print_collapsed<W: Write>(
    out: &mut W,
    recap: &str,
    value: &str,
    color: bool,
    raw_mode: bool,
    width: usize,
) -> io::Result<()> {
    let nl = if raw_mode { "\r\n" } else { "\n" };
    let prefix_len = 3 + recap.chars().count() + 3; // "◇  " + recap + " · "
    if width <= prefix_len {
        let full = truncate_to_width(&format_collapsed_line(recap, value), width);
        write!(out, "{full}{nl}")?;
        return out.flush();
    }
    let avail = width - prefix_len;
    let trimmed = truncate_to_width(value, avail);
    write_styled(out, "◇", Some(COLOR_EMERALD), None, false, color)?;
    write!(out, "  ")?;
    write_styled(out, recap, Some(COLOR_TEXT), None, true, color)?;
    write_styled(out, " · ", Some(COLOR_HINT), None, false, color)?;
    write_styled(out, &trimmed, Some(COLOR_MUTED), None, false, color)?;
    write!(out, "{nl}")?;
    out.flush()
}

/// Format a collapsed summary line strictly fitting within `width` columns.
pub fn format_collapsed_fitted(recap: &str, value: &str, width: usize) -> String {
    let mut buf = Vec::new();
    let _ = print_collapsed(&mut buf, recap, value, false, false, width);
    String::from_utf8_lossy(&buf)
        .trim_end_matches('\n')
        .to_string()
}

/// Format a question header line strictly fitting within `width` columns.
pub fn format_question_line(title: &str, step: usize, total: usize, width: usize) -> String {
    let body = format!("{title} [{step}/{total}]");
    if width <= 3 {
        truncate_to_width(&format!("◆  {body}"), width)
    } else {
        format!("◆  {}", truncate_to_width(&body, width - 3))
    }
}

/// Format a rail-prefixed status/footer/warning line strictly fitting within `width` columns.
pub fn format_rail_line(prefix_glyph: &str, text: &str, width: usize) -> String {
    if width <= 3 {
        truncate_to_width(&format!("{prefix_glyph}  {text}"), width)
    } else {
        format!("{prefix_glyph}  {}", truncate_to_width(text, width - 3))
    }
}

/// Format a single option row strictly fitting within `width` columns.
pub fn format_option_row_fitted(
    marker: &str,
    label: &str,
    hint: &str,
    label_col_w: usize,
    width: usize,
) -> String {
    let mut buf = Vec::new();
    let _ = render_option_row(
        &mut buf,
        RowState {
            focused: false,
            marker,
            marker_color: COLOR_HINT,
            label,
            hint,
        },
        RowLayout {
            label_col_w,
            width,
            color: false,
        },
    );
    String::from_utf8_lossy(&buf)
        .trim_end_matches("\r\n")
        .to_string()
}

pub fn print_intro<W: Write>(out: &mut W, subtitle: &str) -> io::Result<()> {
    let color = use_color();
    write_styled(out, "┌", Some(COLOR_RAIL), None, false, color)?;
    write!(out, "  ")?;
    write_styled(
        out,
        " authkestra v0.16 ",
        Some(COLOR_TEXT),
        Some(COLOR_BADGE_BG),
        true,
        color,
    )?;
    write!(out, " ")?;
    write_styled(
        out,
        "assisted project setup",
        Some(COLOR_TEXT),
        None,
        true,
        color,
    )?;
    writeln!(out)?;
    write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
    write!(out, "  ")?;
    write_styled(out, subtitle, Some(COLOR_MUTED), None, false, color)?;
    writeln!(out)?;
    out.flush()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitNote {
    Ok(String),
    Warn(String),
}

pub fn print_outro_wizard<W: Write>(
    out: &mut W,
    written: &[PathBuf],
    git_note: Option<&GitNote>,
    next_cmd: &str,
    dry_run: bool,
) -> io::Result<()> {
    print_outro_wizard_with_conflicts(out, written, &[], &[], git_note, next_cmd, dry_run)
}

pub fn print_outro_wizard_with_conflicts<W: Write>(
    out: &mut W,
    written: &[PathBuf],
    legacy_conflicts: &[PathBuf],
    existing_conflicts: &[PathBuf],
    git_note: Option<&GitNote>,
    next_cmd: &str,
    dry_run: bool,
) -> io::Result<()> {
    let color = use_color();
    write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
    writeln!(out)?;
    let verb = if dry_run {
        "Dry run — would write"
    } else {
        "Wrote"
    };
    for path in written {
        write_styled(out, "✔", Some(COLOR_EMERALD), None, true, color)?;
        write!(out, "  ")?;
        write_styled(
            out,
            &format!("{verb} {}", path.display()),
            Some(COLOR_EMERALD),
            None,
            false,
            color,
        )?;
        writeln!(out)?;
    }
    for path in legacy_conflicts {
        write_styled(out, "!", Some(COLOR_WARN), None, true, color)?;
        write!(out, "  ")?;
        write_styled(
            out,
            &format!(
                "Dry run — blocked by legacy module {} (move or remove to avoid rustc E0761)",
                path.display()
            ),
            Some(COLOR_WARN),
            None,
            false,
            color,
        )?;
        writeln!(out)?;
    }
    for path in existing_conflicts {
        write_styled(out, "!", Some(COLOR_WARN), None, true, color)?;
        write!(out, "  ")?;
        write_styled(
            out,
            &format!(
                "Dry run — blocked by existing file {} (re-run with --force to overwrite)",
                path.display()
            ),
            Some(COLOR_WARN),
            None,
            false,
            color,
        )?;
        writeln!(out)?;
    }
    if let Some(note) = git_note {
        match note {
            GitNote::Ok(msg) => {
                write_styled(out, "✔", Some(COLOR_EMERALD), None, true, color)?;
                write!(out, "  ")?;
                write_styled(out, msg, Some(COLOR_EMERALD), None, false, color)?;
                writeln!(out)?;
            }
            GitNote::Warn(msg) => {
                write_styled(out, "!", Some(COLOR_WARN), None, true, color)?;
                write!(out, "  ")?;
                write_styled(out, msg, Some(COLOR_WARN), None, false, color)?;
                writeln!(out)?;
            }
        }
    }
    let first_cmd = next_cmd.lines().next().unwrap_or(next_cmd);
    write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
    write!(out, "  ")?;
    write_styled(out, "Done. Next: ", Some(COLOR_MUTED), None, false, color)?;
    write_styled(out, first_cmd, Some(COLOR_TEXT), None, false, color)?;
    writeln!(out)?;
    for extra in next_cmd.lines().skip(1) {
        write!(out, "   ")?;
        write_styled(out, extra, Some(COLOR_TEXT), None, false, color)?;
        writeln!(out)?;
    }
    out.flush()
}

pub fn print_outro_init<W: Write>(
    out: &mut W,
    written: &[PathBuf],
    cargo_add: &str,
    dry_run: bool,
) -> io::Result<()> {
    print_outro_wizard(out, written, None, cargo_add, dry_run)
}

pub fn print_outro_new<W: Write>(
    out: &mut W,
    name: &str,
    written: &[PathBuf],
    dry_run: bool,
) -> io::Result<()> {
    let color = use_color();
    write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
    writeln!(out)?;
    let verb = if dry_run {
        "Dry run — would create"
    } else {
        "Created"
    };
    for path in written {
        write_styled(out, "✔", Some(COLOR_EMERALD), None, true, color)?;
        write!(out, "  ")?;
        write_styled(
            out,
            &format!("{verb} {}", path.display()),
            Some(COLOR_EMERALD),
            None,
            false,
            color,
        )?;
        writeln!(out)?;
    }
    write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
    write!(out, "  ")?;
    write_styled(
        out,
        out_next_line(name).as_str(),
        Some(COLOR_MUTED),
        None,
        false,
        color,
    )?;
    writeln!(out)?;
    out.flush()
}

fn out_next_line(name: &str) -> String {
    format!("Done. Next: cd {name} && cp -n .env.example .env # fill in secrets, then: cargo run")
}

pub fn print_outro_add<W: Write>(out: &mut W, plan: &AddPlan) -> io::Result<()> {
    let color = use_color();
    write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
    writeln!(out)?;
    for cmd in plan.cargo_add.lines() {
        write_styled(out, "✔", Some(COLOR_EMERALD), None, true, color)?;
        write!(out, "  ")?;
        write_styled(out, cmd, Some(COLOR_TEXT), None, false, color)?;
        writeln!(out)?;
    }
    if !plan.env_vars.is_empty() {
        write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
        writeln!(out)?;
        write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
        write!(out, "  ")?;
        write_styled(
            out,
            "Environment variables (.env):",
            Some(COLOR_MUTED),
            None,
            true,
            color,
        )?;
        writeln!(out)?;
        for (k, v) in &plan.env_vars {
            write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
            write!(out, "    ")?;
            write_styled(
                out,
                &format!("{k}={v}"),
                Some(COLOR_HINT),
                None,
                false,
                color,
            )?;
            writeln!(out)?;
        }
    }
    write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
    write!(out, "  ")?;
    write_styled(
        out,
        "Snippet to paste into src/auth/:",
        Some(COLOR_MUTED),
        None,
        false,
        color,
    )?;
    writeln!(out)?;
    writeln!(out, "\n{}", plan.snippet)?;
    out.flush()
}

fn cancelled_err() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "cancelled by user")
}

#[derive(Clone, Copy)]
struct RowLayout {
    label_col_w: usize,
    width: usize,
    color: bool,
}

#[derive(Clone, Copy)]
struct RowState<'a> {
    focused: bool,
    marker: &'a str,
    marker_color: Color,
    label: &'a str,
    hint: &'a str,
}

#[derive(Clone, Copy)]
struct StepHeader<'a> {
    step: usize,
    total: usize,
    title: &'a str,
    recap: &'a str,
    can_back: bool,
    color: bool,
}

fn render_option_row<W: Write>(
    out: &mut W,
    row: RowState<'_>,
    layout: RowLayout,
) -> io::Result<()> {
    let RowState {
        focused,
        marker,
        marker_color,
        label,
        hint,
    } = row;
    let RowLayout {
        label_col_w,
        width,
        color,
    } = layout;
    let rail_color = if focused { COLOR_RUST } else { COLOR_RAIL };
    if width <= 5 {
        let compact = truncate_to_width(&format!("│ {marker}"), width);
        write_styled(out, &compact, Some(rail_color), None, focused, color)?;
        return write!(out, "\r\n");
    }
    write_styled(out, "│", Some(rail_color), None, false, color)?;
    write!(out, "  ")?;
    write_styled(out, marker, Some(marker_color), None, focused, color)?;
    write!(out, " ")?;

    // Prefix width: "│  " (3) + marker (1) + " " (1) = 5
    let max_label_w = width.saturating_sub(5);
    let col_w = label_col_w.min(max_label_w);
    let disp_label = truncate_to_width(label, col_w);
    let pad = col_w.saturating_sub(disp_label.chars().count());

    write_styled(
        out,
        &disp_label,
        Some(if focused { COLOR_TEXT } else { COLOR_MUTED }),
        None,
        focused,
        color,
    )?;

    let used = 5 + col_w;
    let hint_budget = width.saturating_sub(used + 2);
    if !hint.is_empty() && hint_budget >= 6 {
        write!(out, "{:pad$}  ", "")?;
        let disp_hint = truncate_to_width(hint, hint_budget);
        write_styled(
            out,
            &disp_hint,
            Some(if focused { COLOR_MUTED } else { COLOR_HINT }),
            None,
            false,
            color,
        )?;
    }
    write!(out, "\r\n")
}

fn select_step<T: Copy>(
    out: &mut impl Write,
    header: StepHeader<'_>,
    options: &[SelectOption<T>],
    initial_cursor: usize,
) -> io::Result<StepOutcome<usize>> {
    let StepHeader {
        step,
        total,
        title,
        recap,
        can_back,
        color,
    } = header;
    let mut cursor = initial_cursor.min(options.len().saturating_sub(1));
    let mut rendered_lines: u16 = 0;

    let label_col_w = options
        .iter()
        .map(|o| o.label.chars().count())
        .max()
        .unwrap_or(16)
        .min(28);

    loop {
        let width = term_width();
        let layout = RowLayout {
            label_col_w,
            width,
            color,
        };
        clear_lines(out, rendered_lines)?;
        let mut lines: u16 = 0;

        // Spacer rail
        write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
        write!(out, "\r\n")?;
        lines += 1;

        // Question line
        if width <= 3 {
            let line = truncate_to_width(&format!("◆  {title} [{step}/{total}]"), width);
            write_styled(out, &line, Some(COLOR_TEXT), None, true, color)?;
        } else {
            let body = truncate_to_width(&format!("{title} [{step}/{total}]"), width - 3);
            let title_chars = title.chars().count();
            let title_part: String = body.chars().take(title_chars).collect();
            let step_part: String = body.chars().skip(title_chars).collect();
            write_styled(out, "◆", Some(COLOR_RUST), None, true, color)?;
            write!(out, "  ")?;
            write_styled(out, &title_part, Some(COLOR_TEXT), None, true, color)?;
            if !step_part.is_empty() {
                write_styled(out, &step_part, Some(COLOR_HINT), None, false, color)?;
            }
        }
        write!(out, "\r\n")?;
        lines += 1;

        // Options
        let (start, end) = viewport_window(options.len(), cursor, MAX_VISIBLE_ROWS);
        if start > 0 {
            let more_text =
                truncate_to_width(&format!("  ↑ {start} more"), width.saturating_sub(1));
            write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
            write_styled(out, &more_text, Some(COLOR_HINT), None, false, color)?;
            write!(out, "\r\n")?;
            lines += 1;
        }
        for (idx, opt) in options.iter().enumerate().take(end).skip(start) {
            let focused = idx == cursor;
            let (marker, marker_color) = if focused {
                ("●", COLOR_RUST)
            } else {
                ("○", COLOR_HINT)
            };
            render_option_row(
                out,
                RowState {
                    focused,
                    marker,
                    marker_color,
                    label: opt.label,
                    hint: opt.hint,
                },
                layout,
            )?;
            lines += 1;
        }
        if end < options.len() {
            let more_text = truncate_to_width(
                &format!("  ↓ {} more", options.len() - end),
                width.saturating_sub(1),
            );
            write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
            write_styled(out, &more_text, Some(COLOR_HINT), None, false, color)?;
            write!(out, "\r\n")?;
            lines += 1;
        }

        // Footer hint
        let foot = if can_back {
            "↑↓ move · Enter select · Backspace back · Esc cancel"
        } else {
            "↑↓ move · Enter select · Esc cancel"
        };
        if width <= 3 {
            let line = truncate_to_width(&format!("└  {foot}"), width);
            write_styled(out, &line, Some(COLOR_HINT), None, false, color)?;
        } else {
            let foot_disp = truncate_to_width(foot, width - 3);
            write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
            write!(out, "  ")?;
            write_styled(out, &foot_disp, Some(COLOR_HINT), None, false, color)?;
        }
        write!(out, "\r\n")?;
        lines += 1;

        out.flush()?;
        rendered_lines = lines;

        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                clear_lines(out, rendered_lines)?;
                write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
                write_styled(
                    out,
                    "  Cancelled.\r\n",
                    Some(COLOR_MUTED),
                    None,
                    false,
                    color,
                )?;
                out.flush()?;
                return Err(cancelled_err());
            }
            match key.code {
                KeyCode::Esc => {
                    clear_lines(out, rendered_lines)?;
                    write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
                    write_styled(
                        out,
                        "  Cancelled.\r\n",
                        Some(COLOR_MUTED),
                        None,
                        false,
                        color,
                    )?;
                    out.flush()?;
                    return Err(cancelled_err());
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    cursor = if cursor == 0 {
                        options.len() - 1
                    } else {
                        cursor - 1
                    };
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    cursor = (cursor + 1) % options.len();
                }
                KeyCode::Char(c) if c.is_ascii_digit() && c != '0' => {
                    let idx = (c as usize) - ('1' as usize);
                    if idx < options.len() {
                        cursor = idx;
                        clear_lines(out, rendered_lines)?;
                        print_collapsed(
                            out,
                            recap,
                            options[cursor].label,
                            color,
                            true,
                            term_width(),
                        )?;
                        return Ok(StepOutcome::Confirm(cursor));
                    }
                }
                KeyCode::Enter | KeyCode::Right => {
                    clear_lines(out, rendered_lines)?;
                    print_collapsed(out, recap, options[cursor].label, color, true, term_width())?;
                    return Ok(StepOutcome::Confirm(cursor));
                }
                KeyCode::Backspace | KeyCode::Left if can_back => {
                    clear_lines(out, rendered_lines)?;
                    // Erase the previously collapsed ◇ line above us.
                    clear_lines(out, 1)?;
                    out.flush()?;
                    return Ok(StepOutcome::Back);
                }
                _ => {}
            }
        }
    }
}

fn multi_select_step<T: Copy>(
    out: &mut impl Write,
    header: StepHeader<'_>,
    options: &[SelectOption<T>],
    initial_selected: &[bool],
    require_one: bool,
) -> io::Result<StepOutcome<Vec<usize>>> {
    let StepHeader {
        step,
        total,
        title,
        recap,
        can_back,
        color,
    } = header;
    let mut selected = initial_selected.to_vec();
    selected.resize(options.len(), false);
    let mut cursor: usize = 0;
    let mut rendered_lines: u16 = 0;
    let mut warning: Option<&'static str> = None;

    let label_col_w = options
        .iter()
        .map(|o| o.label.chars().count())
        .max()
        .unwrap_or(16)
        .min(28);

    loop {
        let width = term_width();
        let layout = RowLayout {
            label_col_w,
            width,
            color,
        };
        clear_lines(out, rendered_lines)?;
        let mut lines: u16 = 0;

        // Spacer rail
        write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
        write!(out, "\r\n")?;
        lines += 1;

        // Question line
        if width <= 3 {
            let line = truncate_to_width(&format!("◆  {title} [{step}/{total}]"), width);
            write_styled(out, &line, Some(COLOR_TEXT), None, true, color)?;
        } else {
            let body = truncate_to_width(&format!("{title} [{step}/{total}]"), width - 3);
            let title_chars = title.chars().count();
            let title_part: String = body.chars().take(title_chars).collect();
            let step_part: String = body.chars().skip(title_chars).collect();
            write_styled(out, "◆", Some(COLOR_RUST), None, true, color)?;
            write!(out, "  ")?;
            write_styled(out, &title_part, Some(COLOR_TEXT), None, true, color)?;
            if !step_part.is_empty() {
                write_styled(out, &step_part, Some(COLOR_HINT), None, false, color)?;
            }
        }
        write!(out, "\r\n")?;
        lines += 1;

        let (start, end) = viewport_window(options.len(), cursor, MAX_VISIBLE_ROWS);
        if start > 0 {
            let more_text =
                truncate_to_width(&format!("  ↑ {start} more"), width.saturating_sub(1));
            write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
            write_styled(out, &more_text, Some(COLOR_HINT), None, false, color)?;
            write!(out, "\r\n")?;
            lines += 1;
        }
        for (idx, opt) in options.iter().enumerate().take(end).skip(start) {
            let focused = idx == cursor;
            let checked = selected[idx];
            let (marker, marker_color) = if checked {
                ("◼", COLOR_EMERALD)
            } else {
                ("◻", if focused { COLOR_TEXT } else { COLOR_HINT })
            };
            render_option_row(
                out,
                RowState {
                    focused,
                    marker,
                    marker_color,
                    label: opt.label,
                    hint: opt.hint,
                },
                layout,
            )?;
            lines += 1;
        }
        if end < options.len() {
            let more_text = truncate_to_width(
                &format!("  ↓ {} more", options.len() - end),
                width.saturating_sub(1),
            );
            write_styled(out, "│", Some(COLOR_RAIL), None, false, color)?;
            write_styled(out, &more_text, Some(COLOR_HINT), None, false, color)?;
            write!(out, "\r\n")?;
            lines += 1;
        }

        if let Some(msg) = warning {
            if width <= 3 {
                let line = truncate_to_width(&format!("│  {msg}"), width);
                write_styled(out, &line, Some(COLOR_WARN), None, false, color)?;
            } else {
                write_styled(out, "│", Some(COLOR_WARN), None, false, color)?;
                write!(out, "  ")?;
                write_styled(
                    out,
                    &truncate_to_width(msg, width - 3),
                    Some(COLOR_WARN),
                    None,
                    false,
                    color,
                )?;
            }
            write!(out, "\r\n")?;
            lines += 1;
        }

        let foot = if can_back {
            "↑↓ move · Space toggle · a all · Enter confirm · Backspace back"
        } else {
            "↑↓ move · Space toggle · a all · Enter confirm · Esc cancel"
        };
        if width <= 3 {
            let line = truncate_to_width(&format!("└  {foot}"), width);
            write_styled(out, &line, Some(COLOR_HINT), None, false, color)?;
        } else {
            let foot_disp = truncate_to_width(foot, width - 3);
            write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
            write!(out, "  ")?;
            write_styled(out, &foot_disp, Some(COLOR_HINT), None, false, color)?;
        }
        write!(out, "\r\n")?;
        lines += 1;

        out.flush()?;
        rendered_lines = lines;

        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                clear_lines(out, rendered_lines)?;
                write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
                write_styled(
                    out,
                    "  Cancelled.\r\n",
                    Some(COLOR_MUTED),
                    None,
                    false,
                    color,
                )?;
                out.flush()?;
                return Err(cancelled_err());
            }
            match key.code {
                KeyCode::Esc => {
                    clear_lines(out, rendered_lines)?;
                    write_styled(out, "└", Some(COLOR_RAIL), None, false, color)?;
                    write_styled(
                        out,
                        "  Cancelled.\r\n",
                        Some(COLOR_MUTED),
                        None,
                        false,
                        color,
                    )?;
                    out.flush()?;
                    return Err(cancelled_err());
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    cursor = if cursor == 0 {
                        options.len() - 1
                    } else {
                        cursor - 1
                    };
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    cursor = (cursor + 1) % options.len();
                }
                KeyCode::Char(' ') => {
                    selected[cursor] = !selected[cursor];
                    warning = None;
                }
                KeyCode::Char('a') => {
                    let all_on = selected.iter().all(|&s| s);
                    selected.fill(!all_on);
                    warning = None;
                }
                KeyCode::Enter => {
                    let chosen: Vec<usize> = selected
                        .iter()
                        .enumerate()
                        .filter_map(|(i, &on)| on.then_some(i))
                        .collect();
                    if require_one && chosen.is_empty() {
                        warning = Some("Select at least one option with Space.");
                        continue;
                    }
                    let summary = if chosen.is_empty() {
                        "none".to_string()
                    } else {
                        chosen
                            .iter()
                            .map(|&i| options[i].label)
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    clear_lines(out, rendered_lines)?;
                    print_collapsed(out, recap, &summary, color, true, term_width())?;
                    return Ok(StepOutcome::Confirm(chosen));
                }
                KeyCode::Backspace | KeyCode::Left if can_back => {
                    clear_lines(out, rendered_lines)?;
                    clear_lines(out, 1)?;
                    out.flush()?;
                    return Ok(StepOutcome::Back);
                }
                _ => {}
            }
        }
    }
}

const FRAMEWORK_OPTIONS: &[SelectOption<Framework>] = &[
    SelectOption {
        label: "Axum",
        hint: "Tower async router + AxumState derive",
        value: Framework::Axum,
    },
    SelectOption {
        label: "Actix-web",
        hint: "Actix Scope + ActixState derive",
        value: Framework::Actix,
    },
    SelectOption {
        label: "Engine only",
        hint: "Zero HTTP adapter dependencies",
        value: Framework::None,
    },
];

const MODE_OPTIONS: &[SelectOption<AuthMode>] = &[
    SelectOption {
        label: "Sessions (cookie-backed)",
        hint: "AkWebAppEngine",
        value: AuthMode::Sessions,
    },
    SelectOption {
        label: "Stateless (JWT bearer)",
        hint: "AkApiEngine",
        value: AuthMode::Stateless,
    },
    SelectOption {
        label: "Both",
        hint: "AkEngine",
        value: AuthMode::Both,
    },
];

const STORE_OPTIONS: &[SelectOption<StoreBackend>] = &[
    SelectOption {
        label: "Memory",
        hint: "Zero-config local dev",
        value: StoreBackend::Memory,
    },
    SelectOption {
        label: "Redis",
        hint: "Shared TTL store",
        value: StoreBackend::Redis,
    },
    SelectOption {
        label: "PostgreSQL (sqlx)",
        hint: "Normalized tables + migrations",
        value: StoreBackend::Postgres,
    },
    SelectOption {
        label: "SQLite (sqlx)",
        hint: "Single-file database",
        value: StoreBackend::Sqlite,
    },
    SelectOption {
        label: "MySQL (sqlx)",
        hint: "Relational backend",
        value: StoreBackend::Mysql,
    },
];

const AUTH_OPTIONS: &[SelectOption<AuthMethod>] = &[
    SelectOption {
        label: "GitHub OAuth2",
        hint: "oauth2",
        value: AuthMethod::Github,
    },
    SelectOption {
        label: "Google OAuth2",
        hint: "oauth2",
        value: AuthMethod::Google,
    },
    SelectOption {
        label: "Discord OAuth2",
        hint: "oauth2",
        value: AuthMethod::Discord,
    },
    SelectOption {
        label: "OIDC discovery",
        hint: "oidc",
        value: AuthMethod::Oidc,
    },
    SelectOption {
        label: "Passkeys (WebAuthn)",
        hint: "webauthn-rs",
        value: AuthMethod::Webauthn,
    },
    SelectOption {
        label: "TOTP authenticator apps",
        hint: "mfa",
        value: AuthMethod::Totp,
    },
    SelectOption {
        label: "Magic links",
        hint: "email",
        value: AuthMethod::MagicLink,
    },
    SelectOption {
        label: "Email/SMS OTP codes",
        hint: "otp",
        value: AuthMethod::Otp,
    },
    SelectOption {
        label: "Recovery codes",
        hint: "backup",
        value: AuthMethod::RecoveryCodes,
    },
];

const CAP_OPTIONS: &[SelectOption<Capability>] = &[
    SelectOption {
        label: "MCP tool guard",
        hint: "authkestra-mcp",
        value: Capability::Mcp,
    },
    SelectOption {
        label: "Cedar policy engine",
        hint: "authkestra-policy",
        value: Capability::Policy,
    },
    SelectOption {
        label: "OpenID Provider",
        hint: "authkestra-op",
        value: Capability::Op,
    },
    SelectOption {
        label: "SSF / CAEP receiver",
        hint: "authkestra-ssf",
        value: Capability::Ssf,
    },
    SelectOption {
        label: "Device signatures",
        hint: "authkestra-devsig",
        value: Capability::Devsig,
    },
    SelectOption {
        label: "Bot protection",
        hint: "captcha",
        value: Capability::Captcha,
    },
];

const ADD_OPTIONS: &[SelectOption<AddTarget>] = &[
    SelectOption {
        label: "Passkeys (WebAuthn)",
        hint: "webauthn",
        value: AddTarget::Webauthn,
    },
    SelectOption {
        label: "MCP tool guard",
        hint: "authkestra-mcp",
        value: AddTarget::Mcp,
    },
    SelectOption {
        label: "Cedar policy engine",
        hint: "authkestra-policy",
        value: AddTarget::Policy,
    },
    SelectOption {
        label: "TOTP authenticator apps",
        hint: "totp",
        value: AddTarget::Totp,
    },
    SelectOption {
        label: "GitHub OAuth2",
        hint: "github",
        value: AddTarget::Github,
    },
    SelectOption {
        label: "Google OAuth2",
        hint: "google",
        value: AddTarget::Google,
    },
    SelectOption {
        label: "Discord OAuth2",
        hint: "discord",
        value: AddTarget::Discord,
    },
    SelectOption {
        label: "OIDC discovery",
        hint: "oidc",
        value: AddTarget::Oidc,
    },
    SelectOption {
        label: "Magic links",
        hint: "magic-link",
        value: AddTarget::MagicLink,
    },
    SelectOption {
        label: "Email/SMS OTP codes",
        hint: "otp",
        value: AddTarget::Otp,
    },
    SelectOption {
        label: "Recovery codes",
        hint: "recovery-codes",
        value: AddTarget::RecoveryCodes,
    },
    SelectOption {
        label: "OpenID Provider",
        hint: "authkestra-op",
        value: AddTarget::Op,
    },
    SelectOption {
        label: "SSF / CAEP receiver",
        hint: "authkestra-ssf",
        value: AddTarget::Ssf,
    },
    SelectOption {
        label: "Device signatures",
        hint: "authkestra-devsig",
        value: AddTarget::Devsig,
    },
    SelectOption {
        label: "Bot protection",
        hint: "captcha",
        value: AddTarget::Captcha,
    },
    SelectOption {
        label: "Redis store",
        hint: "redis",
        value: AddTarget::Redis,
    },
    SelectOption {
        label: "PostgreSQL store",
        hint: "sql-postgres",
        value: AddTarget::Postgres,
    },
    SelectOption {
        label: "SQLite store",
        hint: "sql-sqlite",
        value: AddTarget::Sqlite,
    },
    SelectOption {
        label: "MySQL store",
        hint: "sql-mysql",
        value: AddTarget::Mysql,
    },
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WizardOptions {
    pub ask_cargo_init: bool,
    pub ask_git_init: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WizardResult {
    pub config: ProjectConfig,
    pub init_cargo: bool,
    pub init_git: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WizardStepKind {
    CargoInit,
    Framework,
    Mode,
    Store,
    Auth,
    Capabilities,
    GitInit,
}

const CARGO_INIT_OPTIONS: &[SelectOption<bool>] = &[
    SelectOption {
        label: "Yes",
        hint: "Create Cargo.toml, src/main.rs, src/auth/",
        value: true,
    },
    SelectOption {
        label: "No",
        hint: "Write src/auth/ and .env.example only",
        value: false,
    },
];

const GIT_INIT_OPTIONS: &[SelectOption<bool>] = &[
    SelectOption {
        label: "Yes",
        hint: "Run git init and add .gitignore",
        value: true,
    },
    SelectOption {
        label: "No",
        hint: "Skip Git initialization",
        value: false,
    },
];

pub fn prompt_wizard_tui(subtitle: &str, opts: WizardOptions) -> io::Result<WizardResult> {
    let mut stdout = io::stdout();
    let color = use_color();
    print_intro(&mut stdout, subtitle)?;

    let _guard = RawModeGuard::enter()?;

    let mut steps = Vec::with_capacity(7);
    if opts.ask_cargo_init {
        steps.push(WizardStepKind::CargoInit);
    }
    steps.extend_from_slice(&[
        WizardStepKind::Framework,
        WizardStepKind::Mode,
        WizardStepKind::Store,
        WizardStepKind::Auth,
        WizardStepKind::Capabilities,
    ]);
    if opts.ask_git_init {
        steps.push(WizardStepKind::GitInit);
    }

    let total = steps.len();
    let mut cargo_idx = 0usize; // default Yes
    let mut git_idx = 0usize; // default Yes
    let mut fw_idx = 0usize;
    let mut mode_idx = 0usize;
    let mut store_idx = 0usize;
    let mut auth_sel = vec![false; AUTH_OPTIONS.len()];
    auth_sel[0] = true; // default GitHub OAuth2
    let mut cap_sel = vec![false; CAP_OPTIONS.len()];

    let mut pos = 0usize;
    while pos < total {
        let step_num = pos + 1;
        let can_back = pos > 0;
        let outcome = match steps[pos] {
            WizardStepKind::CargoInit => match select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "Initialize a Cargo crate here?",
                    recap: "Cargo",
                    can_back,
                    color,
                },
                CARGO_INIT_OPTIONS,
                cargo_idx,
            )? {
                StepOutcome::Confirm(idx) => {
                    cargo_idx = idx;
                    true
                }
                StepOutcome::Back => false,
            },
            WizardStepKind::Framework => match select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "HTTP framework",
                    recap: "Framework",
                    can_back,
                    color,
                },
                FRAMEWORK_OPTIONS,
                fw_idx,
            )? {
                StepOutcome::Confirm(idx) => {
                    fw_idx = idx;
                    true
                }
                StepOutcome::Back => false,
            },
            WizardStepKind::Mode => match select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "Auth mode",
                    recap: "Mode",
                    can_back,
                    color,
                },
                MODE_OPTIONS,
                mode_idx,
            )? {
                StepOutcome::Confirm(idx) => {
                    mode_idx = idx;
                    true
                }
                StepOutcome::Back => false,
            },
            WizardStepKind::Store => match select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "Storage backend",
                    recap: "Store",
                    can_back,
                    color,
                },
                STORE_OPTIONS,
                store_idx,
            )? {
                StepOutcome::Confirm(idx) => {
                    store_idx = idx;
                    true
                }
                StepOutcome::Back => false,
            },
            WizardStepKind::Auth => match multi_select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "Auth methods & providers",
                    recap: "Auth",
                    can_back,
                    color,
                },
                AUTH_OPTIONS,
                &auth_sel,
                false,
            )? {
                StepOutcome::Confirm(idxs) => {
                    auth_sel.fill(false);
                    for i in idxs {
                        auth_sel[i] = true;
                    }
                    true
                }
                StepOutcome::Back => false,
            },
            WizardStepKind::Capabilities => match multi_select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "Capabilities",
                    recap: "Capabilities",
                    can_back,
                    color,
                },
                CAP_OPTIONS,
                &cap_sel,
                false,
            )? {
                StepOutcome::Confirm(idxs) => {
                    cap_sel.fill(false);
                    for i in idxs {
                        cap_sel[i] = true;
                    }
                    true
                }
                StepOutcome::Back => false,
            },
            WizardStepKind::GitInit => match select_step(
                &mut stdout,
                StepHeader {
                    step: step_num,
                    total,
                    title: "Initialize a Git repository?",
                    recap: "Git",
                    can_back,
                    color,
                },
                GIT_INIT_OPTIONS,
                git_idx,
            )? {
                StepOutcome::Confirm(idx) => {
                    git_idx = idx;
                    true
                }
                StepOutcome::Back => false,
            },
        };

        if outcome {
            pos += 1;
        } else {
            pos = pos.saturating_sub(1);
        }
    }

    drop(_guard);

    let auth_methods = AUTH_OPTIONS
        .iter()
        .enumerate()
        .filter_map(|(i, o)| auth_sel[i].then_some(o.value))
        .collect();
    let capabilities = CAP_OPTIONS
        .iter()
        .enumerate()
        .filter_map(|(i, o)| cap_sel[i].then_some(o.value))
        .collect();

    Ok(WizardResult {
        config: ProjectConfig {
            framework: FRAMEWORK_OPTIONS[fw_idx].value,
            mode: MODE_OPTIONS[mode_idx].value,
            store: STORE_OPTIONS[store_idx].value,
            auth_methods,
            capabilities,
        },
        init_cargo: opts.ask_cargo_init && CARGO_INIT_OPTIONS[cargo_idx].value,
        init_git: opts.ask_git_init && GIT_INIT_OPTIONS[git_idx].value,
    })
}

pub fn prompt_config_tui(subtitle: &str) -> io::Result<ProjectConfig> {
    Ok(prompt_wizard_tui(subtitle, WizardOptions::default())?.config)
}

pub fn prompt_add_tui(
    default_framework: Framework,
    subtitle: &str,
) -> io::Result<(Vec<AddTarget>, Framework)> {
    let mut stdout = io::stdout();
    let color = use_color();
    print_intro(&mut stdout, subtitle)?;

    let _guard = RawModeGuard::enter()?;

    let mut item_sel = vec![false; ADD_OPTIONS.len()];
    let mut fw_idx = match default_framework {
        Framework::Axum => 0,
        Framework::Actix => 1,
        Framework::None => 2,
    };

    let mut step = 0usize;
    loop {
        match step {
            0 => match multi_select_step(
                &mut stdout,
                StepHeader {
                    step: 1,
                    total: 2,
                    title: "What do you want to add?",
                    recap: "Add",
                    can_back: false,
                    color,
                },
                ADD_OPTIONS,
                &item_sel,
                true,
            )? {
                StepOutcome::Confirm(idxs) => {
                    item_sel.fill(false);
                    for i in idxs {
                        item_sel[i] = true;
                    }
                    step = 1;
                }
                StepOutcome::Back => {}
            },
            1 => match select_step(
                &mut stdout,
                StepHeader {
                    step: 2,
                    total: 2,
                    title: "Confirm HTTP adapter",
                    recap: "Adapter",
                    can_back: true,
                    color,
                },
                FRAMEWORK_OPTIONS,
                fw_idx,
            )? {
                StepOutcome::Confirm(idx) => {
                    fw_idx = idx;
                    break;
                }
                StepOutcome::Back => step = 0,
            },
            _ => unreachable!(),
        }
    }

    drop(_guard);

    let items = ADD_OPTIONS
        .iter()
        .enumerate()
        .filter_map(|(i, o)| item_sel[i].then_some(o.value))
        .collect();

    Ok((items, FRAMEWORK_OPTIONS[fw_idx].value))
}
