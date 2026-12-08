//! Terminal output shaped like Laravel's console components (INFO/WARN/ERROR
//! lines) and Symfony's table, so `secure-lock` prints what the PHP version
//! printed. Colours only on a terminal, and never with NO_COLOR.

use std::cell::Cell;
use std::io::IsTerminal;

pub struct Out {
    color: bool,
    /// Newlines at the end of stdout, like Laravel's OutputStyle, so a
    /// component's top margin never stacks blank lines.
    trailing: Cell<usize>,
}

const RESET: &str = "\x1b[0m";

impl Out {
    pub fn new() -> Self {
        let tty = std::io::stdout().is_terminal();
        let color =
            tty && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()) && enable_ansi();
        Self {
            color,
            trailing: Cell::new(1),
        }
    }

    pub fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}{RESET}")
        } else {
            s.to_string()
        }
    }

    fn line(&self, label: &str, code: &str, message: &str) {
        let mut message = message.to_string();
        if !message.ends_with(['.', '?', '!', ':']) {
            message.push('.');
        }
        let margin = "\n".repeat(2usize.saturating_sub(self.trailing.get()));
        let label = self.paint(code, &format!(" {label} "));
        print!("{margin}  {label} {message}  \n\n");
        self.trailing.set(2);
    }

    /// `writeln`.
    pub fn print(&self, line: &str) {
        println!("{line}");
        let text = line.trim_end_matches('\n');
        self.trailing.set(line.len() - text.len() + 1);
    }

    /// `newLine($count)`.
    pub fn newline(&self, count: usize) {
        print!("{}", "\n".repeat(count));
        self.trailing.set(self.trailing.get() + count);
    }

    pub fn info(&self, message: &str) {
        self.line("INFO", "44;37", message);
    }

    pub fn warn(&self, message: &str) {
        self.line("WARN", "43;30", message);
    }

    pub fn error(&self, message: &str) {
        self.line("ERROR", "41;37", message);
    }

    /// Symfony console table, default style. Cells are (text, colour code).
    pub fn table(&self, headers: &[&str], rows: &[Vec<(String, &str)>]) {
        let widths: Vec<usize> = (0..headers.len())
            .map(|i| {
                rows.iter()
                    .map(|r| len(&r[i].0))
                    .chain([len(headers[i])])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let border = widths.iter().fold("+".to_string(), |acc, w| {
            format!("{acc}{}+", "-".repeat(w + 2))
        });
        let row = |cells: Vec<(String, &str)>| {
            cells
                .iter()
                .zip(&widths)
                .fold("|".to_string(), |acc, ((cell, code), w)| {
                    let painted = if code.is_empty() {
                        cell.clone()
                    } else {
                        self.paint(code, cell)
                    };
                    format!("{acc} {painted}{} |", " ".repeat(w - len(cell)))
                })
        };
        self.print(&border);
        self.print(&row(headers
            .iter()
            .map(|h| (h.to_string(), "32"))
            .collect()));
        self.print(&border);
        for r in rows {
            self.print(&row(r.clone()));
        }
        self.print(&border);
    }
}

fn len(s: &str) -> usize {
    s.chars().count()
}

/// Colours need virtual-terminal processing on the Windows console.
#[cfg(windows)]
fn enable_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE,
        SetConsoleMode,
    };
    // SAFETY: plain console API calls on this process's own stdout handle.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        GetConsoleMode(handle, &mut mode) != 0
            && SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}
