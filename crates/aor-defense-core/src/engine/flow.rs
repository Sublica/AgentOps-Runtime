use super::*;
use crate::paths::normalize_lexical_path;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(super) struct ScriptFlow {
    pub io: ScriptIo,
    downloads: BTreeSet<PathBuf>,
}

impl ScriptFlow {
    pub fn new(io: ScriptIo) -> Self {
        Self {
            io,
            ..Default::default()
        }
    }

    pub fn download(&mut self, cmd: &str, args: &[String], outputs: Vec<String>) {
        let (short, long) = if cmd == "curl" {
            ('o', "--output")
        } else {
            ('O', "--output-document")
        };
        self.downloads
            .extend(outputs.iter().map(|p| normalize_lexical_path(Path::new(p))));
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            if arg == "--" {
                break;
            }
            let dest = if arg == long {
                args.next()
            } else if let Some(value) = arg.strip_prefix(long) {
                value.strip_prefix('=')
            } else if arg.starts_with('-') && !arg.starts_with("--") {
                arg.split_once(short).and_then(|(_, tail)| {
                    if tail.is_empty() {
                        args.next()
                    } else {
                        Some(tail)
                    }
                })
            } else {
                None
            };
            if let Some(path) = dest.filter(|p| !matches!(*p, "" | "-")) {
                self.downloads
                    .insert(normalize_lexical_path(Path::new(path)));
            }
        }
    }

    pub fn executes_download(&self, program: Option<&String>, cmd: &str, args: &[String]) -> bool {
        let downloaded = |s: &String| {
            self.downloads
                .contains(&normalize_lexical_path(Path::new(s)))
        };
        if self.downloads.is_empty() {
            return false;
        }
        if program.is_some_and(downloaded) {
            return true;
        }
        if !is_shell_or_interpreter_cmd(cmd) {
            return false;
        }
        let mut words = args.iter();
        while let Some(arg) = words.next() {
            match arg.as_str() {
                "-c" | "--command" | "--eval" | "-lc" => return false,
                "-e" if interpreter(cmd) => return false,
                "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file" if is_shell(cmd) => {
                    words.next();
                }
                opt if opt.starts_with(['-', '+']) => continue,
                _ => return downloaded(arg),
            }
        }
        false
    }
}

pub(super) fn literal_output(cmd: &str, args: &[String]) -> String {
    let mut words = args.iter().map(String::as_str);
    if cmd == "printf" {
        let fmt = words.next().unwrap_or_default();
        let mut result = String::new();
        let mut chars = fmt.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '%' => match chars.next() {
                    Some('s' | 'b') => result.push_str(words.next().unwrap_or_default()),
                    Some(c) => result.push(c),
                    None => result.push('%'),
                },
                '\\' if chars.as_str().starts_with('n') => {
                    chars.next();
                    result.push('\n');
                }
                c => result.push(c),
            }
        }
        if fmt == "%s" {
            result.extend(words);
        }
        return result;
    }
    words
        .skip_while(|w| matches!(*w, "-e" | "-n" | "-E"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn strips_shims(
    scope: &SelfTamperPolicy,
    cmd: Option<&str>,
    prefix: bool,
    token: &str,
) -> bool {
    if scope.shim_dirs.is_empty() {
        return false;
    }
    if cmd == Some("unset") && token == "PATH" {
        return true;
    }
    if !prefix && !matches!(cmd, Some("export" | "declare" | "typeset")) {
        return false;
    }
    let Some(path) = token.strip_prefix("PATH=") else {
        return false;
    };
    !path
        .split(if cfg!(windows) { ';' } else { ':' })
        .any(|part| {
            matches!(
                part,
                "$PATH" | "${PATH}" | "$ORDITELA_DEFENSE_SHIM_DIR" | "${ORDITELA_DEFENSE_SHIM_DIR}"
            ) || scope.shim_dirs.iter().any(|dir| dir == Path::new(part))
        })
}
