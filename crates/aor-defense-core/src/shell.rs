//! Lexical shell and patch helpers. No evaluation, globbing or variable expansion.
use std::{collections::BTreeMap, mem::take};

#[derive(Default)]
pub(crate) struct ClauseIo {
    pub outputs: Vec<String>,
    pub heredocs: Vec<String>,
    pub expansions: Vec<String>,
}

// Indexed separately so callers constructing public Clause values remain compatible.
pub(crate) type ScriptIo = BTreeMap<(usize, usize), ClauseIo>;

enum Redirect {
    File { output: bool, descriptor: bool },
    Heredoc { strip_tabs: bool },
    HereString,
}

fn heredoc(chars: &mut std::str::Chars<'_>, delimiter: &str, strip_tabs: bool) -> (String, bool) {
    let mut body = String::new();
    while !chars.as_str().is_empty() {
        let rest = chars.as_str();
        let (line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
        *chars = tail.chars();
        let line = line.trim_end_matches('\r');
        let line = if strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        if line == delimiter {
            return (body, true);
        }
        body.push_str(line);
        body.push('\n');
    }
    (body, false)
}

/// One simple command with redirects removed from its argument vector.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Clause {
    pub tokens: Vec<String>,
    pub redirections: Vec<String>,
    pub substitutions: Vec<String>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct ParsedScript {
    pub pipelines: Vec<Vec<Clause>>,
    pub unclosed_construct: bool,
}

/// Parse shell operators only outside quotes. Substitutions are retained as
/// separate scripts, so recursive analysis can enforce a single depth bound.
pub fn parse_script(text: &str) -> ParsedScript {
    parse_with_io(text).0
}

pub(crate) fn parse_with_io(text: &str) -> (ParsedScript, ScriptIo) {
    let mut io = ScriptIo::new();
    let mut pending = Vec::new();
    let mut script = ParsedScript::default();
    let mut pipeline = Vec::new();
    let mut clause = Clause::default();
    let mut chars = text.chars();
    let mut quote = None;
    let mut word = String::new();
    let mut present = false;
    let mut redirect = None;
    let mut quoted_delimiter = false;
    loop {
        let next = chars.next();
        let mut c = next.unwrap_or('\n');
        let peek = chars.as_str().chars().next();
        if matches!(redirect, Some(Redirect::Heredoc { .. })) && matches!(c, '"' | '\'' | '\\') {
            quoted_delimiter = true;
        }
        if next.is_none() {
            script.unclosed_construct |= quote.is_some();
        } else if quote == Some('\'') {
            if c == '\'' {
                quote = None;
            } else {
                word.push(c);
            }
            continue;
        } else if c == '\\' {
            if peek == Some('\n') {
                chars.next();
                continue;
            }
            present = true;
            if is_windows_drive_prefix(&word)
                || (quote.is_some() && !matches!(peek, Some('"' | '\\' | '$' | '\x60')))
            {
                word.push(c);
            } else if let Some(escaped) = chars.next() {
                word.push(escaped);
            } else {
                script.unclosed_construct = true;
            }
            continue;
        } else if c == '"' || (quote.is_none() && c == '\'') {
            // A prose contraction must not conceal the following command.
            if c == '\''
                && word.ends_with(char::is_alphabetic)
                && peek.is_some_and(char::is_alphabetic)
                && !chars.as_str().contains('\'')
            {
                word.push(c);
            } else {
                present = true;
                quote = if quote.is_some() { None } else { Some(c) };
            }
            continue;
        } else if c == '$' && peek == Some('\'') && quote.is_none() {
            chars.next();
            let (decoded, closed) = consume_ansi_c_quoted(&mut chars);
            script.unclosed_construct |= !closed;
            word.push_str(&decoded);
            present = true;
            continue;
        } else if c == '\x60'
            || (peek == Some('(') && (c == '$' || (quote.is_none() && matches!(c, '<' | '>'))))
        {
            let (sub, closed) = if c == '\x60' {
                consume_backticks(&mut chars)
            } else {
                chars.next();
                consume_balanced_parens(&mut chars)
            };
            script.unclosed_construct |= !closed;
            clause.substitutions.push(sub);
            word.push_str("$(...)");
            present = true;
            continue;
        } else if quote.is_some()
            || (!c.is_whitespace() && !";&|()<>".contains(c) && (present || c != '#'))
        {
            present = true;
            word.push(c);
            continue;
        } else if c == '#' {
            for ch in chars.by_ref() {
                if ch == '\n' {
                    break;
                }
            }
            c = '\n';
        }

        let redir_op = matches!(c, '<' | '>') || (c == '&' && peek == Some('>'));
        if present {
            if let Some(op) = redirect.take() {
                let key = (script.pipelines.len(), pipeline.len());
                let target = take(&mut word);
                match op {
                    Redirect::Heredoc { strip_tabs } => {
                        pending.push((key, target, strip_tabs, take(&mut quoted_delimiter)))
                    }
                    Redirect::HereString => io.entry(key).or_default().heredocs.push(target),
                    Redirect::File { output, descriptor } => {
                        if !descriptor || !target.bytes().all(|b| b.is_ascii_digit()) {
                            if output {
                                io.entry(key).or_default().outputs.push(target.clone());
                            }
                            clause.redirections.push(target);
                        }
                    }
                }
            } else if redir_op && word.bytes().all(|b| b.is_ascii_digit()) {
                word.clear();
            } else {
                clause.tokens.push(take(&mut word));
            }
            present = false;
        }
        if redir_op {
            if c == '&' {
                chars.next();
            }
            if c == '<' && chars.as_str().starts_with('<') {
                chars.next();
                redirect = Some(if chars.as_str().starts_with('<') {
                    chars.next();
                    Redirect::HereString
                } else {
                    let strip_tabs = chars.as_str().starts_with('-');
                    if strip_tabs {
                        chars.next();
                    }
                    Redirect::Heredoc { strip_tabs }
                });
                continue;
            }
            if chars.as_str().starts_with('>') {
                chars.next();
            }
            redirect = Some(Redirect::File {
                output: c != '<',
                descriptor: chars.as_str().starts_with('&'),
            });
            if chars.as_str().starts_with(['!', '|', '&']) {
                chars.next();
            }
            continue;
        }
        if matches!(c, '\n' | '\r' | ';' | '(' | ')' | '&' | '|') {
            script.unclosed_construct |= matches!(redirect.take(), Some(Redirect::Heredoc { .. }));
            if c == '\n' {
                for (key, delimiter, strip_tabs, quoted) in pending.drain(..) {
                    let (body, closed) = heredoc(&mut chars, &delimiter, strip_tabs);
                    script.unclosed_construct |= !closed;
                    let source = io.entry(key).or_default();
                    if !quoted {
                        // Unquoted heredocs expand commands even when sent to a data-only program.
                        let mut input = body.chars();
                        while let Some(ch) = input.next() {
                            let (sub, closed) = match ch {
                                '\\' => {
                                    input.next();
                                    continue;
                                }
                                '\x60' => consume_backticks(&mut input),
                                '$' if input.as_str().starts_with('(') => {
                                    input.next();
                                    consume_balanced_parens(&mut input)
                                }
                                _ => continue,
                            };
                            script.unclosed_construct |= !closed;
                            source.expansions.push(sub);
                        }
                    }
                    source.heredocs.push(body);
                }
            }
            if !clause.tokens.is_empty()
                || !clause.redirections.is_empty()
                || io.contains_key(&(script.pipelines.len(), pipeline.len()))
            {
                pipeline.push(take(&mut clause));
            }
            let pipe = c == '|' && peek != Some('|');
            if (c == '|' && matches!(peek, Some('|' | '&'))) || (c == '&' && peek == Some('&')) {
                chars.next();
            }
            if !pipe && !pipeline.is_empty() {
                script.pipelines.push(take(&mut pipeline));
            }
        }
        if next.is_none() {
            break;
        }
    }
    (script, io)
}

/// File redirect targets in the outer script, excluding descriptor duplication.
pub fn redirect_targets(text: &str) -> Vec<String> {
    parse_script(text)
        .pipelines
        .into_iter()
        .flatten()
        .flat_map(|c| c.redirections)
        .collect()
}

pub(crate) fn is_windows_drive_prefix(s: &str) -> bool {
    matches!(s.as_bytes(), [letter,b':',..] if letter.is_ascii_alphabetic())
}

fn consume_balanced_parens(chars: &mut std::str::Chars<'_>) -> (String, bool) {
    let mut out = String::new();
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
            continue;
        }
        if in_double {
            if ch == '\\' {
                out.push(ch);
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            out.push(ch);
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                out.push(ch);
            }
            '"' => {
                in_double = true;
                out.push(ch);
            }
            '\\' => {
                out.push(ch);
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            '(' => {
                depth = depth.saturating_add(1);
                out.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return (out, true);
                }
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    (out, false)
}

fn consume_backticks(chars: &mut std::str::Chars<'_>) -> (String, bool) {
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch == '`' {
            return (out, true);
        }
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                if esc != '`' {
                    out.push('\\');
                }
                out.push(esc);
            }
            continue;
        }
        out.push(ch);
    }
    (out, false)
}

fn consume_ansi_c_quoted(chars: &mut std::str::Chars<'_>) -> (String, bool) {
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            return (out, true);
        }
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return (out, false);
        };
        match esc {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            'x' => {
                let mut hex = String::new();
                for _ in 0..2 {
                    if let Some(h) = chars.as_str().chars().next() {
                        if h.is_ascii_hexdigit() {
                            hex.push(h);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                }
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    out.push(char::from(byte));
                }
            }
            d if ('0'..='7').contains(&d) => {
                let mut oct = String::from(d);
                for _ in 0..2 {
                    if let Some(o) = chars.as_str().chars().next() {
                        if ('0'..='7').contains(&o) {
                            oct.push(o);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                }
                if let Ok(byte) = u8::from_str_radix(&oct, 8) {
                    out.push(char::from(byte));
                }
            }
            other => out.push(other),
        }
    }
    (out, false)
}

pub(crate) fn executable_basename(raw: &str) -> String {
    let normalized = if is_windows_drive_prefix(raw) || raw.starts_with("\\\\") {
        raw.rsplit(['\\', '/']).next().unwrap_or(raw)
    } else {
        raw.rsplit('/').next().unwrap_or(raw)
    };
    let lower = normalized.to_ascii_lowercase();
    if matches!(
        raw.rsplit_once('/'),
        Some(("/bin" | "/usr/bin" | "/sbin" | "/usr/sbin", _))
    ) && matches!(lower.as_str(), "r[m]" | "r?" | "[r]m" | "?m" | "[r][m]")
    {
        return "rm".into();
    }
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_owned()
}

fn is_env_assignment(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && !key.starts_with(|c: char| c.is_ascii_digit())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Expand `cmd.exe` slash-attached switches like `DEL/Q` or `rd/s/q` or `cmd/c`
/// into separate tokens `["del", "/q"]` without touching Unix paths `/bin/rm`.
pub(crate) fn expand_cmd_slash_switches(tokens: &[String]) -> Vec<String> {
    let mut expanded = Vec::new();
    if let Some((head, rest)) = tokens.first().and_then(|t| t.split_once('/')) {
        if matches!(
            head.to_ascii_lowercase().as_str(),
            "del" | "rd" | "rmdir" | "erase" | "cmd" | "cmd.exe" | "format"
        ) {
            expanded.push(head.to_owned());
            expanded.extend(
                rest.split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("/{s}")),
            );
            expanded.extend(tokens.iter().skip(1).cloned());
            return expanded;
        }
    }
    tokens.to_vec()
}
/// Strip leading env assignments (`FOO=bar`) and command wrappers (`sudo`, `doas`,
/// `env`, `command`, `nohup`, `nice`, `timeout`, `stdbuf`, `xargs`, `time`, `exec`)
/// returning `(Some(normalized_cmd), remaining_args)` of the target executable.
pub fn unpeel_clause(raw_tokens: &[String]) -> (Option<String>, &[String]) {
    let mut words = raw_tokens;
    while let [head, tail @ ..] = words {
        words = tail;
        if is_env_assignment(head) {
            continue;
        }
        let name = executable_basename(head);
        let value_options: &[&str] = match name.as_str() {
            "sudo" | "doas" => &[
                "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--chdir",
                "-D", "-T",
            ],
            "env" => &["-u", "-C", "--unset", "--chdir"],
            "nice" => &["-n", "--adjustment"],
            "timeout" => &["-k", "-s", "--signal", "--kill-after"],
            "stdbuf" => &["-i", "-o", "-e"],
            "xargs" => &["-n", "-L", "-s", "-P", "-I", "-d", "-a", "-E"],
            "npx" | "bunx" => &["-p", "--package"],
            "command" | "builtin" | "nohup" | "setsid" | "exec" | "time" => &[],
            "!" | "then" | "do" | "if" | "{" => continue,
            _ => return (Some(name), tail),
        };
        while let [opt, rest @ ..] = words {
            if name == "env" && is_env_assignment(opt) {
                words = rest;
                continue;
            }
            if !opt.starts_with('-') {
                break;
            }
            words = rest;
            if opt == "--" {
                break;
            }
            if name == "command" && matches!(opt.as_str(), "-v" | "-V") {
                return (Some(name), tail);
            }
            if name == "env" && matches!(opt.as_str(), "-S" | "--split-string") {
                return (Some("env-split".into()), rest);
            }
            if value_options.contains(&opt.as_str()) {
                if let [_, more @ ..] = rest {
                    words = more;
                }
            }
        }
        if name == "timeout" {
            if let [_, rest @ ..] = words {
                words = rest;
            }
        }
    }
    (None, &[])
}

/// Extract target file paths from Codex `apply_patch` envelopes and standard
/// unified Git diffs.
pub fn extract_patch_paths(patch_text: &str, out: &mut Vec<String>) {
    for raw_line in patch_text.lines() {
        let line = raw_line.trim();
        if let Some(paths) = line.strip_prefix("diff --git ") {
            for path in paths.split_whitespace() {
                push_non_empty(out, path.trim_matches('"'));
            }
        }
        for prefix in [
            "*** Add File:",
            "*** Update File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                push_non_empty(out, rest);
            }
        }
        for prefix in ["+++ ", "--- "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let target = rest
                    .split('\t')
                    .next()
                    .unwrap_or(rest)
                    .trim()
                    .trim_matches('"');
                if target != "/dev/null" && !target.starts_with("--- ") {
                    let stripped = target
                        .strip_prefix("a/")
                        .or_else(|| target.strip_prefix("b/"))
                        .unwrap_or(target);
                    push_non_empty(out, stripped);
                }
            }
        }
        for prefix in ["rename from ", "rename to ", "copy to "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                push_non_empty(out, rest);
            }
        }
    }
}
fn push_non_empty(out: &mut Vec<String>, text: &str) {
    let path = text.trim();
    if !path.is_empty() {
        out.push(path.to_owned());
    }
}
