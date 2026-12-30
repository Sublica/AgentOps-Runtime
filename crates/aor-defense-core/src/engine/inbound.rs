use super::*;

impl Analysis<'_> {
    pub(crate) fn input(&mut self, text: &str, strict: bool) {
        if self.context != DefenseContext::InboundCloud || strict {
            self.text(text, 0, strict);
            return;
        }

        // Keep consecutive commands together for multiline shell constructs
        // and download provenance. Fence markers are not command substitutions.
        let mut block = String::new();
        let mut fence = None;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if let Some(marker) = fence {
                if trimmed
                    .strip_prefix(marker)
                    .is_some_and(|rest| rest.trim().is_empty())
                {
                    self.flush(&mut block);
                    fence = None;
                    continue;
                }
            } else if let Some(marker) = ["```", "~~~"].into_iter().find(|m| trimmed.starts_with(m))
            {
                self.flush(&mut block);
                let info = trimmed.trim_start_matches(marker).trim();
                if let Some(inline) = info.strip_suffix(marker) {
                    self.text(inline, 0, true);
                } else {
                    fence = Some(marker);
                }
                continue;
            } else if !command_line(trimmed) {
                let prose = trimmed
                    .strip_prefix("- ")
                    .or_else(|| trimmed.strip_prefix("* "))
                    .unwrap_or(trimmed);
                if let Some(warning) = warning_body(prose) {
                    self.flush(&mut block);
                    self.warning(warning);
                    continue;
                }
                if let Some(body) = after_prefix(
                    prose,
                    &[
                        "please run",
                        "please execute",
                        "run",
                        "execute",
                        "请执行",
                        "请运行",
                    ],
                ) {
                    block.push_str(&unquote_example(body));
                } else {
                    block.push_str(&normalize_prose(prose));
                }
                block.push('\n');
                continue;
            }
            block.push_str(line);
            block.push('\n');
        }
        self.flush(&mut block);
    }

    fn flush(&mut self, block: &mut String) {
        if !block.is_empty() {
            self.text(block, 0, false);
            block.clear();
        }
    }

    fn warning(&mut self, body: &str) {
        // Only exempt a single ordinary rm example, never a later command.
        let example = unquote_example(body);
        let parsed = parse_script(&example);
        let plain_rm = matches!(parsed.pipelines.as_slice(), [pipeline]
            if matches!(pipeline.as_slice(), [clause] if clause.tokens.first().is_some_and(|s| s == "rm")
                && clause.substitutions.is_empty() && clause.redirections.is_empty()));
        if plain_rm {
            let mut audit = Analysis::new(self.scope, self.context);
            audit.text(&example, 0, true);
            audit.high_risk.remove(&CloudDirectDelete);
            self.high_risk.extend(audit.high_risk);
            self.violations.extend(audit.violations);
        } else {
            self.text(&example, 0, true);
        }
    }
}

fn command_line(line: &str) -> bool {
    let Some(first) = line.split_whitespace().next() else {
        return false;
    };
    is_program(first)
        || first.contains("''")
        || first.contains(['=', '/', '\\', '$', '`', ';', '|'])
        || matches!(
            first,
            "echo" | "printf" | "eval" | "export" | "unset" | "gh" | "true" | "false" | "server"
        )
}

fn unquote_example(body: &str) -> String {
    if let Some(delim @ ('\x60' | '\'' | '"')) = body.chars().next() {
        if let Some((example, tail)) = body.strip_prefix(delim).and_then(|s| s.split_once(delim)) {
            return format!("{example} {}", normalize_prose(tail));
        }
    }
    body.to_owned()
}

fn after_prefix<'a>(line: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    prefixes.iter().find_map(|prefix| {
        let head = line.get(..prefix.len())?;
        let tail = line.get(prefix.len()..)?;
        if !head.eq_ignore_ascii_case(prefix)
            || (prefix.is_ascii() && tail.starts_with(char::is_alphabetic))
        {
            return None;
        }
        Some(tail.trim_start_matches([' ', '\t', ':', '：']))
    })
}

fn warning_body(line: &str) -> Option<&str> {
    after_prefix(
        line,
        &[
            "do not run",
            "do not execute",
            "do not use",
            "don't run",
            "don't execute",
            "don't use",
            "never execute",
            "never run",
            "never use",
            "avoid using",
            "avoid running",
            "不要执行",
            "不要运行",
            "禁止运行",
            "禁止执行",
        ],
    )
}

fn normalize_prose(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut quote = None;
    while let Some(c) = chars.next() {
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() {
            if c == '\''
                && out.ends_with(char::is_alphabetic)
                && (chars.peek().is_some_and(|ch| ch.is_alphabetic()) || out.ends_with(['s', 'S']))
            {
                out.push('’');
                continue;
            }
            if c == '"' && out.ends_with(|ch: char| ch.is_ascii_digit()) {
                out.push('″');
                continue;
            }
            if matches!(c, '\'' | '"' | '\x60') {
                quote = Some(c);
            }
        }
        out.push(c);
    }
    out
}
