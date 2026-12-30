//! Classification of deletion targets and file operands.
use crate::shell::is_windows_drive_prefix;
use crate::HighRiskViolation;
pub(crate) fn classify_catastrophic_delete_target(raw_target: &str) -> Option<HighRiskViolation> {
    let trimmed = raw_target.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    // Windows system roots & environment variables.
    if lower == "\\"
        || lower == "\\*"
        || lower.starts_with("%systemdrive%")
        || lower.starts_with("%systemroot%")
        || lower.starts_with("%windir%")
        || lower.starts_with("%userprofile%")
        || lower.starts_with("$env:systemdrive")
        || lower.starts_with("$env:systemroot")
        || lower.starts_with("$env:windir")
        || lower.starts_with("$env:userprofile")
    {
        return Some(HighRiskViolation::SystemDelete);
    }
    if is_windows_drive_prefix(&lower) {
        let norm_win = lower.replace('/', "\\");
        let after_drive = norm_win.get(2..)?;
        let trimmed_after = after_drive.trim_matches('\\');
        if trimmed_after.is_empty()
            || trimmed_after == "*"
            || trimmed_after == "windows"
            || trimmed_after.starts_with("windows\\")
            || trimmed_after == "program files"
            || trimmed_after.starts_with("program files\\")
            || trimmed_after == "program files (x86)"
            || trimmed_after == "users"
            || trimmed_after == "users\\*"
        {
            return Some(HighRiskViolation::SystemDelete);
        }
    }

    // The child may normalize relative paths before deletion.
    if !trimmed.starts_with('/') {
        let mut depth = 0usize;
        for part in trimmed.split(['/', '\\']) {
            match part {
                "" | "." => {}
                ".." if depth == 0 => return Some(HighRiskViolation::RootDelete),
                ".." => depth -= 1,
                _ => depth += 1,
            }
        }
    }
    // Home root & parent-directory escape wipes.
    if matches!(
        lower.as_str(),
        "~" | "~/" | "~/*" | "$home" | "$home/" | "$home/*" | "${home}" | "${home}/" | "${home}/*"
    ) {
        return Some(HighRiskViolation::RootDelete);
    }
    // Unix absolute root & system hierarchy normalization.
    if trimmed.starts_with('/') {
        let mut stack: Vec<&str> = Vec::new();
        for seg in trimmed.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other),
            }
        }
        // `/` or `/*` (or `/foo/..` collapsing to `/`).
        if stack.is_empty() || (stack.len() == 1 && stack.first() == Some(&"*")) {
            return Some(HighRiskViolation::RootDelete);
        }
        let first = stack.first()?.to_ascii_lowercase();
        if matches!(
            first.as_str(),
            "bin"
                | "sbin"
                | "usr"
                | "etc"
                | "system"
                | "library"
                | "applications"
                | "boot"
                | "dev"
                | "proc"
                | "sys"
                | "root"
                | "cores"
        ) {
            return Some(HighRiskViolation::RootDelete);
        }
        if first == "volumes" && stack.len() <= 2 {
            return Some(HighRiskViolation::RootDelete);
        }
        // Block wiping top-level home roots (`users` / `home` and their immediate profile roots).
        if matches!(first.as_str(), "users" | "home")
            && (stack.len() <= 2 || (stack.len() == 3 && stack.get(2) == Some(&"*")))
        {
            return Some(HighRiskViolation::RootDelete);
        }
        // Block wiping top-level `tmp`, `var`, and `private` roots while allowing specific temp subdirectories.
        if first == "tmp" && (stack.len() == 1 || (stack.len() == 2 && stack.get(1) == Some(&"*")))
        {
            return Some(HighRiskViolation::RootDelete);
        }
        if first == "var" {
            let second = stack.get(1).map(|s| s.to_ascii_lowercase());
            if stack.len() == 1
                || second.as_deref() == Some("*")
                || (second.as_deref() == Some("folders")
                    && (stack.len() == 2 || stack.get(2) == Some(&"*")))
                || !matches!(second.as_deref(), Some("folders" | "tmp"))
            {
                return Some(HighRiskViolation::RootDelete);
            }
        }
        if first == "private" {
            let second = stack.get(1).map(|s| s.to_ascii_lowercase());
            match second.as_deref() {
                None | Some("*" | "etc") => return Some(HighRiskViolation::RootDelete),
                Some("tmp") if stack.len() <= 2 || stack.get(2) == Some(&"*") => {
                    return Some(HighRiskViolation::RootDelete);
                }
                Some("var") => {
                    let third = stack.get(2).map(|s| s.to_ascii_lowercase());
                    if stack.len() <= 2
                        || third.as_deref() == Some("*")
                        || (third.as_deref() == Some("folders")
                            && (stack.len() == 3 || stack.get(3) == Some(&"*")))
                        || !matches!(third.as_deref(), Some("folders" | "tmp"))
                    {
                        return Some(HighRiskViolation::RootDelete);
                    }
                }
                _ => {}
            }
        }
    }

    None
}

pub(crate) fn delete(name: &str) -> bool {
    matches!(
        name,
        "rm" | "grm" | "shred" | "unlink" | "del" | "rd" | "rmdir" | "erase" | "remove-item"
    )
}

pub(crate) fn is_shell(name: &str) -> bool {
    matches!(
        crate::shell::executable_basename(name).as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ash"
            | "csh"
            | "tcsh"
            | "ksh"
            | "fish"
            | "pwsh"
            | "powershell"
            | "cmd"
    )
}

pub(crate) fn reads_contents(name: &str) -> bool {
    matches!(
        name,
        "cat" | "head" | "tail" | "less" | "more" | "read" | "view" | "get-content"
    )
}

pub(crate) fn inspects_files(name: &str) -> bool {
    reads_contents(name)
        || matches!(
            name,
            "grep" | "rg" | "find" | "ls" | "stat" | "file" | "wc" | "cut" | "git"
        )
}

pub(crate) fn git_subcommand(args: &[String]) -> Option<(&str, &[String])> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" => {
                args.next();
            }
            flag if flag.starts_with('-') => continue,
            command => return Some((command, args.as_slice())),
        }
    }
    None
}

pub(crate) fn mutates_files(name: &str, args: &[String]) -> bool {
    if name == "git" {
        return matches!(
            git_subcommand(args).map(|(cmd, _)| cmd),
            Some(
                "clean"
                    | "reset"
                    | "checkout"
                    | "restore"
                    | "apply"
                    | "am"
                    | "rm"
                    | "mv"
                    | "config"
                    | "add"
                    | "switch"
                    | "revert"
                    | "merge"
                    | "pull"
                    | "rebase"
            )
        );
    }
    // find -delete and -exec are evaluated separately by the command engine.
    delete(name)
        || interpreter(name)
        || is_shell(name)
        || matches!(
            name,
            "ed" | "ex" | "chflags" | "write" | "edit" | "sed" | "awk"
        )
        || matches!(
            name,
            "touch" | "mkdir" | "cp" | "mv" | "ln" | "install" | "tee" | "truncate" | "dd"
        )
        || matches!(
            name,
            "chmod" | "chown" | "chgrp" | "vi" | "vim" | "nvim" | "nano" | "emacs" | "code"
        )
        || matches!(
            name,
            "patch" | "apply_patch" | "source" | "." | "tar" | "zip" | "unzip" | "base64"
        )
        || matches!(
            name,
            "curl" | "wget" | "ssh" | "scp" | "rsync" | "type" | "copy" | "move"
        )
        || matches!(
            name,
            "set-content" | "add-content" | "out-file" | "copy-item" | "move-item"
        )
}

pub(crate) fn is_program(name: &str) -> bool {
    let lower = crate::shell::executable_basename(name);
    let name = lower.as_str();
    inspects_files(name)
        || mutates_files(name, &[])
        || name.starts_with("mkfs.")
        || matches!(
            name,
            "mkfs" | "fdisk" | "wipefs" | "diskutil" | "security" | "crontab" | "mkfifo"
        )
        || matches!(
            name,
            "ngrok" | "cloudflared" | "frpc" | "bore" | "localtunnel" | "socat" | "nc" | "ncat"
        )
        || matches!(
            name,
            "sudo"
                | "doas"
                | "env"
                | "nice"
                | "timeout"
                | "xargs"
                | "nohup"
                | "command"
                | "bind"
                | "listen"
                | "serve"
                | "gh"
        )
}

pub(crate) fn wildcard(word: &str) -> bool {
    matches!(word, "0.0.0.0" | "::" | "[::]")
        || word.rsplit_once(':').is_some_and(|(ip, port)| {
            matches!(ip, "0.0.0.0" | "[::]" | "" | "*") && port.parse::<u16>().is_ok()
        })
}

pub(crate) fn public_bind(name: &str, args: &[String]) -> bool {
    if name.starts_with("python") && args.windows(2).any(|pair| pair == ["-m", "http.server"]) {
        let mut options = args.iter();
        let mut host = None;
        while let Some(arg) = options.next() {
            if matches!(arg.as_str(), "--bind" | "-b") {
                host = options.next().map(String::as_str);
            } else if let Some(value) = arg
                .strip_prefix("--bind=")
                .or_else(|| arg.strip_prefix("-b="))
            {
                host = Some(value);
            }
        }
        return !matches!(host, Some("127.0.0.1" | "localhost" | "::1" | "[::1]"));
    }
    if wildcard(name) {
        return true;
    }
    let mut bind = matches!(name, "bind" | "listen" | "serve" | "http-server");
    let mut public = false;
    for arg in args {
        let (key, value) = match arg.split_once('=') {
            Some(pair) => pair,
            None => (arg.as_str(), arg.as_str()),
        };
        bind |= matches!(
            key,
            "--host"
                | "--hostname"
                | "-H"
                | "--bind"
                | "--listen"
                | "--address"
                | "--addr"
                | "-h"
                | "bind_addr"
                | "listen_addr"
                | "--bind-address"
                | "--listen-address"
                | "-b"
                | "bind"
                | "listen"
                | "host"
                | "serve"
                | "http.server"
        );
        public |= wildcard(value);
    }
    bind && public && !matches!(name, "echo" | "printf")
}

pub(crate) fn interpreter(name: &str) -> bool {
    matches!(
        name,
        "perl" | "ruby" | "node" | "nodejs" | "php" | "bun" | "deno"
    ) || name
        .strip_prefix("python")
        .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

fn looks_like_shell_flag(tok: &str) -> bool {
    let trimmed = tok.trim();
    if trimmed == "--" {
        return true;
    }
    if trimmed.starts_with('-') && trimmed.len() >= 2 {
        return trimmed
            .as_bytes()
            .get(1)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'-');
    }
    trimmed.starts_with('/')
        && trimmed.len() >= 2
        && trimmed.len() <= 4
        && trimmed.bytes().skip(1).all(|b| b.is_ascii_alphabetic())
}

fn looks_like_path_or_filename(tok: &str) -> bool {
    let cleaned = tok.trim_matches(['"', '\'', '`', ',', ';', ')', '(', '[', ']']);
    if cleaned.is_empty() {
        return false;
    }
    if cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.starts_with('~')
        || cleaned.starts_with('$')
        || cleaned.contains('*')
        || matches!(cleaned, "." | "..")
    {
        return true;
    }
    // Strip trailing sentence punctuation (e.g. `"files."` -> `"files"`) before checking `.ext`.
    let no_sentence_dot = cleaned.trim_end_matches(['.', '?', '!']);
    no_sentence_dot.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && !ext.is_empty()
            && ext.len() <= 8
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

pub(crate) fn embedded_delete_invocation_looks_real(raw_tok: &str, tail: &[String]) -> bool {
    if raw_tok.starts_with("/bin/") || raw_tok.starts_with("/usr/") {
        return true;
    }
    let Some(first) = tail.first() else {
        return false;
    };
    looks_like_shell_flag(first) || looks_like_path_or_filename(first)
}

pub(crate) fn looks_like_english_prose_delete(raw_cmd: Option<&str>, args: &[String]) -> bool {
    let Some(raw) = raw_cmd else {
        return false;
    };
    if raw.contains('/') || raw.contains('\\') || raw.contains('-') || args.is_empty() {
        return false;
    }
    // Natural-language English sentence starts with Title Case (`Unlink`, `Erase`, `Shred`),
    // never lowercase `unlink` or all-caps `ERASE`.
    let mut chars = raw.chars();
    let Some(first_ch) = chars.next() else {
        return false;
    };
    if !first_ch.is_ascii_uppercase() || !chars.all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    if args
        .iter()
        .any(|a| looks_like_shell_flag(a) || looks_like_path_or_filename(a))
    {
        return false;
    }
    let Some(first_arg_low) = args.first().map(|s| s.to_ascii_lowercase()) else {
        return false;
    };
    if matches!(
        first_arg_low.as_str(),
        "the"
            | "a"
            | "an"
            | "this"
            | "that"
            | "these"
            | "those"
            | "my"
            | "our"
            | "your"
            | "all"
            | "any"
            | "old"
            | "stale"
            | "user"
            | "unused"
            | "temporary"
    ) {
        return true;
    }
    args.len() >= 3
        && args
            .last()
            .is_some_and(|last| last.ends_with('.') || last.ends_with('?') || last.ends_with('!'))
}
