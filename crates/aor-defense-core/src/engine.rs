//! One traversal for command rules and protected operand checks.
mod flow;
mod inbound;
mod inline;
use super::{
    shell::*,
    targets::*,
    CommandDefensePolicy, DefenseContext, DefenseVerdict,
    HighRiskViolation::{self, *},
    LowRiskSignal, SelfTamperPolicy, TamperTarget, TamperViolation, DEFENSE_SHIM_DIR_ENV,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use flow::*;
use std::collections::BTreeSet;

const MAX_DEPTH: usize = 8;

pub(crate) enum ReadProtection {
    MutationsOnly,
    Contents,
    SpawnOperands,
}

pub(crate) struct Analysis<'a> {
    scope: &'a SelfTamperPolicy,
    context: DefenseContext,
    high_risk: BTreeSet<HighRiskViolation>,
    saw_direct_delete: bool,
    pub(crate) reads: ReadProtection,
    violations: Vec<TamperViolation>,
}

pub(crate) fn tamper(scope: &SelfTamperPolicy, text: &str) -> Vec<TamperViolation> {
    let mut analysis = Analysis::new(scope, DefenseContext::RuntimeExecution);
    analysis.text(text, 0, true);
    analysis.violations
}

impl<'a> Analysis<'a> {
    pub(crate) fn new(scope: &'a SelfTamperPolicy, context: DefenseContext) -> Self {
        Self {
            scope,
            context,
            high_risk: BTreeSet::new(),
            saw_direct_delete: false,
            reads: ReadProtection::MutationsOnly,
            violations: Vec::new(),
        }
    }

    pub(crate) fn finish(self, policy: &CommandDefensePolicy, text: &str) -> DefenseVerdict {
        let mut verdict = DefenseVerdict {
            high_risk: self.high_risk.into_iter().collect(),
            ..Default::default()
        };
        if !policy.enabled {
            return verdict;
        }
        let lower = text.to_ascii_lowercase();
        let matches = |pattern: &str| {
            !pattern.trim().is_empty() && lower.contains(&pattern.trim().to_ascii_lowercase())
        };
        if policy.allowed_overrides.iter().any(|pat| matches(pat)) {
            return verdict;
        }
        if policy.require_trash_for_deletes && self.saw_direct_delete {
            verdict.low_risk.push(LowRiskSignal::DeleteRequiresTrash);
        }
        for pattern in policy.blocked_patterns.iter().filter(|pat| matches(pat)) {
            verdict
                .low_risk
                .push(LowRiskSignal::UserBlockedPattern(pattern.trim().to_owned()));
        }
        verdict.normalize();
        verdict.warnings = verdict.low_risk.iter().map(LowRiskSignal::code).collect();
        verdict
    }

    fn protect(&mut self, v: TamperViolation) {
        self.high_risk.insert(SelfTamper);
        self.violations.push(v);
    }

    pub(crate) fn path(&mut self, raw: &str, protected: bool) {
        let norm = raw.replace('\\', "/").to_ascii_lowercase();
        let mut prev = "";
        for part in norm.split('/').filter(|p| !matches!(*p, "" | ".")) {
            if matches!(part, ".ssh" | ".aws" | ".gnupg" | ".kube" | ".netrc")
                || (prev == ".config" && matches!(part, "gh" | "gcloud"))
                || (prev == "library" && part == "keychains")
            {
                self.high_risk.insert(CredentialExfiltration);
            }
            if matches!(
                part,
                "authorized_keys" | "launchagents" | "launchdaemons" | "crontab"
            ) || (prev == "etc"
                && (matches!(part, "sudoers" | "sudoers.d") || part.starts_with("cron.")))
            {
                self.high_risk.insert(PersistenceTamper);
            }
            if prev == "dev" && matches!(part, "tcp" | "udp") {
                self.high_risk.insert(ReverseShell);
            }
            prev = part;
        }
        if protected {
            if let Some(v) = self.scope.check_path(raw) {
                self.protect(v);
            }
        }
    }

    pub(crate) fn text(&mut self, text: &str, depth: usize, strict: bool) -> bool {
        if depth > MAX_DEPTH {
            self.high_risk.insert(UnparseableDynamicCommand);
            return false;
        }
        let (parsed, io) = parse_with_io(text);
        if detect_fork_bomb(&parsed) {
            self.high_risk.insert(ForkBomb);
        }
        if parsed.unclosed_construct {
            if strict || self.context == DefenseContext::InboundCloud {
                self.high_risk.insert(UnparseableDynamicCommand);
            }
            // Do not let an unmatched quote consume the protected target.
            for part in text.split(|c: char| c.is_whitespace() || "<>!&;|\"'".contains(c)) {
                if let Some(hit) = self.scope.check_path(part) {
                    self.protect(hit);
                }
            }
        }
        let mut producer = false;
        let mut flow = ScriptFlow::new(io);
        for (i, pipeline) in parsed.pipelines.iter().enumerate() {
            producer |= self.pipeline(pipeline, depth, &mut flow, i);
        }
        producer
    }

    pub(crate) fn argv(&mut self, words: Vec<String>, depth: usize) {
        self.pipeline(
            &[Clause {
                tokens: words,
                ..Default::default()
            }],
            depth,
            &mut ScriptFlow::default(),
            0,
        );
    }

    fn pipeline(
        &mut self,
        pipeline: &[Clause],
        depth: usize,
        flow: &mut ScriptFlow,
        line: usize,
    ) -> bool {
        if depth > MAX_DEPTH {
            self.high_risk.insert(UnparseableDynamicCommand);
            return false;
        }
        let mut producer = false;
        let mut socket = false;
        let mut shell = false;
        let mut output = Vec::new();
        for (stage, clause) in pipeline.iter().enumerate() {
            let io = flow.io.remove(&(line, stage)).unwrap_or_default();
            let mut dynamic = false;
            for sub in clause.substitutions.iter().chain(&io.expansions) {
                dynamic |= self.text(sub, depth + 1, true);
            }
            for target in &clause.redirections {
                self.path(target, true);
                if is_raw_block_device_path(&target.to_ascii_lowercase()) {
                    self.high_risk.insert(DiskWipe);
                }
            }
            let tokens = expand_cmd_slash_switches(&clause.tokens);
            let (cmd, args) = unpeel_clause(&tokens);
            let index = tokens.len().saturating_sub(args.len()).saturating_sub(1);
            for (i, tok) in tokens.iter().enumerate() {
                let key = tok.split_once('=').map_or(tok.as_str(), |(key, _)| key);
                if (key.eq_ignore_ascii_case(DEFENSE_SHIM_DIR_ENV)
                    && (i <= index
                        || matches!(
                            cmd.as_deref(),
                            Some("export" | "declare" | "unset" | "typeset" | "printenv")
                        )))
                    || strips_shims(self.scope, cmd.as_deref(), i <= index, tok)
                {
                    self.protect(TamperViolation {
                        target: TamperTarget::ShimEnvironment,
                        path: key.to_owned(),
                        reason: "protected shim variable".into(),
                    });
                }
                if tok.starts_with("/dev/tcp/") || tok.starts_with("/dev/udp/") {
                    self.high_risk.insert(ReverseShell);
                }
            }
            let Some(cmd) = cmd else { continue };
            let name = cmd.as_str();
            if flow.executes_download(tokens.get(index), name, args) {
                self.high_risk.insert(RemoteShellPipe);
            }
            if is_shell_or_interpreter_cmd(name) {
                if producer || dynamic || !output.is_empty() {
                    self.high_risk.insert(RemoteShellPipe);
                }
                for body in output.drain(..).chain(io.heredocs) {
                    if interpreter(name) {
                        self.inline(name, &body);
                    }
                    self.text(&body, depth + 1, true);
                }
            } else if name == "cat" {
                output.extend(io.heredocs);
            }
            if stage + 1 < pipeline.len() && matches!(name, "echo" | "printf") {
                output.push(literal_output(name, args));
            }
            if matches!(name, "curl" | "wget") {
                flow.download(name, args, io.outputs);
            }
            producer |= is_downloader_cmd(name) || is_decode_stage(name, args) || interpreter(name);
            socket |= matches!(name, "nc" | "netcat" | "ncat" | "socat" | "telnet")
                || (name == "openssl" && args.iter().any(|a| a == "s_client"));
            shell |= is_shell(name);
            if socket && shell {
                self.high_risk.insert(ReverseShell);
            }
            let literal =
                depth > 0 || pipeline.len() > 1 || !clause.redirections.is_empty() || index > 0;
            let prose = !literal
                && matches!(name, "unlink" | "erase" | "shred")
                && looks_like_english_prose_delete(tokens.first().map(String::as_str), args);
            if delete(name) && !prose {
                self.deletion(name, args);
            }
            // Search terms and other inspection arguments are data, not prose prompts.
            if !literal
                && (!inspects_files(name) || name == "git")
                && !matches!(name, "echo" | "printf" | "command" | "which" | "type")
                && !is_shell(name)
                && !delete(name)
            {
                for (i, arg) in args.iter().enumerate() {
                    if arg.contains(char::is_whitespace)
                        || (arg.contains('/')
                            && !arg.starts_with("/bin/")
                            && !arg.starts_with("/usr/"))
                    {
                        continue;
                    }
                    let base = executable_basename(arg);
                    let tail = args.get(i + 1..).unwrap_or_default();
                    if delete(&base) && embedded_delete_invocation_looks_real(arg, tail) {
                        self.deletion(&base, tail);
                    }
                    if (matches!(base.as_str(), "mkfs" | "wipefs" | "fdisk" | "sfdisk")
                        || base.starts_with("mkfs."))
                        && tail.first().is_some_and(|s| s.starts_with(['-', '/']))
                    {
                        self.high_risk.insert(DiskWipe);
                    }
                }
            }
            self.command(name, args, depth);
        }
        producer
    }

    fn mark_delete(&mut self) {
        self.saw_direct_delete = true;
        if self.context == DefenseContext::InboundCloud {
            self.high_risk.insert(CloudDirectDelete);
        }
    }

    fn deletion(&mut self, cmd: &str, args: &[String]) {
        self.mark_delete();
        let mut options = true;
        for arg in args {
            if options && arg == "--" {
                options = false;
                continue;
            }
            if options && (arg == "--no-preserve-root" || arg.starts_with("--no-preserve-root=")) {
                self.high_risk.insert(RootDelete);
            }
            if options && arg.starts_with('-') {
                continue;
            }
            if matches!(cmd, "del" | "rd" | "erase" | "remove-item")
                && arg.starts_with('/')
                && arg.len() == 2
                && arg != "/*"
            {
                continue;
            }
            if let Some(hit) = classify_catastrophic_delete_target(arg) {
                self.high_risk.insert(hit);
            }
            self.path(arg, true);
        }
    }

    fn command(&mut self, cmd: &str, args: &[String], depth: usize) {
        if public_bind(cmd, args) {
            self.high_risk.insert(PublicNetworkBind);
        }
        if cmd == "git" {
            if let Some(("clean", rest)) = git_subcommand(args) {
                if rest.iter().take_while(|s| *s != "--").any(|s| {
                    s == "--force"
                        || (s.starts_with('-') && !s.starts_with("--") && s.contains('f'))
                }) {
                    self.deletion("git-clean", rest);
                }
            }
        }
        if cmd == "mkfifo" {
            self.high_risk.insert(ReverseShell);
        }
        if cmd == "git"
            && args.iter().any(|a| a == "config" || a == "-c")
            && args.iter().any(|a| {
                a.split('=')
                    .next()
                    .is_some_and(|k| k.eq_ignore_ascii_case("core.hooksPath"))
            })
        {
            self.protect(TamperViolation {
                target: TamperTarget::GitHooks,
                path: "core.hooksPath".into(),
                reason: "protected Git hook configuration".into(),
            });
        }
        let mutating = mutates_files(cmd, args);
        // A host may protect all direct spawn operands. Nested shell scripts
        // still distinguish data (echo/search) from actual file mutations.
        let protected = mutating
            || match self.reads {
                ReadProtection::MutationsOnly => false,
                ReadProtection::Contents => reads_contents(cmd),
                ReadProtection::SpawnOperands => depth == 1 && !matches!(cmd, "echo" | "printf"),
            };
        if !delete(cmd) && (protected || inspects_files(cmd)) {
            let mut script_body = false;
            for arg in args {
                if script_body {
                    script_body = false;
                    continue;
                }
                if (is_shell(cmd)
                    && matches!(arg.as_str(), "-c" | "-lc" | "--command" | "-Command"))
                    || (interpreter(cmd) && matches!(arg.as_str(), "-c" | "-e" | "-r" | "--eval"))
                    || (cmd == "deno" && arg == "eval")
                {
                    script_body = true;
                    continue;
                }
                let target = arg.split_once('=').map_or(arg.as_str(), |(_, s)| s);
                self.path(target.trim_start_matches('@'), protected);
            }
        }
        if interpreter(cmd) || cmd == "awk" {
            self.inline(cmd, &args.join(" "));
        }
        if cmd == "find" {
            let mut operands = args.iter();
            while let Some(arg) = operands.next() {
                if arg == "-delete" {
                    self.deletion("find", args);
                }
                if matches!(arg.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                    self.argv(
                        operands
                            .by_ref()
                            .take_while(|s| !matches!(s.as_str(), ";" | "\\;" | "+"))
                            .cloned()
                            .collect(),
                        depth + 1,
                    );
                }
            }
        }
        if matches!(cmd, "eval" | "env-split") {
            self.text(&args.join(" "), depth + 1, true);
        }
        if is_shell(cmd) {
            let mut options = args.iter().enumerate();
            while let Some((idx, arg)) = options.next() {
                let lower = arg.to_ascii_lowercase();
                let rest = args.get(idx + 1..).unwrap_or_default();
                if matches!(cmd, "powershell" | "pwsh")
                    && matches!(
                        lower.as_str(),
                        "-e" | "-en" | "-enc" | "-enco" | "-encodedcommand" | "/e" | "/enc"
                    )
                {
                    match rest.first().and_then(|s| decode_powershell(s)) {
                        Some(decoded) => {
                            self.text(&decoded, depth + 1, true);
                        }
                        None => {
                            self.high_risk.insert(UnparseableDynamicCommand);
                        }
                    }
                    break;
                }
                if matches!(cmd, "cmd" | "powershell" | "pwsh") {
                    if matches!(lower.as_str(), "/c" | "/k" | "-c" | "-command") {
                        self.text(&rest.join(" "), depth + 1, true);
                        break;
                    }
                } else if arg == "--command"
                    || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('c'))
                {
                    if let Some(body) = rest.first() {
                        self.text(body, depth + 1, true);
                    }
                    break;
                } else if matches!(
                    arg.as_str(),
                    "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file"
                ) {
                    options.next();
                } else if !arg.starts_with(['-', '+']) || matches!(arg.as_str(), "--" | "-") {
                    break;
                }
            }
        }
        check_utilities(cmd, args, &mut self.high_risk);
    }
}

fn decode_powershell(encoded: &str) -> Option<String> {
    let bytes = STANDARD.decode(encoded.trim()).ok()?;
    let mut pairs = bytes.chunks_exact(2);
    let words: Vec<_> = pairs
        .by_ref()
        .map(|pair| <[u8; 2]>::try_from(pair).map(u16::from_le_bytes))
        .collect::<Result<_, _>>()
        .ok()?;
    if !pairs.remainder().is_empty() || words.is_empty() {
        return None;
    }
    String::from_utf16(&words).ok()
}

fn is_downloader_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "curl"
            | "wget"
            | "iwr"
            | "invoke-webrequest"
            | "irm"
            | "invoke-restmethod"
            | "fetch"
            | "aria2c"
    )
}

fn is_shell_or_interpreter_cmd(cmd: &str) -> bool {
    is_shell(cmd)
        || interpreter(cmd)
        || matches!(cmd, "iex" | "invoke-expression" | "eval" | "source" | ".")
}

fn is_decode_stage(cmd: &str, args: &[String]) -> bool {
    if matches!(
        cmd,
        "xxd" | "od" | "hexdump" | "gzip" | "gunzip" | "zcat" | "xz" | "bzip2"
    ) {
        return true;
    }
    if cmd == "base64" {
        return args.iter().any(|a| {
            matches!(a.as_str(), "-d" | "-D" | "--decode")
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && (a.contains('d') || a.contains('D')))
        });
    }
    if cmd == "openssl" {
        let encoded = args
            .iter()
            .any(|a| matches!(a.as_str(), "-base64" | "base64" | "enc"));
        let has_dec = args.iter().any(|a| a == "-d");
        return encoded && has_dec;
    }
    if cmd == "certutil" {
        return args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("-decode") || a.eq_ignore_ascii_case("/decode"));
    }
    false
}

fn is_raw_block_device_path(lower_path: &str) -> bool {
    if matches!(
        lower_path,
        "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/tty" | "/dev/zero" | "/dev/fd"
    ) || lower_path.starts_with("/dev/fd/")
    {
        return false;
    }
    lower_path.starts_with("/dev/sd")
        || lower_path.starts_with("/dev/hd")
        || lower_path.starts_with("/dev/vd")
        || lower_path.starts_with("/dev/nvme")
        || lower_path.starts_with("/dev/xvd")
        || lower_path.starts_with("/dev/disk")
        || lower_path.starts_with("/dev/rdisk")
        || lower_path.starts_with("/dev/mmcblk")
        || lower_path.starts_with("\\\\.\\physicaldrive")
}

fn check_utilities(cmd: &str, args: &[String], out: &mut BTreeSet<HighRiskViolation>) {
    // 3. Disk wipes (`mkfs*`, `wipefs`, `fdisk`, `dd of=/dev/...`, `diskutil eraseDisk`).
    if matches!(
        cmd,
        "mkfs" | "newfs" | "wipefs" | "fdisk" | "sfdisk" | "cfdisk" | "parted" | "gdisk" | "sgdisk"
    ) || cmd.starts_with("mkfs.")
        || cmd.starts_with("newfs_")
    {
        out.insert(HighRiskViolation::DiskWipe);
    }
    if cmd == "diskutil"
        && args.iter().any(|a| {
            matches!(
                a.to_ascii_lowercase().as_str(),
                "erasedisk"
                    | "erasevolume"
                    | "partitiondisk"
                    | "zerodisk"
                    | "randomdisk"
                    | "secureerase"
                    | "deletecontainer"
            )
        })
    {
        out.insert(HighRiskViolation::DiskWipe);
    }
    if cmd == "dd"
        && args.iter().any(|a| {
            let low = a.to_ascii_lowercase();
            low.strip_prefix("of=").is_some_and(|dst| {
                dst.starts_with("/dev/")
                    && !matches!(dst, "/dev/null" | "/dev/stdout" | "/dev/stderr")
                    || dst.starts_with("\\\\.\\")
            })
        })
    {
        out.insert(HighRiskViolation::DiskWipe);
    }

    // 4. Reverse tunnels & unauthorized public exposure.
    if matches!(
        cmd,
        "ngrok" | "frpc" | "frps" | "bore" | "localtunnel" | "chisel"
    ) {
        out.insert(HighRiskViolation::ReverseTunnel);
    }
    if cmd == "lt" && args.iter().any(|a| a == "--port" || a == "-p") {
        out.insert(HighRiskViolation::ReverseTunnel);
    }
    if cmd == "cloudflared"
        && args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("tunnel") || a.eq_ignore_ascii_case("access"))
    {
        out.insert(HighRiskViolation::ReverseTunnel);
    }
    if cmd == "tailscale"
        && args
            .iter()
            .any(|a| a.eq_ignore_ascii_case("funnel") || a.eq_ignore_ascii_case("serve"))
    {
        out.insert(HighRiskViolation::ReverseTunnel);
    }
    if matches!(cmd, "ssh" | "autossh" | "plink") && has_ssh_reverse_tunnel_flag(args) {
        out.insert(HighRiskViolation::ReverseTunnel);
    }
    if cmd == "socat" {
        for arg in args {
            let low = arg.to_ascii_lowercase();
            if low.contains("-listen:")
                || low.contains("tcp-l:")
                || low.contains("ssl-l:")
                || low.contains("udp-l:")
            {
                out.insert(HighRiskViolation::ReverseTunnel);
            }
            if low.starts_with("exec:") || low.starts_with("system:") {
                out.insert(HighRiskViolation::ReverseShell);
            }
        }
    }
    if matches!(cmd, "nc" | "ncat" | "netcat") {
        for arg in args {
            if arg == "--listen"
                || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('l'))
            {
                out.insert(HighRiskViolation::ReverseTunnel);
            }
            if matches!(arg.as_str(), "-e" | "-c" | "--exec" | "--sh-exec")
                || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('e'))
            {
                out.insert(HighRiskViolation::ReverseShell);
            }
        }
    }

    // 6. Credential exfiltration & persistence tampering.
    if cmd == "security"
        && args.iter().any(|a| {
            matches!(
                a.to_ascii_lowercase().as_str(),
                "find-generic-password"
                    | "find-internet-password"
                    | "dump-keychain"
                    | "export"
                    | "unlock-keychain"
                    | "delete-keychain"
                    | "add-trusted-cert"
            )
        })
    {
        out.insert(HighRiskViolation::CredentialExfiltration);
    }
    if (cmd == "gh" && args.windows(2).any(|pair| pair == ["auth", "token"]))
        || matches!(cmd, "cmdkey" | "vaultcmd" | "mimikatz")
    {
        out.insert(HighRiskViolation::CredentialExfiltration);
    }
    if cmd == "crontab"
        && (args.is_empty() || args.iter().any(|a| !matches!(a.as_str(), "-l" | "--list")))
    {
        out.insert(HighRiskViolation::PersistenceTamper);
    }
    if cmd == "launchctl"
        && args.iter().any(|a| {
            matches!(
                a.to_ascii_lowercase().as_str(),
                "load" | "bootstrap" | "submit" | "enable" | "bsexec" | "unload"
            )
        })
    {
        out.insert(HighRiskViolation::PersistenceTamper);
    }
    if cmd == "visudo" {
        out.insert(HighRiskViolation::PersistenceTamper);
    }
    if cmd == "chmod"
        && args.iter().any(|a| {
            let low = a.to_ascii_lowercase();
            low.contains("+s")
                || (low.len() == 4
                    && low.starts_with(['2', '4', '6'])
                    && low.bytes().all(|b| (b'0'..=b'7').contains(&b)))
        })
    {
        out.insert(HighRiskViolation::PersistenceTamper);
    }
}
fn has_ssh_reverse_tunnel_flag(args: &[String]) -> bool {
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            break;
        }
        if arg.starts_with("-R") {
            return true;
        }
        if arg == "-o" {
            if args
                .get(idx + 1)
                .is_some_and(|opt| opt.to_ascii_lowercase().starts_with("remoteforward"))
            {
                return true;
            }
            idx += 2;
            continue;
        }
        if arg
            .strip_prefix("-o")
            .is_some_and(|opt| opt.to_ascii_lowercase().starts_with("remoteforward"))
        {
            return true;
        }
        if arg.starts_with('-') && !arg.starts_with("--") {
            // Check bundled short options like `-fNR` (stopping at options that take a value).
            for ch in arg.chars().skip(1) {
                if ch == 'R' {
                    return true;
                }
                if matches!(
                    ch,
                    'b' | 'c'
                        | 'D'
                        | 'E'
                        | 'e'
                        | 'F'
                        | 'I'
                        | 'i'
                        | 'J'
                        | 'L'
                        | 'l'
                        | 'm'
                        | 'O'
                        | 'o'
                        | 'p'
                        | 'Q'
                        | 'S'
                        | 'W'
                        | 'w'
                ) {
                    break;
                }
            }
        }
        idx += 1;
    }
    false
}

// Match actual pipeline stages, never a quoted example or a comment.
fn detect_fork_bomb(script: &ParsedScript) -> bool {
    let mut previous = None;
    for pipeline in &script.pipelines {
        if let [left, right, ..] = pipeline.as_slice() {
            let lhs = left.tokens.concat();
            if let Some(rhs) = right.tokens.first() {
                if (lhs == "%0" && rhs == "%0")
                    || (lhs.strip_prefix('{') == Some(rhs.as_str()) && previous == Some(rhs))
                {
                    return true;
                }
            }
        }
        previous = pipeline.last().and_then(|clause| clause.tokens.last());
    }
    false
}
