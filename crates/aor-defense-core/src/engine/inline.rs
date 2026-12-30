use super::*;

// Separate literals from identifiers so printing a snippet is not an API call.
fn parts(script: &str) -> (BTreeSet<&str>, Vec<&str>) {
    let mut tokens = BTreeSet::new();
    let mut strings = Vec::new();
    let mut chars = script.char_indices();
    let mut start = 0;
    while let Some((i, ch)) = chars.next() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            continue;
        }
        if let Some(token) = script.get(start..i).filter(|s| !s.is_empty()) {
            tokens.insert(token);
        }
        start = i + ch.len_utf8();
        if matches!(ch, '\'' | '"' | '\x60') {
            while let Some((end, c)) = chars.next() {
                if c == '\\' {
                    chars.next();
                } else if c == ch {
                    if let Some(value) = script.get(start..end) {
                        strings.push(value);
                    }
                    start = end + 1;
                    break;
                }
            }
        }
    }
    if let Some(last) = script.get(start..) {
        tokens.insert(last);
    }
    (tokens, strings)
}

impl Analysis<'_> {
    pub(super) fn inline(&mut self, cmd: &str, script: &str) {
        let (tokens, strings) = parts(script);
        let has = |names: &[&str]| names.iter().any(|s| tokens.contains(s));
        let deleting = has(&[
            "rmtree",
            "rmSync",
            "rmdir",
            "rmdirSync",
            "removedirs",
            "rm_rf",
            "rm_r",
            "unlink",
            "unlinkSync",
            "remove",
            "removeSync",
            "remove_file",
            "remove_dir_all",
            "FileUtils",
        ]);
        let files = has(&[
            "open",
            "readFile",
            "writeFile",
            "writeFileSync",
            "readFileSync",
            "Path",
            "File",
            "fopen",
            "file_put_contents",
            "file_get_contents",
            "copytree",
            "copyFile",
            "copyFileSync",
            "cpSync",
            "rename",
            "renameSync",
            "chmod",
            "symlink",
        ]);
        let binding = has(&["bind", "listen", "TCPServer", "HTTPServer", "createServer"]);
        if deleting {
            self.mark_delete();
        }
        for value in strings {
            if deleting || files {
                self.path(value, true);
            }
            if deleting {
                if let Some(hit) = classify_catastrophic_delete_target(value) {
                    self.high_risk.insert(hit);
                }
            }
            if binding && wildcard(value) {
                self.high_risk.insert(PublicNetworkBind);
            }
        }
        // Shell names and module imports may themselves be string literals.
        let tokens: BTreeSet<_> = script
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .collect();
        let has = |names: &[&str]| names.iter().any(|s| tokens.contains(s));
        let socket = has(&[
            "socket",
            "Socket",
            "TCPSocket",
            "fsockopen",
            "stream_socket_client",
            "createConnection",
            "net",
        ]);
        let exec = has(&[
            "exec",
            "execve",
            "execl",
            "execv",
            "dup2",
            "spawn",
            "popen",
            "system",
            "shell_exec",
            "proc_open",
            "child_process",
            "sh",
            "bash",
        ]);
        let runtime_socket = match cmd {
            "perl" => socket && has(&["connect", "INET", "STDIN"]),
            "ruby" => tokens.contains("TCPSocket"),
            "node" | "nodejs" => {
                script.contains("net.Socket")
                    || (tokens.contains("child_process") && tokens.contains("connect"))
            }
            "php" => tokens.contains("fsockopen"),
            _ => socket && has(&["connect", "subprocess"]),
        };
        if (socket && exec) || runtime_socket {
            self.high_risk.insert(ReverseShell);
        }
    }
}
