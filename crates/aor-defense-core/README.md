# aor-defense-core

Command and hook policy for agent hosts. The library has no workspace dependencies.
It inspects text, argument vectors and JSON without executing commands, reading
files, installing hooks or persisting inputs. The calling host enforces the verdict.

```rust
use aor_defense_core::{CommandDefensePolicy, HighRiskViolation, evaluate_inbound_prompt};

let policy = CommandDefensePolicy { enabled: false, ..Default::default() };
let verdict = evaluate_inbound_prompt(&policy, "Clean up via rm -rf build/cache");
assert!(verdict.high_risk.contains(&HighRiskViolation::CloudDirectDelete));
assert!(policy.evaluate_runtime("rm build/cache").is_allowed());
assert!(policy.evaluate_runtime("rm -rf /").is_blocked());
```

## Entry points

- Use `evaluate_argv` for an executable and separate arguments. Use
  `evaluate_command` for shell text. Nested scripts and substitutions are
  inspected up to depth eight. The parser does not expand arbitrary variables.
- `evaluate_inbound_payload` and `evaluate_inbound_prompt` apply cloud rules.
  `evaluate_permission` uses runtime rules for a title and optional raw input.
- `evaluate_hook_payload` inspects native tool envelopes. Explicit read-only
  file inspection is exempt from mutation checks. Credential checks still apply.
  `evaluate_invocation` also protects read targets.
- High-risk checks always run. The default local policy also requires trash
  for direct deletes. Allowed overrides and the enable flag affect only
  low-risk signals. Use `is_blocked()` for the combined decision.
- `render_hook_outcome` and `render_hook_event_outcome` return JSON, optional
  diagnostics and an exit code. Clean hooks return `{}` except for Cursor's
  explicit allow response. A host must respect the JSON result even on exit 0.

## Path resolution

`SelfTamperPolicy::new()` is deterministic. `from_env()` and the convenience
hook entry point read HOME or USERPROFILE and ORDITELA_DEFENSE_SHIM_DIR
from the process environment. Use `evaluate_hook_with_scope` to supply all
roots explicitly. Paths are compared by component with ASCII case folding.

For symlinks, pass a host lookup to `with_path_resolver`. It receives the
candidate first and then its ancestors until a canonical path is available.
This also covers files that have not been created yet. Without a lookup,
checks are lexical. The host owns filesystem access and resolution errors.
Use trusted roots and treat raw commands, paths and hook payloads as sensitive.
