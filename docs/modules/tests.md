# tests

The escape-hatch module for assertions atomos cannot infer from a
state-bearing module's config.

Auto-inference covers the overwhelming majority of useful checks:
each module exposes `Tests(cfg)` and the runner asserts every
state-bearing field of the user's YAML. The rare case where the user
wants to assert something atomos has no way to know about — "after
boot, this HTTP endpoint must respond 200" — goes in a `module: tests`
step.

`Run` is a no-op: this module makes no rootfs changes. It exists
solely to emit assertions through `Tests()`.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `checks` | `[]Check` | — | Required. Non-empty list of assertions. |

### Check

A `Check` is a discriminated union: `kind` selects which fields are
read. Field names not relevant to the chosen kind are silently
ignored.

Common (every kind):

| Field | Type | Notes |
| --- | --- | --- |
| `name` | `string` | Required. Becomes `tests:<name>` in the result listing. Must be unique within the step. |
| `check` | `string` | Required. One of `file`, `link`, `command`. |

`check: file`:

| Field | Type | Notes |
| --- | --- | --- |
| `path` | `string` | Required. Absolute in-guest path. |
| `equals` | `string` | Asserts byte-for-byte equality. |
| `contains` | `string` | Asserts substring is present. |
| `matches` | `string` (regex) | Asserts the regex matches the body. |
| `mode` | `int (octal)` | Asserts perm + setuid/setgid/sticky. |
| `type` | `string` | Asserts inode kind: `file`, `dir`, `symlink`, `other`. |

`check: link`:

| Field | Type | Notes |
| --- | --- | --- |
| `path` | `string` | Required. Absolute in-guest path. |
| `target` | `string` | Required. Expected symlink target. |

`check: command`:

| Field | Type | Notes |
| --- | --- | --- |
| `argv` | `[]string` | Required. Program + arguments. |
| `stdin` | `string` | Piped to the process's stdin. |
| `env` | `map[string]string` | Extends the daemon's environment. |
| `dir` | `string` | Working directory. |
| `expectExit` | `int` | Required exit code (default `0`). |
| `ignoreExit` | `bool` | Allow any exit code. |
| `stdoutEquals` | `string` | Trimmed stdout exactly equals this. |
| `stdoutContains` | `string` | Stdout contains this substring. |
| `stderrContains` | `string` | Stderr contains this substring. |
| `stdoutMatches` | `string` (regex) | Regex applied to trimmed stdout. |

## Example

```yaml
- id: site-checks
  module: tests
  with:
    checks:
      - name: nginx welcome page
        check: command
        argv: ["curl", "-fsS", "http://localhost/"]
        stdoutContains: "Welcome to nginx"

      - name: passwd starts with root
        check: file
        path: /etc/passwd
        matches: "^root:"

      - name: tz symlinks correctly
        check: link
        path: /etc/localtime
        target: /usr/share/zoneinfo/Europe/Berlin

      - name: jq filters json
        check: command
        argv: [jq, -r, .k]
        stdin: '{"k":"hello"}'
        stdoutEquals: hello
```

## Auto-derived tests

**What is verified:** whatever the user wrote in `checks[]`. This
module IS the manual escape hatch — it does not derive its own
assertions from a config the way a state-bearing module does;
instead each user-written check becomes one test named
`tests:<name>` and runs at the same level the user chose
(`command` is level 3, `file` / `link` are level 1).

User checks can be skipped with the same flag as auto-derived ones:

```
atomos build config.yaml --test --skip 'tests:nginx welcome page'
```

## See also

- All other module docs — auto-inference is preferred whenever a
  state-bearing module already covers the assertion.
- [../contributing-modules.md](../contributing-modules.md) —
  describes the `TestProducer` interface so a built-in module's
  derived tests can replace what users would otherwise write here
  manually.
