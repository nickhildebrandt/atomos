# Specification: the command line

The requirements of the command line, `atomos` and how it speaks --
`atomos-cli`, `atomos-output`, `atomos-tui`, `atomos-error` and
`atomos-version` -- each once, with a stable identifier that is never
reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-CLI-<n>`. The rows the inventory of
sources still owes this area (part 2 of roadmap M0.129) are written by the
blocks that bring them; the command line's standard, `docs/cli/standard.md`,
keeps its own `CLI-<n>` rules.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-CLI-282 | When `atomos validate` is given a project whose every machine is valid, `atomos validate` shall judge each machine the project's `machines:` lists under a route of its own on standard error that names the machine's file, say nothing else on standard error but those routes' steps and the findings they note, and end with exit status 0. | [0028](../decisions/0028-one-way-of-speaking.md) (the status on standard error) | in force | functional.correctness | major | test: scenario, partition |
