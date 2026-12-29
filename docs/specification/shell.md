# Specification: the atomos Shell

The requirements of aosh, the atomos Shell -- fish 4.10.0 adopted as a
program of its own, GPL-2.0-only, that links no crate of atomos
(D-20261223-0301, D-20261223-0532; roadmap M24.47) -- each once, with a
stable identifier that is never reused (decision 0259 section 1;
CONTRIBUTING §7a rule 1): its source and that source's newest amendment,
its status, its quality key, its integrity level and the techniques that
verify it. A test names the requirement it verifies in the first line of
its doc comment, as `Verifies: REQ-SHELL-<n>`. What the Shell does as a
language, a line editor and its builtins is fish's, as fish's own manual
states it (`crates/atomos-aosh/doc_src/`); a row says what of it a test
holds. Each of the Shell's blocks claims its numbers
(`claim-number.sh REQ-SHELL`) and writes its own rows, after the others.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SHELL-2 | The built Shell shall need, as its ELF dynamic section names them, the C library (`libc`, `libm` and the dynamic linker), the compiler's runtime `libgcc_s` and `libpcre2-32`, and no other library. | M24.47, amended 2026-12-29 | in force | maintainability.modularity | major | test: scenario |
