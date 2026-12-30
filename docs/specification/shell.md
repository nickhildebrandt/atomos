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
| REQ-SHELL-446 | The built Shell shall pass every check of fish's own (`crates/atomos-aosh/data/littlecheck/checks/`) that holds behaviour it keeps, but two parts that wait for the blocks of M24.47 that bring them back (the `prompt save` and `prompt choose` part of `fish_config.fish`, block X1; the `-v` line of `version.fish`, block M1) and one check kept out of the runs as fish's own CI passes over it, never counted as passed, until the block that removes its cause brings it back (`tmux-history-pager.fish`: the pager's search answers after the screen shows the state its next key is sent on, so no wait can order them; block pagersearchevent, the search's answer said in the pager's own line), each run by the transcript runner against the program across the process boundary, in a home of its own, with its output held to the check's expectation and each change to a check named in its change notice and of these kinds alone (the program's name and places, ruling 7; a part that checks a cut feature; the tree's layout; an expression in the regex crate's syntax, which has no look-around; a letter that is not ASCII written as the Shell's escape, so that such a line holds the tokenizer's escapes rather than the decoding of the script's bytes; a `REQUIRES` of a tool the Shell does not need; a check's files copied into its own temporary directory; a race of a check's own processes or keys made one order, by a pipe or a wait for what its terminal shows; and the wait of fish's own CI, one second, taken always, never a longer one). | M24.47 | in force; not met until M24.47 | functional.correctness | major | test: scenario |
