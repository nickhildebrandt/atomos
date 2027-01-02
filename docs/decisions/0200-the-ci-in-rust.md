# 0200 -- The CI is a Rust program of the workspace's own, `cargo xtask ci`

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: the CI rebuilt in
Rust, by the owner's voice ("priority zero"); the §15 exception limited to
one module (the owner's answer Q2), the read-only rules into stage 1 (Q1),
stages 1 and 2 offline against an advisory snapshot (Q3), the one-step
setup and the preflight, the hardware-adaptive ledger and the portability
to any Debian 13 (the owner's additions of the same evening); the crate
cut, the names, the `tooling` profile, the history's place, nextest, ~~a
stage 2 across VMs~~ (amended 2026-12-28 by [0424](0424-how-a-change-lands.md): the feature tier in
parts, proven by the landing's verdict) and sccache not taken, and the order of the slices, the
coordinator's, as consequences of the owner's decision. Built: slices CI-1
and CI-2 and the setup (M0.79 to M0.81); CI-3 to CI-8 planned ·
**Supersedes:** Q-005's "one staged script", roadmap M0.38 and M3.94, the
regex walk of M14.7 · **Amends:** Q-516 and
[decision 0059](0059-the-test-strategy.md) (where the read-only rules run),
[decision 0070](0070-the-manual-built-by-mdbook-as-a-library.md) (the
manual's program is `atomos-manual-build`, started by `cargo xtask`) ·
**Paragraphs:** §2, §5, §10, §15.15 · roadmap M0.79 to M0.89 ·
[the CI](../ci.md) · [the host's tools](../host-tools.md) · **Amended
by:** [0273](0273-debian-s-formats-read-once.md), proposed (what the CI's
driver links); [0271](0271-dns-s-wire-format-read-once.md), 2026-12-24
(`atomos-dns` among the driver's leaves);
[0307](0307-atomos-ledger-the-one-log-engine.md), 2026-12-23 (the
driver's allotment, not its ledger); [0358](0358-what-stops-a-landing.md), 2026-12-25
(~~a time fails only above twice its level in a second run of one tree~~
a slowness is a time above twice its level in two runs of one tree; it
stops no landing by itself, D-20261226-1633 and 0424);
[0424](0424-how-a-change-lands.md), 2026-12-28 (a stage 2 across VMs: the feature tier in parts,
each run's events bound to its tree, the parts proven by the landing's
verdict; a skip's exit code of its own, 4);
[0427](0427-quality-assurance-and-integration-as-one-whole.md), 2026-12-28
(a test that starts a process runs in a process of its own);
the amendment of 2026-12-29 below (every fetch through the one HTTPS
client)

> **Amended 2026-12-23** ([decision 0307](0307-atomos-ledger-the-one-log-engine.md)):
> "ledger" names the one log engine's logs alone, so the driver's record of
> what the running jobs hold of the machine is its **allotment**
> (`atomos_ci::allotment::Allotment`); "the ledger" below reads so.

> **Amended 2026-12-25** ([decision 0358](0358-what-stops-a-landing.md)): the judge
> of times fails a run only where it is more than twice its level and a run
> before of the same tree was too; one such run, and one more than three
> spreads above, is said. Six spreads and a minute fail nothing any more.

## Context

The pipeline was one shell script, `ci/run-all.sh`: 9,049 lines, 166
functions, about 2,000 lines of Python in 38 inline blocks and twenty
Python programs beside it, about 90 checks, one stage after another. A research of the whole (the coordinator's, 2026-12-20)
read it on develop and found seventeen defects, most of them classes a
typed program with one parser and checked processes does not have: an
Argon2 floor check that had been dead for months (it looked for names the
code no longer had and discarded its own exit code), a secrets scan that
read only the end state of a block, a locale under which the ASCII and
invisible-character checks passed everything, a check of §3's ban on
external commands that a renamed import evaded, a dependency direction
read with awk, a link checker whose crash read as success, silent
self-disabling, a gate of the working tree rather than of the commit, a
history kept in `target/` under the wrong tier and lost with it, a stage 1
that needed the network, and eleven hand-written Rust lexers of which a
fix reached one. Of 479 commits that touched `ci/`, 37 fixed defects of the
CI itself, and about 22 of those fall into the classes above. The script
ran its stages one after another on a 64-core machine: stage 2 took 2,857 s
as the VMs' median, its three largest parts each using a few cores.

## Decision

**The CI is a Rust program of the workspace, run as `cargo xtask ci`.** The
stage names, the tiers ~~and the exit codes~~ stay; what runs them changes.
(*Amended 2026-12-24*, "one world with the product", below: the exit
codes are withdrawn from this sentence; `cargo xtask`'s are the
command-line standard's.)

### Crates

| Crate | Holds | Links |
| --- | --- | --- |
| `atomos-xtask` | the one entry, `cargo xtask <command>`: the tiers `validate`, `test` and `publish`, `validate times`, `component verify`, `setup` and `doctor`, and `build manual`, `build desktop`, `build site` and `build oracles` handed on | `atomos-ci` |
| `atomos-ci` | the driver: the model of stages and tiers, the planner, the ledger, the supervision of programs, the reaper, the history, the judge, the report, the host's tools, the fold, the resolved features' generator; and the checks written new since CI-2 that a legacy stage asks, as tasks (adopted code's record and advisories, decision 0125); every fetch over the network, through the one HTTPS client (amendment of 2026-12-29) | `atomos-accounts`, `atomos-arguments`, `atomos-cargo`, `atomos-cargo-workspace`, `atomos-checksum`, `atomos-concordance`, `atomos-conformance`, `atomos-cryptography`, `atomos-debian`, `atomos-diff`, `atomos-directories`, `atomos-dns`, `atomos-elf`, `atomos-error`, `atomos-example-operation`, `atomos-fnmatch`, `atomos-frametrace`, `atomos-gettext`, `atomos-graph`, `atomos-hexadecimal`, `atomos-http`, `atomos-http-agent`, `atomos-https`, `atomos-image-names`, `atomos-intake`, `atomos-interface-name`, `atomos-journal-export`, `atomos-json`, `atomos-lexical-path`, `atomos-output`, `atomos-programs`, `atomos-quantity-notation`, `atomos-release-record`, `atomos-revocation-reader`, `atomos-secret-patterns`, `atomos-statistics`, `atomos-suites`, `atomos-synthetic`, `atomos-syscall-process`, `atomos-task-grammar`, `atomos-terminal-text`, `atomos-test-world`, `atomos-text-location`, `atomos-toolchain-file`, `atomos-tsv`, `atomos-unit-file`, `atomos-uri`; `jiff`, `serde`, `tempfile`, `thiserror`, `toml` |
| `atomos-task-grammar` | the command line of `cargo xtask` and of `atomos-manual-build`, declared once as data in the one reader's model: the tree both programs read their words by, the words its choices take and the types its arguments are read as, none of the work its commands name (amendment of 2026-12-31) | `atomos-arguments`, `atomos-error`, `atomos-frametrace`, `atomos-output`, `atomos-programs`, `atomos-version`; `thiserror` |
| `atomos-accounts` | the one reader of the account databases' lines ([decision 0290](0290-one-reader-of-the-account-databases.md)): subuid(5), subgid(5) and nsswitch's `subid:` read as `newuidmap` reads them, which the host's check of the build sandbox's range asks; atomos-accounts is a leaf with thiserror alone, so the driver still builds while the product does not, which is what the rule protects; one reader is right (amendment of 2026-12-28) | `thiserror` |
| `atomos-arguments` | atomos's one reader of command lines: GNU's getopt_long beneath a command tree declared as data, from which the help, the completion and the surface are written; `cargo xtask`'s tree and the conformance checks over it (decision 0285; amendment of 2026-12-29) | `thiserror` |
| `atomos-cargo` | Cargo's files read -- the resolved features, Cargo's configuration (amendment of 2026-12-24) -- the resolved features written (FNV-1a moved to `atomos-checksum`, amendment of 2026-12-26); a manifest moved to `atomos-cargo-workspace` (amendment of 2026-12-28); the lock read strictly, line by line as cargo writes it, its one reader, which a shipped program's build of a project reads too (amended the same day) | `atomos-checksum`, `atomos-json`, `atomos-tsv`; `thiserror` |
| `atomos-cargo-workspace` | a manifest and the members read on the `toml` crate's document, which no shipped program links (amendment of 2026-12-28); the origin a manifest declares (amendment of 2026-12-30), its repository's URL read by the one reader of URI references | `atomos-cargo`, `atomos-fnmatch`, `atomos-uri`; `thiserror`, `toml` |
| `atomos-cddl` | CDDL (RFC 8610) read once, and the codecs its rules describe generated from it, which `atomos-conformance`'s C-GENERATED-3 generates again and compares with the tree's (amendment of 2026-12-28; roadmap M22.701) | `atomos-checksum`, `atomos-secret-patterns`, `atomos-text-location`; `thiserror` |
| `atomos-conformance` | the repository's rules as pure functions over the tree a commit holds, read from the syntax tree, each with breakers and passers a registry test holds | `atomos-arguments`, `atomos-cargo`, `atomos-cargo-workspace`, `atomos-cddl`, `atomos-ecmascript-pattern`, `atomos-error`, `atomos-fnmatch`, `atomos-gettext`, `atomos-hexadecimal`, `atomos-intake`, `atomos-lexical-path`, `atomos-manual-pictures`, `atomos-namespace`, `atomos-openapi`, `atomos-programs`, `atomos-roadmap`, `atomos-secret-patterns`, `atomos-toolchain-file`, `atomos-tree-digest`, `atomos-tsv`, `atomos-unit-file`, `atomos-uri`, `atomos-xml`; `jiff`, `memchr`, `proc-macro2`, `pulldown-cmark`, `regex`, `syn`, `thiserror`, `toml`, `unicode-normalization` |
| `atomos-debian` | Debian's own formats, read once: dpkg's status among them, which the host's tools are read from ([decision 0273](0273-debian-s-formats-read-once.md)) | `thiserror` |
| `atomos-diff` | the difference of two sequences and the unified format of two texts' ([decision 0387](0387-one-difference-of-sequences-atomos-diff.md)), by whose longest common subsequence a fold's merge matches each side's rows to the base's | nothing |
| `atomos-directories` | a person's directories, read once: the XDG Base Directory places and the user directories of `user-dirs.dirs` (amendment of 2026-12-27; roadmap M22.621), the latter by the one bounded read (amendment of 2026-12-31) | `atomos-syscall-process`; `thiserror` |
| `atomos-dns` | DNS's wire format and a host name's text, read once: the machine's host name, which a machine's key is made of ([decision 0271](0271-dns-s-wire-format-read-once.md)) | `atomos-hexadecimal`; `thiserror` |
| `atomos-elf` | the one reader of ELF files, by which the host's tools are told apart from what they load: an interpreter, its libraries and where the loader looks for them | `atomos-json`; `thiserror` |
| `atomos-error` | `said`: an error said whole (§5d rule 39), named there by every caller; what kind a JSON parser's fault is, its feature of 2026-12-26, said by `atomos-json`'s own error since the amendment of 2026-12-27 (block jsonadopt) | nothing |
| `atomos-example-operation` | how each example project that builds only with an administrator is operated to its first build, one data and the one loop, which the bench operates its copies by | `thiserror` |
| `atomos-frametrace` | the desktop's fluidity harness, whose commands the driver's `frametrace` task gives their grammar ([decision 0225](0225-the-fluidity-harness.md)) | `atomos-compositor-interface`, `atomos-output`, `atomos-statistics`; `thiserror` |
| `atomos-gettext` | GNU gettext's catalogues, read by the one reader of the format, by which a fold proves that no pick and no pin loses a translation (amendment of 2026-12-28; roadmap M3.342); the one message type (CONTRIBUTING §5d rule 28), by which the driver names a verdict's word, heading and count and says a count with its noun in its plural (§5d rule 55); and the desktop's one list of languages with the one reader of a `LINGUAS` list, which `atomos-conformance` reads by (amendment of 2026-12-30; roadmap M22.756) | `thiserror` |
| `atomos-graph` | the one engine of every graph atomos reads ([decision 0159](0159-the-dependency-model-s-engine.md)), on which the driver reads cargo's graph: what a crate's test build is built from, what its library ships, and the reverse (amendment of 2026-12-29) | `thiserror` |
| `atomos-intake` | the intake rule of the one upstream watch (roadmap M24.9), one pure function, by which the watch, the snapshot and the toolchain's pin judge an upstream's release; and the one reader of Google's listing of Chromium's releases (roadmap M4.257, amendment of 2026-12-28) | `atomos-json`, `jiff`, `serde`, `thiserror` |
| `atomos-journal-export` | systemd's Journal Export Format, read once in both its forms, by which the hardware record names what drew a machine's frames from the session's entries journalctl exports (amendment of 2026-12-30, roadmap M7.114) | `thiserror` |
| `atomos-json` | atomos's one JSON, read and written (roadmap M3.104): the records, the verdicts and the history the driver keeps, and what Cargo and the bench say | `atomos-error`, `atomos-secret`, `atomos-text-location`; `itoa`, `memchr`, `serde`, `thiserror`, `zmij` |
| `atomos-output` | the one way every tool of ours speaks to a terminal (§6b): the route, its steps, the log and the summary, and where a finding's page is in the manual, at atomos's namespace (roadmap M14.8), and the one disclosure of secret material, written to a terminal alone (amendment of 2026-12-30); its I/O is its purpose | `atomos-arguments`, `atomos-catalogue`, `atomos-error`, `atomos-json`, `atomos-namespace`, `atomos-quantity-notation`, `atomos-secret`, `atomos-syscall-process`, `atomos-terminal-text`; `serde`, `thiserror` |
| `atomos-programs` | atomos's own programs, each declared once with its crate, and the sets the release and the bench derive from that one table; the words of the one build of every program, declared once and read by the one reader of command lines (amendment of 2026-12-29, the command spelled by the standard); each program's settings declared beside it (amendment of 2026-12-30), the desktop's among them (amendment of 2027-01-01); the owner's closed list of the acts a program does by itself, which C-STATE-1 holds the grants of every change of persistent state to | `atomos-arguments`, `atomos-gettext`, `atomos-namespace`, `atomos-preferences-model`; `thiserror` |
| `atomos-preferences-model` | every setting of an atomos program declared once with its deciding level, a person's values, both settings files' forms and the one resolution of a value and its source, with no input or output (amendment of 2026-12-30; roadmap M22.617) | `atomos-cbor`, `atomos-gettext`, `atomos-hexadecimal`; `thiserror` |
| `atomos-cbor` | CBOR read and written once ([decision 0322](0322-cbor-read-and-written-once.md)), which both settings files are written in (amendment of 2026-12-30) | `thiserror` |
| `atomos-release-record` | what a release's one build attests and what its signature covers -- the list of sums, the in-toto statement, the tested run's claims it records, `CHECKS.txt`, the request and the answer the owner carries between the publishing builder and his own computer, where he signs (amended 2026-12-30: until then a signing computer) -- one definition the driver and the release signer share, its SHA-256 the one cryptography crate's, as every checksum of the driver's (decision 0115 as amended 2026-12-28 and 2026-12-30; roadmap M2.14) | `atomos-cryptography`, `atomos-dns`, `atomos-hexadecimal`, `atomos-json`, `atomos-tsv`; `jiff`, `serde`, `thiserror` |
| `atomos-secret-patterns` | the secrets scan of one file and the one redaction of evidence (decision 0059), which the secrets stage and the admission run, by its feature `scan`; whether a text holds a private key, the one judgement of it (roadmap M0.604); and the words that name a secret in a field's name, by which `atomos-conformance`'s C-SECRET-1 reads a field (amendment of 2026-12-28; roadmap M22.701) | `memchr`, `regex` |
| `atomos-statistics` | the statistics every measurement atomos judges is said in, by which the judge of times, the bench and the hardware's records judge | `thiserror` |
| `atomos-suites` | the public test collections' one table (decision 0442), which the upstream watch reads for each collection's newer version: a leaf on the table's reader and the one reader of a URI reference | `atomos-hexadecimal`, `atomos-tsv`, `atomos-uri`; `thiserror` |
| `atomos-synthetic` | the synthetic heavy user project (decision 0279 section 4), a pure function of its scale, which the bench plans; and the schema's reference grown by classes of desks, which the bench counts (amendment of 2026-12-31) | `atomos-checksum`, `atomos-yaml`; `serde`, `thiserror` |
| `atomos-syscall-process` | a process's own system calls, moved beneath `atomos-syscall`, named by each caller there: the error number, signals noted and sent, process groups, `waitid`, the subreaper, the parent's death signal, the mask, the terminal, and `openat2` (amendment of 2026-12-23); the XDG Base Directory places moved to `atomos-directories` (amendment of 2026-12-27); a process's limits, `getrlimit`, `setrlimit`, `prlimit`, `Resource` and `Rlimit` (amendment of 2026-12-28); the workspace's one seeded generator, `random::Seeded`, moved from `atomos-cryptography` so that the flakes' draws and the statistics' tests take it too (amendment of 2026-12-29); the one bounded read of a file or a stream, `bounded` (amendment of 2026-12-31); a network card named by an `InterfaceName` (amendment of 2026-12-31) | `atomos-checksum`, `atomos-interface-name`; `bitflags`, `libc`, `thiserror` |
| `atomos-interface-name` | a network interface's name, read once: the kernel's rule and systemd.link(5)'s, which every call that names a card takes (amendment of 2026-12-31) | `thiserror` |
| `atomos-test-world` | the line formats `atomos test` and the prober share and the audit record: one definition for both sides, by which the bench reads a test daemon's transcript (what a run is handed, unpacked by the one decoder, in `atomos-test-handed` since the amendment of 2026-12-30) | `atomos-hexadecimal`; `thiserror` |
| `atomos-toolchain-file` | the one reader of the toolchain's pin, `rust-toolchain.toml`: rustup's file, not Cargo's (amendment of 2026-12-24) | `atomos-cargo`; `thiserror` |
| `atomos-tsv` | tab-separated values, read once: a table's form, the columns its reader declares once, its rows read and written by it, and the repository's lists' declaration and rows (amendment of 2026-12-26) | `thiserror` |
| `atomos-checksum` | the CRCs and the one FNV-1a, its 64 bits and its 128, which the resolved features' inputs, the flakes' seed and the synthetic project's fingerprint are hashed by (amendments of 2026-12-26 and 2026-12-29) | nothing |
| `atomos-cryptography` | the one SHA-256 of atomos's own code, OpenSSL's, which a release's sums, the secrets stage's findings and the sources the driver fetches are digested by (amendment of 2026-12-29); its JOSE read and written by atomos's one JSON, a refusal placed by the one place type, its members by serde (amendment of 2026-12-31, roadmap M6.7), and by serde too `.pcrsig`'s one type in `tpm_policy`, the TPM's policies reckoned without a TPM (block sealermoment); the one TLS client and the machine's trust store, which the one HTTPS client connects with (decision 0074); `Uninterrupted`, which the bench's archive reads each socket through (§5d rule 38) | `atomos-error`, `atomos-hexadecimal`, `atomos-json`, `atomos-openssl`, `atomos-secret`, `atomos-syscall-process`, `atomos-text-location`, `atomos-tss2`; `serde`, `thiserror` |
| `atomos-tree-digest` | the one content digest of a tree (roadmap M15.77), by which C-ORIGIN-1 holds a record's line of upstream's bytes to the files below it (amendment of 2026-12-30, CONTRIBUTING §5d rule 47) | `atomos-cryptography` |
| `atomos-openssl` | the one binding to OpenSSL, rust-openssl adopted, beneath `atomos-cryptography` alone ([decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)) | `atomos-foreign`, `atomos-secret`; `bitflags`, `libc`, `thiserror` |
| `atomos-tss2` | the one binding to tpm2-tss, the TPM Software Stack, beneath `atomos-cryptography` alone and behind its feature `tpm`, which the driver does not turn on ([decision 0074](0074-the-cryptography-crate.md), [decision 0422](0422-one-standard-for-binding-a-c-library.md)) | `atomos-foreign`, `atomos-secret`; `thiserror` |
| `atomos-foreign` | what every binding of a C library shares, in safe Rust alone ([decision 0422](0422-one-standard-for-binding-a-c-library.md) section 5): a callback's body contained, a foreign call's failure, a text across the border; beneath `atomos-openssl` and `atomos-tss2` here | `thiserror` |
| `atomos-secret` | the box every secret `atomos-cryptography` makes, takes or hands back is held in, wiped when dropped, in secret memory, and never printed (decision 0156): a proxy's credentials, a key; and the one `atomos-output`'s disclosure holds the recovery key's words in (amendment of 2026-12-30, roadmap M3.296) | `atomos-syscall-process`; `thiserror`, `zeroize` |
| `atomos-roadmap` | the one reader of the roadmap, by whose rows the repository's rules end a list's debt and date its grants | `jiff` |
| `atomos-manual-pictures` | the manual's pictures as `manual/pictures.yaml` lists them and `manual/pictures.lock` pins them, read by one definition, by which C-PICTURES-1 holds each source's bytes to its pin (amendment of 2026-12-30, block picturerule) | `atomos-cryptography`, `atomos-hexadecimal`, `atomos-yaml`; `serde`, `thiserror` |
| `atomos-yaml` | atomos's own YAML reader ([decision 0126](0126-atomos-yaml.md)), by which `atomos-manual-pictures` reads the list of the manual's pictures | `atomos-quantity-notation`, `atomos-text-location`; `serde`, `thiserror` |
| `atomos-unit-file` | systemd's unit files read and written once, by whose reader the hardening rules find a unit's sections in a string of the product's code (amendment of 2026-12-28, roadmap M3.340) | `atomos-text-location`; `thiserror` |
| `atomos-xml` | the one XML reader, by which the repository's rules read the XML files they hold, the settings' and the search's | `atomos-terminal-text`, `atomos-text-location`; `memchr`, `thiserror` |
| `atomos-yaml` | atomos's own YAML reader ([decision 0126](0126-atomos-yaml.md)), by which `atomos-synthetic` reads the machines of the schema's reference it grows by desks for the bench's count (amendment of 2026-12-31) | `atomos-quantity-notation`, `atomos-text-location`; `serde`, `thiserror` |
| `atomos-concordance` | what an image carries and the one concordance of images ([decision 0318](0318-one-build-for-every-image.md)): a run's images entered into its directory, read back, by which the verdict over a stage's parts holds every part's images to one build of what they share (amendment of 2026-12-29) | `atomos-error`, `atomos-gettext`, `atomos-json`; `serde`, `thiserror` |
| `atomos-compositor-interface` | the compositor's frame records ([decision 0225](0225-the-fluidity-harness.md)), which the fluidity harness reads, and its observation's events and Varlink names (amendment of 2026-12-28, block sessionroad) | `atomos-json`, `atomos-namespace`; `serde`, `thiserror` |
| `atomos-text-location` | where something is in a text, the one place type every reader of a text format names (C-REFUSALS-1) | `serde_core` |
| `atomos-arguments` | the one reader of a command line, GNU's grammar over a command tree declared as data, by which `atomos-output` answers a tool's help and version before it starts (`atomos_output::invoked`; amendment of 2026-12-30, block desktopgrammar) | `thiserror` |
| `atomos-catalogue` | the shape of the catalogue of findings and the one severity ([decision 0154](0154-one-taxonomy-of-findings.md)), which `atomos-output` says every finding as an entry of, and the one writer of each entry's page (roadmap M14.8) | `atomos-gettext` |
| `atomos-terminal-text` | text as a terminal shows it, escaped so that what others wrote cannot drive it, by which `atomos-output` writes, and in whose one quoted form the watch's files carry another's text | nothing |
| `atomos-image-names` | the names one side writes into an image and the other reads, and the root hash's word on the kernel's command line with its one reading, PID 1's, by which the hardware's runs read a machine's root hash (amendment of 2026-12-28, M0.516) | nothing |
| `atomos-lexical-path` | a path made lexically normal, one answer for each case, by which the driver and the rules resolve a joined path (amendment of 2026-12-28, M0.516) | nothing |
| `atomos-namespace` | the one namespace every name atomos coins is in (decision 0319), whose names the table of programs is spelled with | nothing |
| `atomos-openapi` | the one reader of an API's OpenAPI document, by which the API Standard's lint reads every document of the workspace (Q-355) | `atomos-ecmascript-pattern`, `atomos-error`, `atomos-json`; `serde`, `thiserror` |
| `atomos-ecmascript-pattern` | the workspace's one matcher of ECMA-262's patterns, which an OpenAPI document's examples are held to | `thiserror` |
| `atomos-uri` | RFC 3986's URI references, their authority, their query and percent-encoding, read once, by which the archive bench takes an address, the workspace's reader the repository's URL a manifest's origin declares, the repository's rules the address an attribution says a mend was offered at, the one HTTPS client a redirect's `Location` and a proxy's credentials, and the table of public test collections an origin's and a source's URL (decision 0405 point 7; [decision 0366](0366-one-percent-encoding-and-one-file-uri.md), amended 2026-12-29) | `thiserror` |
| `atomos-hexadecimal` | bytes written and read as hexadecimal, the one codec ([decision 0053](0053-hex.md), amended 2026-12-27), by which the driver, the rules and the one SHA-256 write a digest's text (amendment of 2026-12-30, M3.236) | `thiserror` |
| `atomos-version` | the one line every program says to `--version`, the workspace's version and the commit it was built from ([decision 0068](0068-every-program-names-its-commit.md)), which `cargo xtask --version` says (amendment of 2026-12-29, roadmap M3.221) | `atomos-error`, `atomos-revision`, both its build script's alone |
| `atomos-revision` | the revision a build is made from, as the tooling states it, read and its form held by atomos-version's build script alone (decision 0068) | `thiserror` |
| `atomos-fnmatch` | the one matcher of shell patterns, `fnmatch(3)`'s as the GNU C library reads them, which the driver's skips, members and rules' places are matched by as the product's presets, filters and aliases are (amendment of 2026-12-28) | nothing |
| `atomos-quantity-notation` | the one writer of a quantity for a person (§5d rule 55), by which the driver writes a size, a share and a count | `atomos-gettext`, `thiserror` |
| `atomos-https` | the one HTTPS client (Q-237): the one client's driver over its own TCP and atomos-cryptography's TLS, the machine's trust store, through the proxies it is handed -- every fetch of the driver's (amendment of 2026-12-29) | `atomos-cryptography`, `atomos-http`, `atomos-http-agent`, `atomos-ip-address`, `atomos-monotonic`, `atomos-secret`, `atomos-syscall`, `atomos-syscall-process`, `atomos-uri`; `thiserror` |
| `atomos-http-agent` | the one client's driver ([decision 0405](0405-the-one-https-client-drives-atomos-http-s-client-machine.md)): its policies, every one in the register, the bounded read of an answer's body and its failures | `atomos-archive-decoder`, `atomos-archive-encoder`, `atomos-http`, `atomos-secret`, `atomos-uri`; `thiserror` |
| `atomos-http` | HTTP/1.1 read and written without input or output (decisions 0336 and [0395](0395-http-1-1-s-messages-adopted-from-ureq-proto.md)): the server machine the bench's archive answers by, and the one reader of a request's range | `atomos-archive-decoder`, `atomos-archive-encoder`, `atomos-archive-methods`, `atomos-lookup`, `atomos-uri`; `jiff`, `memchr`, `thiserror` |
| `atomos-syscall` | the kernel's interface as atomos calls it: the machine's resolver and the socket options of the one client's connections (decision 0125) | `atomos-interface-name`, `atomos-syscall-process`; `bitflags`, `libc`, `thiserror` |
| `atomos-ip-address` | an IP address's prefix and scope, said one way (decision 0364): a `no_proxy` network | `serde`, `thiserror` |
| `atomos-archive-encoder` | each compression a stream is written in, by Debian's libraries and the `brotli` crate, each a feature of its own, and nothing that decodes: a body the one HTTPS client codes, beneath `atomos-http`'s content codings, whose feature `codings` the driver leaves off, so that it builds no method (amendment of 2026-12-29) | `atomos-archive-methods`; `brotli`, `bzip2`, `flate2`, `liblzma`, `zstd` |
| `atomos-archive-decoder` | each compression a stream is read in, decoded by Debian's libraries within a bound of what it expands to, each method a feature of its own: a body the one HTTPS client decodes, beneath `atomos-http`'s content codings, whose feature `codings` the driver leaves off, so that it builds no method (amendment of 2026-12-29) | `atomos-archive-methods`; `brotli-decompressor`, `bzip2`, `flate2`, `liblzma`, `thiserror`, `zstd` |
| `atomos-archive-methods` | the one name of each compression method and its settings, which the decoder reads by and the encoder writes by: types alone, no code of either (the coordinator's ruling R1 of 2026-12-27) | nothing |
| `atomos-lookup` | a table looked up by its keys and a set asked for its members, walked only in the order of their keys (§5d rule 58): a leaf on the standard library alone, which every crate reaches, `atomos-http` among them (amendment of 2026-12-29) | nothing |
| `atomos-monotonic` | the one reading of now (§5d rule 28), the kernel's clocks of elapsed time and the pauses a wait takes, by which the one HTTPS client bounds its waits (amendment of 2026-12-29) | `atomos-syscall`, `atomos-syscall-process` |
| `atomos-revocation-reader` | the one reader of the machine's revocation list and the register's standing, the one verdict, and the machine's revocation source, which every client of the driver's judges a server's chain by as the product's programs do: it links no journal, and what it tells the driver says as its own output (decision 0415; amendment of 2026-12-29) | `atomos-clubcard`, `atomos-cryptography`, `atomos-error`, `atomos-syscall`, `atomos-syscall-process`; `thiserror` |
| `atomos-clubcard` | the clubcard query adopted from Mozilla under the MPL-2.0, by which the reader asks Mozilla's CRLite filters (decision 0415): the filters' reader belongs to the source, as the driver judges a certificate as the product does (D-20270102-1014) | nothing |

*Amended 2026-12-22 ([decision 0273](0273-debian-s-formats-read-once.md)):*
the driver links three leaves beyond the table's first list --
`atomos-frametrace` (decision 0225), `atomos-epoch`, whose reader of a lock
a fold's merge of one reads each side with (decision 0252), and
`atomos-debian` (decision 0273) -- each depending on nothing of the
product's programs, so that what follows still holds.
*Amended 2026-12-24 ([decision 0271](0271-dns-s-wire-format-read-once.md);
block codecresidue, roadmap M3.240):* a fourth, `atomos-dns`, whose reader
of a host name's text the machine's key is read with (`machine::key`). It
depends on nothing of this project but `thiserror`. Unlike the other
three, a dozen product crates depend on it, so a work-in-progress edit of
it can keep the driver from building; it is a leaf all the same, and the
driver builds whenever `atomos-dns` itself does.
*Amended 2026-12-28 (M0.369, block cargoleaf):* the table is the driver's
closure: a row for every crate of the workspace a build of `atomos-xtask`
links -- its dependencies and its build dependencies, through every crate
between -- and in its `Links` every package that crate's own build links,
of the workspace and of crates.io. The `deps` stage's rule C-CRATES-5
holds the table and the manifests equal, so a leaf that takes on a crate
of the product is refused however far from the driver it is. Two rows
left it: `atomos-epoch`, which the driver no longer links since a fold
reads a lock by `atomos-cargo`, and which only build scripts
link; and `atomos-manual-build`, which `cargo xtask` starts as a program
of its own and never links, so that the product it builds stays out of
the driver.
*Amended 2026-12-28 (M3.342, block foldtranslations):* a leaf more,
`atomos-gettext`, the one reader of GNU gettext's catalogues, by which
`fold check` proves that no pick and no pin loses a translation. It
depends on nothing of this project but `thiserror`; like `atomos-dns`,
the desktop's crates depend on it, so the driver builds whenever
`atomos-gettext` itself does.
*Amended 2026-12-28 (M0.516, block owncopies):* the driver links three
leaves more, each written once for the product and the driver alike
(§5d rule 28) and depending on nothing of this project:
`atomos-terminal-text`, whose one quoted form the watch's files and lines
carry another's text in (§6b); `atomos-image-names`, whose one reading of
`roothash=` the hardware's runs read a machine's root hash by, PID 1's;
and `atomos-lexical-path`, by which the driver and the rules make a
joined path lexically normal.

*Amended 2026-12-29 (M0.604, block privatekeytext):* a leaf more the
product depends on, `atomos-secret-patterns`: the image's audit
(`atomos-engine`), the test daemon (`atomos-testd`) and the configuration
(`atomos-config`) ask its one judgement of a private key, without its
feature `scan`, which the driver's secrets stage turns on. As with
`atomos-dns`, a work-in-progress edit of it can keep the driver from
building; it is a leaf all the same -- `memchr` alone, `regex` by its
feature, nothing of this project -- and the driver builds whenever
`atomos-secret-patterns` itself does.
*Amended 2026-12-30 (M0.658, block originreader):* the one reader of the
origin a member's manifest declares moved from `atomos-conformance` into
`atomos-cargo-workspace`, beside its reader of a manifest; no link of
either row changes. Laid second beside it (block uriref, roadmap M4.286),
the reader takes the repository's URL by `atomos-uri`'s one reader of URI
references, which `atomos-cargo-workspace` links from then.
*Amended 2026-12-30 (M22.756, block desktoplanguages):* `atomos-conformance`
links that leaf too, for the desktop's one list of languages and the one
reader of a `LINGUAS` list (`atomos_gettext::languages`), which the rule of
the languages an app ships and the commit stage's `Languages-Dropped`
check read by; the leaf and what the driver links of it stay as they were.

*Amended 2026-12-30 (M24.101, block cratetar):* two leaves more,
`atomos-archive` and `atomos-archive-read`, by which the upstream watch
reads a crate's `.crate` and a Git revision's archive in memory with
atomos's own tar reader, within its bounds, each member named by the one
checked name of an archive's member, where it unpacked both with GNU tar
as the CI's user. They depend on nothing of the product but the one
bounded decoder, the compression methods' names and the one reader of
ELF, all already the driver's, the one leaf of checksums,
`atomos-checksum`, and the one encoder, `atomos-archive-encoder`, by
which the writers' crate writes Deflate; like `atomos-dns`, product
crates depend on them, so the driver builds whenever they do.

*Amended 2026-12-30 (M3.236, block smallcrates3):* `hex` leaves the
workspace, and `atomos-hexadecimal`, the one codec (decision 0053 as
amended 2026-12-27), takes its place in the rows of `atomos-ci`,
`atomos-conformance`, `atomos-test-world` and `atomos-cryptography`: a
leaf more, depending on nothing of this project but `thiserror`. Like
`atomos-dns`, crates of the product depend on it, so the driver builds
whenever `atomos-hexadecimal` itself does.

*Amended 2026-12-30 (block driverlinksnothing; the coordinator's ruling of
2026-12-29, as read on 2026-12-30):* the driver links no C library but
OpenSSL -- `ssl` and `crypto`, through `atomos-openssl` alone, by which it
takes every SHA-256 (D-20261227-1526-10) -- so that `cargo xtask` builds on
a new Debian 13 from Git, a C toolchain, rustup and OpenSSL's development
files, the README's first step, before `cargo xtask setup` can install
anything. `atomos-archive-decoder` left the table, and with it
`atomos-archive-methods`, the names of its methods: the gzip of a kept
run's transcripts is read by `atomos-claims`, a program of its own that
`cargo xtask claims` builds and starts, as it does `atomos-manual-build`,
and only for that task; and `atomos-test-world` links no decoder, what a
test hands a machine, unpacked by libzstd, having moved into
`atomos-test-handed`, which the driver does not link. `atomos-archive`
and `atomos-archive-read` left it too, with the upstream watch that reads
by them (the amendment above): the watch is a program of its own,
`atomos-watch`, which `cargo xtask schedule run upstream-watch` builds
and starts with `cargo run`, handing on the job's home and the watch's
exit status; what it shares with the driver -- the supervised start of a
program, the one digest of a file's bytes, the manifests of adopted code
-- it takes from the driver's library, `atomos-ci`, which links no C
library of its own (the coordinator's ruling of 2026-12-30, "way 1";
decision 0300's one zlib stays, and the README's first step stays
without zlib and pkg-config). The `deps` stage's
graph job holds it at every commit: a `links` key, a build script that
asks pkg-config or a `#[link]` attribute in the graph Cargo resolves for
`atomos-xtask` is refused unless a package the README's first step
installs has a row of `ci/tools.tsv` naming the file the library is
linked in -- the line, the list and the links held to each other. The
first `cargo xtask` on a new machine compiles 86 crates where it compiled
100, in 75 s and 77 s where it took 82 s and 89 s (a cold build of the
tooling profile on a build VM, two rounds each).

*Amended 2026-12-30 (block picturerule; the coordinator's ask of
2026-12-30):* the repository's rules hold each picture of the manual to
the bytes its words were read against (C-PICTURES-1), and read the list
and the lock by `atomos-manual-pictures`, their one definition, which the
manual's build writes the lock by: a leaf on `atomos-cryptography`, whose
SHA-256 the driver links already, `atomos-hexadecimal`, the one codec it
writes a digest by, and `atomos-yaml`, atomos's own YAML reader, which no
C library is beneath.

*Amended 2026-12-30 (M22.617, block prefsdefinitions):* the table of
programs declares each program's settings beside it, typed by
`atomos-preferences-model` (D-20261228-0305-9: every option declared once,
beside its program), so the driver links two leaves more:
`atomos-preferences-model`, the settings' definitions, values, files and
resolution, pure, with no input or output, and `atomos-cbor`, the one CBOR
codec it writes both files in, a leaf on `thiserror`. Neither depends on
anything of the product's programs; the file on the disk, its lock and its
watch are `atomos-preferences'`, which the driver does not link.

*Amended 2026-12-31 (M22.628, block quantities):* `atomos-concordance`
links `atomos-gettext`, the one message type, by which it says a count of
the things built more than once with its noun in its plural; and
`atomos-quantity-notation` holds, beside the one writer of a quantity, the
one reader of a size a person writes, whose refusal is a library's error
made with `thiserror`, which the driver links already; and `atomos-yaml`
links `atomos-quantity-notation`, by which it says its limit on a text's
length in the one writer's units. None of them brings a crate of the
product.

*Amended 2026-12-31 (M0.792, block pinsfile; archreview-r128-8):*
`atomos-conformance` links `atomos-toolchain-file`, the one reader of the
toolchain's pin, which the driver links already: the tree's pins are
derived beneath the driver, so that the lint stage's rule C-PINS-1 holds
`ci/pins.tsv` to the pin, and `cargo xtask build generated pins` writes
it by the same derivation. The one reader of `ci/tools.tsv`'s rows moved
with it from `atomos-ci` into `atomos-conformance`
(`atomos_conformance::tools`), the stages of a row still read by the
driver's model of the pipeline. It stays of the schedule's code
(`atomos_ci::schedule::CODE`), handed over as its crate builds it, and
names the pin as the pin's reader does; no other link changes.

**The driver links nothing of the product**, so that a change of the
product leaves it compiled: after any edit of the engine, stage 1 starts
in a fraction of a second rather than recompiling mdBook and the engine.
And so that the commit-msg hook, which builds the driver from the tree it
commits, commits a tree whose product does not build -- which a commit may
be ([decision 0059](0059-the-test-strategy.md): a commit need not hold
working code). The first build of this driver linked `atomos-syscall`,
`atomos-journal`, `atomos-cryptography` and `atomos-output` for a handful
of functions, and a commit that broke any of them could not be made (the
independent review of 2026-12-21, finding 3). The functions are not
written twice; each moved where both sides reach it:

- **`atomos-syscall-process`**, beneath `atomos-syscall`: the calls the
  driver and `atomos-output` make -- `Errno`, `Pid` and `Signal`, `kill`
  of a process and of a group, the noted signals, `waitid`, `umask`, the
  terminal's settings and size, and two calls added for the reaper,
  `PR_SET_CHILD_SUBREAPER` and `PR_SET_PDEATHSIG`; and a process's limits,
  `getrlimit`, `setrlimit`, `prlimit`, `Resource` and `Rlimit` (amendment
  of 2026-12-28), by which the driver sets every test job's soft limit of
  open descriptors. Its `raw` module is
  `atomos-syscall`'s, moved with its SAFETY comments unchanged, and every
  caller names its items there: a crate does not hand on another workspace
  crate's item (§5d rule 11), so `atomos-syscall` re-exports none of them,
  and the crates that match an `Errno` or send a signal depend on
  `atomos-syscall-process` themselves. §3's exception moved in part,
  and did not grow (the coordinator's decision of 2026-12-21, as nothing
  widens). A test holds the count of `unsafe` sites under both `raw`
  modules to the 121 before the move, and names the five it added: the
  crate's own `zeroed` and `Zeroable` (the orphan rule gives each crate
  its own), the ID `waitid` reads, and the two calls. Rejected: `nix`,
  which the lock has under calloop, a second wrapper of the same calls;
  a design of cgroup files alone, which can send `SIGKILL` but not
  `SIGTERM` first, so that a job's traps would never clean up.
- **`atomos-error`**: `said`, which `atomos-journal` held. Every caller
  names it as `atomos_error::said` (§5d rule 11 forbids the re-export that
  would have left the calls as they were), and a crate that depended on
  `atomos-journal` for `said` alone depends on `atomos-error` instead.
- **`atomos-output` stays the driver's**: §6b makes it the one crate every
  tool prints through, and the contract refuses printing anywhere else; a
  driver with output of its own would be a second way of showing
  progress. Its one crate of the product, `atomos-syscall` for a
  terminal's size, is now `atomos-syscall-process`.
- **The history's key is the host name**, not a digest of the machine ID
  -- no `atomos-cryptography` (below).
- **`atomos-cargo`** (amended 2026-12-22, the architecture review's R9-4;
  2026-12-28, a manifest moved to `atomos-cargo-workspace`, the lock read
  strictly):
  the readings of Cargo's files -- a manifest and the lock, on a small
  reading of TOML -- the resolved features' form, its writer and the hash
  of their inputs, and FNV-1a, which `atomos-epoch` held. A fold reads a
  lock with it and `cargo xtask features` writes the cache epochs' file
  with it; `atomos-epoch` builds its closures on it beneath
  `atomos-graph`, ~~a crate of the product the driver no longer reaches~~
  a leaf the driver reaches too since the amendment of 2026-12-29.
  A leaf, so that one reader, one writer and one hash serve both sides.

A test commits the tree the index holds through the hook, with
`atomos-syscall`, `atomos-journal` and `atomos-cryptography` broken in it,
and holds that the commit is made; broken `atomos-output` instead, the hook
refuses, which shows the test can fail. The direction table of the `deps`
stage holds `atomos-ci` to its four crates.
`cargo xtask manual ...`, `desktop ...`, `site ...` and `oracles ...`
stay the commands; the driver starts `atomos-manual-build` in the
product's own debug profile, where the crates
it links are built already, rather than in the `tooling` profile, which
would compile them a second time. The alias is
`xtask = "run --locked --quiet --profile tooling --package atomos-xtask --"` (its
`--locked` since 2026-12-29, roadmap M0.87: the lock held as every cargo
the driver starts holds it), the
profile `[profile.tooling] inherits = "dev", opt-level = 1`: the full parse
of the repository's Rust takes 0.39 s at opt-level 1 against 1.70 s in dev
(measured for the research). (*Amended 2026-12-24*, block oneparse,
roadmap M0.213: `syn` and `proc-macro2`, the parser the rules read Rust
with, at opt-level 3 in the profile, the rules' own crate at its 1.
Measured warm over nine rounds, the processor time of the driver's build
after a rule's one line changed plus stage 1's two rules jobs, against
opt-level 1: a lane that edits no rule spends 2.8 s less (4.1 s against
develop's merge base), a lane that edits a rule 0.9 s more, within the
spread of 2.9 s; the rules' crate at 3 as well would cost that lane 13 to
15 s more at every gate, its rebuild 51.7 s against 33.9 s, more than any
lane gains -- [measurement
0220](../measurements/0220-the-processor-time-of-stage-1.md), "One
reading, and what a change touched". And in the commit tier a rule that
judges file by file reads the files a change touched, every rule every
file in the feature and release tiers, CONTRIBUTING §10.)
(*Amended 2026-12-25*, block slowesttests, roadmap M0.425: the debug
profile takes `opt-level = 3` for `atomos-conformance`, syn, proc-macro2 and
the regular expressions' three crates, which the rules' run over the working
tree needs -- 219 s against 55 s, [measurement 0387](../measurements/0387-the-slowest-test-programs-of-stage-2.md)
--. The tooling profile inherits the parser's and the regular expressions'
level from it, but keeps the rules' own crate at its 1, as oneparse measured
for a lane that edits a rule (the two met at train J's fold of 2026-12-27).
Accepted by the coordinator, 2026-12-25, on the whole sum of a cold stage 2
in that record: 129 s more building in the four build directories, 328 s
less running.)

### A run

- **A plan before anything starts.** The tier and the named stages become
  jobs; each names what it needs of the machine -- cores, memory, whether
  it runs test programs -- and why it runs. `cargo xtask ci --plan` says
  the jobs in order and the stages left out and why, deterministically,
  and starts nothing. A stage not yet ported is one job,
  `bash ci/legacy.sh <stage>`; `lint` has a second, the conformance rules
  run in the driver. (*Amended 2026-12-23*, block stage1cpugate, roadmap
  M0.212: every job of the driver's own -- stage 1's and the replay -- run
  by the driver's own program, `cargo xtask job <stage>/<name>`, a job in
  a process group of its own: every job a program, so that every job can be ended and what it spent of the
  processor is its own, read as the driver reaps it; accepted by the
  coordinator, 2026-12-23.)
- **The machine measured, never assumed.** Its cores as the scheduler
  gives them to the process, lowered by `CARGO_BUILD_JOBS` or set by
  `ATOMOS_CI_CORES`; its memory from `/proc/meminfo`, under the cgroup's
  `memory.max` where that is lower, walked up the hierarchy; four
  gigabytes kept for the machine, half of a small one. No host name and
  no machine's size is written anywhere: the planner's tests plan the same
  stages on 8 cores and 16 GiB and on 64 cores and 128 GiB.
- **One jobserver.** The driver owns a GNU make jobserver of a token a core
  (the `jobserver` crate, in the lock already through `cc`), and every
  cargo it starts inherits it, so that concurrent builds share the cores
  instead of each taking all of them. A running job holds one token -- the
  one a client counts as its own, make's rule for a recipe -- and its cargo
  draws the rest. The crate answers a pipe's `try_acquire` with
  `Unsupported`, so tokens are waited for on the crate's helper thread.
  (Amended 2027-01-01, below: a named pipe of the driver's own, the crate
  gone.)
- **The ledger.** A job starts, in the plan's order, where its cores and
  memory fit beside the running ones, no other job runs test programs
  -- each test runner of today admits its programs by the whole machine's
  load, and two side by side would each take it all -- and no other job
  builds into its build directory (review finding 4): docbuild and the
  affected tests both built `target/debug/atomos`, side by side, the one
  waiting on cargo's lock with its cores held and then overwriting what
  the other ran. A build directory is a resource of the ledger, one job
  at a time, named per stage as `ci/legacy.sh` builds -- cargo's target
  directory, or coverage's, fuzzing's and the mutants' own -- rather than
  a target directory per job, which would build everything twice. One
  job always runs.
  The memory a job is given is an estimate until CI-7 reads each job's
  peak from cgroup v2's `memory.peak`.
- **Supervision, in one module.** `atomos_ci::process` starts every
  program: a process group of its own, standard input closed, `LC_ALL` of
  `C.UTF-8` and `TZ` of `UTC` over the caller's locale, the variables
  `cargo run` set for the driver removed (cargo-machete took itself for a
  package's program under them) and `LD_LIBRARY_PATH`, which `cargo run`
  points at the driver's own build, mask `022`, a deadline after which the
  group is sent TERM and, ten seconds later, KILL (*Amended 2026-12-22 by
  the coordinator*, roadmap M0.159: a job's deadline is drawn as it starts
  by decision 0144's rule, point 4, from its stage's runs on the machine
  in the run's tier, between bounds each stage declares -- a floor, a
  bound of the never measured and a ceiling for a run that hung, raised
  by the work a person asks -- sized from 5 608 stage runs, where a test
  step's bounds for every stage would have ended 17 healthy ones
  ([measurement 0194](../measurements/0194-stage-durations-and-the-bounds-of-a-job.md));
  the driver's own work on a thread is given up on past it, as decision
  0051's watchdog ends work it cannot interrupt (*Amended 2026-12-23*,
  M0.212: no job runs on a thread of the driver any more; the driver's own
  work is a program, ended with its group past its deadline as every job
  is); the job fails, named
  with its deadline, how long it ran and its log, and its stage is kept
  as `hung`. No fixed limit holds a stage or a tier, as the owner's F14 of
  2026-12-08 dropped the acceptance tests' 3 600 s: a deadline follows the
  stage's own history. The tests' own deadlines inside a stage -- each
  test step's, each acceptance test's -- are the first line, which names
  a hung test; the stage's deadline is the backstop, its floor above
  theirs, which ends what they do not reach: a test that started late in
  its stage, the stage's own work between its tests. Its price is a hung
  stage held to its bound -- affected two hours, coverage an hour and a
  quarter, effect nine -- which is never killing a healthy run; the bounds
  are checked against the machines' runs again with
  `cargo xtask deadlines --replay`, roadmap M0.179). A program's end is
  learnt without reaping it (`waitid` with `WNOWAIT`); its group is
  signalled, then it is reaped, so that a signal to the group can never
  reach a group whose ID was given to another process meanwhile. The
  driver catches INT, TERM and HUP with a handler that only notes the
  number (`atomos_syscall_process::process::note_signals`); a signal ends
  every job's group, and the run ends with `128 + n`, so vm-gate's TERM to
  the group still ends everything. A signal noted while the driver waits
  for a program of its own -- the sweep, the hold, the revision's
  statement, up to twenty minutes before the first job -- ends that
  program and the run at once. Caught, never blocked: the standard library
  passes a blocked signal on to every child it starts, and the first
  build of this driver, which blocked them to wait for them on a thread,
  left every job deaf to TERM -- a test of `atomos-syscall` that ends a
  child with TERM waited out its sleep under it; a caught signal is reset
  to its default across `execve(2)`. The integration tests read a job's
  mask.
  (*Amended 2026-12-26*, roadmap M0.294, the brief boundedrunner: the one
  module is atomos-syscall-process's runner,
  `atomos_syscall_process::supervision`, beneath the driver and the product
  alike. The driver's jobs and tools (`atomos_ci::process`, which names
  the CI's policy over it), the test kit's runs, the engine's variables'
  commands, the tester's TPM manufacture and the in-image test daemon are
  bounded and
  ended by it, each with its declared environment, so that every program
  of atomos held to a bound is held by one rule; the engine's sandbox, the
  tester's QEMU and its TPM emulator take only the runner's command -- its
  declared environment -- and keep the lifetime their callers give them. A
  program's end is heard on its pidfd and a noted signal on a pipe its
  handler writes once, both in one `poll(2)` with the program's output and
  its caller's stop, never by a look after a pause; what is left of a
  program's group is ended as it is reaped where it was ended, and left
  its own where it ended by itself, so that a process of it is never cut
  off as it writes what it leaves, a profile of its coverage among them --
  but where its caller wants only its answer and asks it whole
  (`Program::ends_its_group`, the engine's variables' commands), so that
  nothing it started outlives it. A program is judged by the time of its
  end, taken by a thread of its own blocked in the kernel on it, however
  late its caller looked (REQ-CI-785, moved into the runner from the
  driver). `std::process::Command::new` is granted to the runner's module
  alone; the runner's `Program::new` to each place §3 lets start a
  program. `poll(2)` and `pidfd_open(2)` have one wrapper each, the
  runner's crate's, beneath atomos-syscall's typed front.)
- **No job outlives the run: a reaper.** Each job leads a process group
  of its own, which neither `Ctrl-C` nor a signal to the driver reaches,
  so a driver that is `SIGKILL`ed, or ends on an error, would leave its
  jobs running. `cargo xtask ci` is therefore two processes: the process
  started is the **reaper**, made the subreaper of its descendants
  (`PR_SET_CHILD_SUBREAPER`), which starts the driver as its child and
  hands it every signal it notes; once the driver ended, everything
  handed to the reaper -- a job whose driver was killed is -- is sent TERM
  with its group, KILL ten seconds later, and reaped, and the reaper ends
  with the driver's status. The driver hears its reaper's end as TERM
  (`PR_SET_PDEATHSIG`), and a driver whose reaper ended before it set
  that does not run. The driver leads a process group of its own: in the
  reaper's, a `SIGKILL` to that group -- `timeout -k`, a shell's
  `kill -9 -<group>` -- ended both at once and left every job running
  (found in the second review). Integration tests `SIGKILL` the driver,
  the reaper and the reaper's group each while a job sleeps, and see
  every job's process end. Not covered: the reaper and the driver both
  `SIGKILL`ed, each by a signal of its own, before the driver heard the
  reaper's end; the jobs then run on beneath the init process. One
  control group per run, which the kernel ends as one, was the
  alternative where systemd delegates one; on the build VMs a gate runs
  in an SSH session's scope, which is root's and not delegated.
- **Who ended a job decides its outcome.** A job the driver ended -- on a
  signal to the run, or on another job's failure -- is cancelled (*Amended
  2026-12-22 by the coordinator*, roadmap M0.159: one it ended at its
  deadline failed, as `overran`); a job
  ended by a signal the driver did not send -- the kernel's out-of-memory
  killer, a person's `kill` -- failed. A run with no signal and no failure
  in which a job was cancelled or never ran ends with 1, never 0.
- **What it says.** Each job's lines are shown in the plan's order, once
  those before it ended, and at the run's end every job that ran is shown
  whole, past any that never started. They are kept: `target/ci/<run>/`
  holds the plan, each job's log and `events.jsonl`, each job's start and
  end; the newest fifty runs are kept, the older removed as a run starts
  -- a run's directory was 16 to 60 KiB on build5, fifty at most 3 MiB.
  A failure ends the others and names `cargo xtask ci <stage>` to run it
  alone.
- **The history out of `target/`.** Under
  `$XDG_STATE_HOME/atomos-ci/<machine>/` (`~/.local/state` where unset,
  `ATOMOS_CI_HISTORY` where named; *Amended 2026-12-22*, roadmap M0.125:
  first `$XDG_STATE_HOME/atomos/ci/`, where a fresh machine's first run
  made atomos's own state directory at `0755` before atomos did, and
  atomos, which keeps its journal key there in a directory at `0700`
  (decision 0101), refused it -- every `atomos admin init` failed; the
  CI's directory is its own now, made at `0700` before any job runs): a
  sweep or `cargo clean` empties `target/`, and a Spot VM's `/srv/work`
  does not survive an eviction where its system disk does. The machine's
  key is its host name, as the kernel says it
  (`/proc/sys/kernel/hostname`), held to RFC 1123 so that it names one
  directory: the state directory is the machine's own by the XDG Base
  Directory specification, so a digest that hid the machine ID kept
  nothing apart that the directory does not, and a name is no secret where
  the ID is (machine-id(5)). A host renamed starts a history afresh, which
  before 1.0 is no loss to migrate (the coordinator, 2026-12-21).
  `ATOMOS_CI_HISTORY` is the person's alone: `vm-gate.sh` hands every
  other `ATOMOS_*` variable to the VM, and no longer this one, which names
  a directory of the machine it was set on. A run is kept under the tier
  that ran: `--tier`'s, or else the cheapest tier that runs every stage
  named -- a stage of stage 2 named alone is held to stage 2's times
  (D10). The formats, a tab-separated line a run, stay. No history is
  moved from the old place (decision 0082): a machine's judge starts
  again, five runs to its first verdict.
- **The judge in Rust.** `ci/judge-times.py` is `atomos_ci::judge`, word
  for word in what it says. Replayed over every history the four build VMs
  kept -- 301 files, each in the three tiers -- the two answered
  identically in 717 cases; in the other 186 the Python stopped with a
  domain error on a time written as `0.0`, and the Rust answered as the
  Python does once such a time is taken as half a tenth of a second
  (`SHORTEST`), which it now is. The Python file is removed.
- **The tree a commit holds.** The rules read the index (`git ls-files
  --stage` and `git cat-file --batch`), never the working tree, so that
  after `git add -p` the verdict is the commit's (D9's foundation; the
  stages still in the script read the working tree until they are
  ported). An empty tree where the rules read is a failure, never a pass.
- **Exit codes**: 0 everything passed, 2 something skipped, 1 a failure or
  a tool missing, 3 a usage error -- now also a second stage given
  arguments, which only `commit` takes -- and `128 + n` for a signal.

### The host, set up in one step and checked before every run

`ci/tools.tsv` is the one list of what a machine needs to develop and test
atomos: every Debian package, cargo tool, program, device and setting of
the kernel, each with its version where one is pinned, the stages that
need it and why. `docs/host-tools.md` is written from it, held by a golden
test. `cargo xtask setup` installs what is missing -- the packages, Vale,
the subordinate IDs, vhost-net and perf through one `sudo bash
ci/host-setup.sh`, which reads its packages from the list; the cargo tools
as the person, at their versions -- and only where something is missing;
`--check` only says. A device only the machine can offer is said, not
failed: a machine without KVM runs every stage but those that boot one.
Before a run's first job the driver checks every row the planned stages
need and stops at once, naming each missing item, what was found and the
command. Compiling the driver needs Git, a C toolchain, rustup and
OpenSSL's headers with pkg-config, which the README's first step now
installs. Two tools named on the evening of this decision as missing on a
VM, `publicsuffix` and `sqlite3`, are named by no stage of this tree, so
the list carries no row for them: a row is a stage's need.

### The fifteenth exception (§15.15)

A pipeline is programs run in order, and §3 forbids starting one. The
exception is one module, `atomos_ci::process`, starting the tools of
`ci/tools.tsv`, cargo, git and the stages; `atomos-conformance`'s rule of
§15.15 reads every other file of the four tooling crates from its syntax
tree -- a renamed import, a glob, an `extern crate` alias, a path through
`std::os::unix::process::CommandExt`, `libc`'s and `nix`'s starters, a
macro's tokens -- and fails on any that names one. The `contract` stage's
check of §3 holds the rest of the workspace as before and names the module
in its allowlist. (*Amended 2026-12-23*, roadmap M0.85, by decision 0259
§14 and measurement 0182: both scans gave way to one construction over
every crate -- Clippy's `disallowed-methods` refuses `Command::new`, the C
library's and `atomos-syscall`'s starters by their resolved paths, and
cargo-deny refuses `nix`, each a row of the one owner table
`ci/owners.tsv` (CONTRIBUTING §7a rule 17), which grants this module, as
every other place of §15, the one lift of the refusal.)

### The owner's answers

- **Q1, yes.** About 45 of the 59 `contract` checks only read the tree; in
  Rust they cost under a second together. They move into stage 1 as each
  is ported (CI-3, CI-5), so a violation is caught at the commit; stage 2
  loses nothing. This amends Q-516 and decision 0059.
- **Q2, yes**: the one exception above, limited to one module, tools from
  `ci/tools.tsv`, with a conformance rule.
- **Q3, yes.** Stages 1 and 2 judge advisories against a local snapshot of
  the database no older than 24 hours, refreshed by a scheduled job at
  least daily; an older one fails, naming the refresh. Stage 3 and every
  release refresh first. The risk accepted: an advisory published within
  the day is caught at the next refresh rather than at the commit. Built
  with CI-4 (M0.83).
- **Every scheduled job of the CI is defined once**, as a portable job: a
  systemd user timer today, the same definition a GitLab or GitHub
  schedule tomorrow ([the CI](../ci.md#scheduled-jobs)).

### The slices

Each slice ports whole stages, shows that the new finds what the old found
on develop and on the old breakers, and deletes the old in the same
commit; new checks are written only in Rust from CI-2 on. CI-1 and CI-2
(M0.79, M0.80) and the setup (M0.81) are this decision's first block;
CI-3 stage 1 (M0.82), CI-4 `deps` (M0.83), CI-5a to c the `contract` rules
(M0.84 to M0.86), CI-6 the tests (M0.87), CI-7 the release stages (M0.88)
and CI-8, the script and its shim deleted and the gates calling `cargo
xtask` directly (M0.89), follow; CI-3 to CI-5 touch disjoint modules and
run as parallel lanes.

## Alternatives not taken

- **Python, or the script split into stage files** (M3.94's plan): no types,
  no coverage, and a second language beside the product's; the defect
  classes stay.
- **just, Buck2 or Bazel, Dagger, a hosted CI's definition**: no types
  (just), a second build system for 65 crates (Buck2, Bazel), an
  experimental Rust SDK (Dagger), a check that lives only in a provider
  (§10).
- **nextest**: decision 0144's reasons hold -- a desktop test binary with
  one compositor is no set of independent processes, `harness = false`
  targets fall outside its model, and it would be a second runner beside
  cargo's. Its per-program deadlines and its portable list of programs are
  taken into CI-6 anyway. **Amended 2026-12-28** by [decision
  0427](0427-quality-assurance-and-integration-as-one-whole.md): a test that starts a process runs
  alone, in a process of its own, by the driver's own runner (decision
  0144's, amended the same day), while every other test stays as here; no
  second runner is taken.
- ~~**Stage 2 across VMs**: its CPU fits one 64-core VM in about three
  minutes; syncing a tree took 63 to 357 s. The VMs serve more blocks
  instead; stage 3's acceptance tests are where several VMs pay.~~
  **Amended 2026-12-28** ([decision 0424](0424-how-a-change-lands.md)
  point 1 and its Consequences): taken where it keeps the feature tier
  under the QEMU stage beside it -- the tier's `affected` job became the
  last to end in 97 % of green runs (measurement
  [0471](../measurements/0471-the-forensics-of-atomos-s-own-testing-and-landing.md)).
  The parts are `--tier feature <stages>`, never named by hand: every
  run's events open and close on its tree, and `cargo xtask ci
  land-verdict` holds their union to the tier's own plan (roadmap
  M0.539; the division by measured times is 01-tierparts').
- **sccache**: builds are 4 % of a warm stage 2, and §13 would first ask
  for proof that it changes no output.
- **The driver linking the product**, as `atomos-xtask` did: every product
  edit would recompile mdBook and the engine before stage 1.

## Consequences

- `ci/run-all.sh` is a shim that hands its arguments to `cargo xtask ci`
  until CI-8; `ci/legacy.sh` is the script, run by stage, refusing to run
  but under the driver (*Amended 2026-12-23*: and one check's breakers
  alone, `--breakers`, see the amendment of that day); vm-gate, vm-qemu
  and the commit hook are unchanged.
- The first run on a machine compiles the driver once -- 12.5 s cold for a
  light crate, as the research measured -- and every run after that starts
  in a fraction of a second; [the CI](../ci.md) says what this block
  measured.
- A machine's history starts anew in its new place.
- §5 counts sixty-five crates; §10 describes the driver; §15 grants twelve
  exceptions.

## Amendment of 2026-12-22: CI-4, the `deps` stage in Rust (M0.83)

The `deps` stage runs in the driver. Each check of the script is ported
or constructed, and deleted from the script in the same block:

- **Rules of the index** (`atomos-conformance`, stage set `DEPS`, each
  with breakers and passers): §4 every external dependency with its
  decision record -- now including target tables and a dependency
  renamed with `package =`, which the script missed; §5 the crate table
  and the members as one list; §5d.1 every dependency `{ workspace = true
  }` and the fuzz lock at the workspace's versions; §5d.2 one manifest
  shape; §11 the fence around the manual's toolchain. Manifests are read
  as TOML by the `toml` crate -- the reading Cargo itself uses -- in
  place of the script's line patterns; the `toml` crate joins the
  workspace's dependencies for it (§4: Cargo's own reader, no format of
  atomos's).
- **The graph job** (`atomos-ci::deps`): `cargo metadata --locked
  --offline` of both workspaces, then the licence boundary (decision
  0103, the SPDX evaluator ported with the script's fixed cases as
  tests), every package published or adopted (decision 0149) and every C
  library Debian's.
- **Constructions in place of absence scans** (decision 0259 §14):
  tracing without `log` is a `[[bans.features]]` of `deny.toml` (ended
  2026-12-28, tracing gone from every member, decision 0023 as amended); clap
  without `color` in a shipped program is `ci/deny-shipped.toml`, which
  the shipped job runs `cargo deny --exclude-dev` with for each program a
  release ships, since a whole-workspace run counts libtest-mimic's test
  edge.
- **The index, never the working tree.** The rules read the index
  through Git; Cargo and the tools read files, so each job writes the
  index's manifests, locks, configurations and Rust sources to a
  directory of its own out of the repository, in the person's own
  cache, and hands them that: what is staged is what is judged, and a
  change not staged, a file not tracked or a configuration of Cargo's in
  the working tree -- or above the shared `/tmp` -- reaches no job.
- **The tools side by side**, each its own job: `cargo deny --frozen` over
  the workspace and over the fuzz targets, `cargo audit --no-fetch`
  against the snapshot, `cargo machete` without `--with-metadata`. Every
  run of Cargo is locked: an unlocked one rewrites a lock that no longer
  fits its manifests while the stage judges it, which the script did.
- **The snapshots** are jobs of one definition, `atomos_ci::schedule`,
  every six hours: the advisories and, by the same age rule, Rust's
  current stable release, which the `contract` stage's toolchain check
  now reads offline -- in the release tier alone since 2026-12-24, by the
  intake's rule (roadmap M24.9; the coordinator's ruling of 2026-12-23
  22:09 on archreview-r41 R41-7, block onewatch). `cargo xtask
  schedule` lists, runs, checks and installs them; docs/ci.md's table is written from the definition;
  `ci/advisory-snapshot.py` and its units are gone, and the install
  removes the script's installed copy. The index entries of the crates
  adopted code follows, which the script had kept for the yanked check
  since block laneuids, are the advisories' refresh's in Rust
  (`atomos_ci::snapshot::adopted`): recorded from every checkout a refresh
  is given, or a lock handed over, fetched with the Rust release it pins,
  one refresh at a time. The toolchain's snapshot is kept
  under `$RUSTUP_HOME`, beside the toolchains every user of the machine
  shares, so that a gate host's slots read the one the person refreshes;
  `schedule check` holds the program a timer runs to the one checking.

Still in the script: the call of adopted code's checks, which are the
driver's own `adopted` job (block adoptedwatch, decision 0125 §6). The dependency direction (D6 -- an edge renamed, or under
`[target.*]`, which the script's parser lets through) is no longer
CI-4's proof: it is a `contract` rule read from `cargo metadata`, and
moves to CI-5c (M0.86), which reads the metadata rules from it (the
coordinator, 2026-12-22), so that one row owns it.

## Amendment of 2026-12-23: what chooses a job's programs, and the fix's writes (M0.83, block toolchainpin)

- **The toolchain's pin is read before any job starts a program, and
  names the release every job runs.** rustup's proxies run the toolchain
  of the nearest toolchain file above the directory they run in -- of
  `rust-toolchain` and `rust-toolchain.toml` in one directory, the first
  -- and the deps jobs run in the index's files: a `[toolchain] path`
  there makes `cargo deny` and `cargo metadata` run that directory's
  `bin/cargo` (rustup 1.29.3, tried). The pin is held by one reader,
  `atomos-toolchain-file`, a leaf the driver and the image programs' build
  both link -- moved out of `atomos-engine` as the reader of Cargo's
  configuration was: a release by its whole version, the components,
  targets and profile rustup installs from it, every other line refused.
  A pin refused, or none, or any other toolchain file the index holds, is
  the graph job's finding and every other job's reason not to begin.
- **Every job's cargo runs under the release the pin names**, handed
  `RUSTUP_TOOLCHAIN` with that release and `RUSTUP_AUTO_INSTALL=0`, as the
  advisories' refresh runs cargo-audit (`Program::under_release`, the one
  way both take). rustup hands the driver it started `RUSTUP_TOOLCHAIN`,
  which outranks every toolchain file: without the release handed on,
  every job would run whatever toolchain started the driver, the index's
  pin read and obeyed by none. A release the machine does not hold fails
  the job rather than being fetched. **What it does not cover:** the
  driver's own start. `cargo xtask ci` started through rustup's proxy runs
  the driver under whatever toolchain the working tree's pin, or the
  caller's `RUSTUP_TOOLCHAIN`, chose -- a `path` there runs its `bin/cargo`
  as the driver's build before any line of the driver runs, so no check of
  the driver's can come first. That is the person's own working tree on
  their own machine, as every program `cargo` builds from it is; the
  index's pin, which a commit carries to everyone, is what the stage
  holds.
- **`openat2` moved beneath `atomos-syscall`**, into
  `atomos-syscall-process`, with its `unsafe` unchanged: `cargo xtask
  fix` (`cargo xtask ci --fix` until block xtaskfix) opens each file it writes beneath the repository's root through
  no symbolic link, and the driver links no `atomos-syscall`.
  `atomos-syscall`'s typed `fs::openat2` makes the call there. The move
  adds one `unsafe` site, the descriptor the call returns owned in the
  crate beneath (`owned_long`), which the count of sites names.
- **The fix looks at every link first.** Every symbolic link of the working
  tree beneath the crates and the fuzz targets, or above them, whatever its
  name and whether Git tracks it, ignores it or neither -- the file system
  walked, never Git's listing alone, which leaves the ignored out -- is put
  to the `unsafe` rule's own function (`atomos_conformance::linked_sources`);
  one ends the fix before it writes anything or starts rustfmt. Every file
  is read before one is written, each opened beneath the root through no
  link, to be read and again to be written.
- **A fold compares links too**: `repository::files` lists each link with
  the files, its object the path it points at.

## Amendment of 2026-12-23: one check's breakers alone (M0.222)

`bash ci/legacy.sh --breakers <check>` asks one check's breakers as its
stage asks them first, and nothing of the check over the tree: the entry
the driver's tests prove the breakers' closed environment through
(atomos-xtask's `tests/breakers.rs`, REQ-CI-586), and the one a check's
mender runs. It runs under the driver alone, as a stage: without
`ATOMOS_CI_DRIVER` it refuses with a usage error, since the test steps'
breakers ask the driver and would otherwise say their check cannot fail.
It is the only entry besides the stages and the sweep, and goes with the
port of the shell's breaker runner (CI-5, the contract stage's rules, at
the latest with the script at CI-8, M0.89), where its test becomes one of
the driver's own (the coordinator, 2026-12-23, review of breakerenv).

## Amendment of 2026-12-23: a release of Rust as a planned commit (M0.279)

Q3's trade -- a release published within the day caught at the next
refresh, not at the commit -- made every release of Rust a red on every
line within six hours, with no commit to blame, until the pin commit had
landed and each lane had rebased onto it (rustbump's report §4,
2026-12-23). The coordinator took options 1 to 3 of that report; §2 stays
as it is (its option 4, judging the pin by a snapshot dated in the tree,
was not taken):

- **The candidate recorded.** The toolchain snapshot's refresh believes
  each manifest of Rust's only by the Rust project's signature (Q-283),
  through the engine's reader. The driver links none of the product, so
  the reader runs as a program of its own: `cargo xtask rust verify`, a
  task of `atomos-manual-build`, which says the release as one line of JSON
  that the driver reads by its own copy of the format, as it reads the
  hardware harness's records (decision 0263). The scheduled job, which
  keeps no checkout, runs the copy `cargo xtask schedule install` builds
  and lays beside the task program; the release tier's refresh, the
  checkout's own. Beside `stable`, each refresh -- one at a time,
  under the snapshot's lock -- records the candidate of the release that
  follows from dev-static.rust-lang.org as `next`: the next point release
  where one is staged, else the next minor release. What a
  person must act on is said beginning with `attention:`; nothing about a
  candidate fails the refresh or moves `stable`, so it never turns a gate
  red.
- **The tree under it.** The stage `candidate`, which no tier runs, takes
  the record, as the account whose timer refreshes the snapshot and never
  in a lane: rustup installs the candidate into
  `target/candidate/<version>/rustup` from dev-static.rust-lang.org with
  the components the pin names, every artefact rustup installed is held to
  the hash the record names, and the feature tier runs under it -- the
  release tier where `ATOMOS_CANDIDATE_TIER=release` asks -- cargo, rustc
  and rustdoc the candidate's by their paths, into a target directory, the
  stages' own builds and a history of its own -- what QA's hand-made trial of the
  same day did with a private toolchain home, snapshot, history and Git,
  as an input of the job. Where the tree pins the candidate, the stage
  judges the pin by it, so the pin commit is gated under it too; a pass
  is left beside the record as the candidate's digest (`gated`). The job
  is the driver's own program, as every such job is since block
  toolchainpin, and reads the pin by its one reader,
  `atomos-toolchain-file`; the jobs held to the pin keep running under the
  release it names, the machine's toolchain of it lent to the candidate's
  home by a link under its name where the tree pins another release than
  the candidate.
- **The flip in one act.** The refresh that first sees the release
  compares its artefacts with the candidate's and names the digest the
  stage passed under: the same bytes, and the pin commit gated under the
  candidate may land with the snapshot refreshed on every gate machine;
  other bytes, or no pass under them, and the gates run again first.
  Refreshing every gate machine and landing the commit stay the
  coordinator's act, by hand, until roadmap M0.290 builds it (the review
  of 2026-12-24, the coordinator's ruling).

*Amended 2026-12-30 (M0.678, block builderaccounts; the coordinator's
ruling of 14:35 on its review's finding 1):* the stage no longer runs as
the account whose timer refreshes the snapshot. It runs as an account of
its own, `candidate` on a gate host, which reads the snapshot and can
write none of it, and leaves its word (`gated`) in a place of its own
beside the snapshot, `atomos-candidate` in rustup's home, which the
refresh reads and writes nothing in; a word left there counts for its
bytes alone.

## Amendment of 2026-12-24: the one replacement beneath `atomos-syscall`

The one replacement of a file's content, the one move of a name and the
temporary directory (CONTRIBUTING §5d rule 52) moved into
`atomos-syscall-process`, with the calls they make (`openat`, `mkdirat`,
`linkat`, `unlinkat`, `renameat2`, `fstatfs`, `syncfs`, `getrandom`),
which `atomos-syscall`'s functions of those names hand on: the reason of
this decision -- the driver links no `atomos-syscall`, so that it builds
while `atomos-syscall` does not -- stays met, and the driver and
`atomos-removal` replace and move as every program does, with no `expect`
of their own (review filereplace-1 finding 4; the coordinator, 2026-12-24).

## Amendment of 2026-12-24: the reader of Cargo's configuration joins atomos-cargo (M0.347, block onecargocrate)

The reader of Cargo's configuration, `.cargo/config.toml`, is the module
`configuration` of `atomos-cargo`, and the crate
`atomos-cargo-configuration` is gone: both were leaves on `thiserror`
alone, linked by the driver and by the product, and justified by the one
rule of one reader of each file -- one job. Its behaviour is unchanged:
its refusals are kept, stricter on purpose than the crate's reading of
the manifests and the lock, though its line reader is not to stay, and
its caller still hands it the processor baseline, so that the driver
links nothing of the product. That is the second reading of TOML in one
crate, a step that M0.369 (block cargoleaf) ends by putting every
refusal on the one reading. (*Amended 2026-12-27*, block
ecosystemcargogo, roadmap M15.137: the lock has one reader, the strict
`atomos_cargo::lock`, which reads only the lines cargo writes and names
any other by its number -- the lenient one is gone, and every caller, the
driver's fold, watch, `deps` and snapshot among them, takes what it needs
from its value.)
`atomos-toolchain-file` stays a crate of its own: `rust-toolchain.toml` is
rustup's file, not Cargo's. M0.369 puts its reading, too, on the one
reading of TOML (the coordinator, 2026-12-24).

## Amendment of 2026-12-24: the snapshot follows the line it judges (M0.337, block snapshotowner)

Line G's landing gate went red on a gate host after 146 s: the program
the host's timers ran was older than the line, could not read the line's
record of adopted code, said so in a note, ended 0, and the snapshot's
check called it current without the line's new crates. Three changes,
each the program's own:

- **A checkout that cannot be read fails the refresh**, before anything
  is fetched; the refresh is never a pass beside a note.
- **The check takes the checkout it serves:** `schedule check
  advisory-snapshot <checkout>` is current only where the snapshot is and
  an index entry holds every release the checkout's adopted code follows
  (the register its members' manifests declare, decision 0125 §6 as
  amended on 2026-12-24), each named. Kept is judged once, in
  `atomos_ci::snapshot::index::unkept`, by the entry in cargo's layout
  holding the version (not the crate's name alone): the deps stage's
  skip, the check and the refresh of what it fetched all ask it.
- **The installed program follows the schedule's code:** it holds the
  files of that code as it was built from them
  (`atomos_ci::schedule::CODE`) -- the readers of other crates it reads a
  checkout with among them: the register's in `atomos-conformance`, the
  pin's in `atomos-toolchain-file` and `atomos-cargo-configuration`, each
  handed over by its crate -- and `schedule code <checkout>` compares them
  with the checkout's, byte for byte -- the files themselves, so no
  digest, date or version stands between -- so that a gate host installs
  the program anew where the line it judges changed them. The driver's
  shared modules and the crates beneath every program of it are not the
  schedule's own; a test holds every path the code takes into another
  crate to that.

The lock handed over with a release (`run advisory-snapshot --adopted
<lock> <release>`) goes: a gate host hands another user's tree as a
directory of its members' manifests (`crates/*/Cargo.toml`) and its
`rust-toolchain.toml`, read as data by the program's one reader of the
declarations (`atomos_conformance::origin`, through `atomos_ci::adopted`),
so that the coordination's own parser of adopted code goes with it.

**Whose program judges a slot's gate** (the coordinator's ruling of
2026-12-25 on the review of block snapshotowner, option (a)): the program
a gate host installs from the live head -- develop, or the newest line QA
has pinned -- never one built from a slot's own tree, which the host's
admin does not build. A line that changes how the declarations are read
is therefore judged by the reader it replaces until it lands, and where
that reader refuses the line's manifests, the gate ends 75, the refusal
said with its cause. Building each slot line's own program (a build per
slot, the admin building a tree it does not own) and letting QA's lines
install from their own pin were weighed and not taken: such a change of
the grammar is rare, the refusal is said, and the admin never builds a
tree it does not own.

## Amendment of 2026-12-26: what both need, written once in a leaf beneath both (M0.296, block sharedleaves)

The owner's "no separate worlds, shared code" (D-20261224-0250) as a
rule, now CONTRIBUTING §5a's "What the driver and the product both
need": a function both the driver and the product need lives in a leaf
this decision names, never twice. This decision forbade the driver to
link the product and moved three functions into leaves itself, but
stated no rule for what came later, and every block since that needed
a row reader, a date, a cache directory or a JSON parser's fault in the
driver wrote its own (QA's audit of the CI's duplicates, findings 7 and
9 to 17; the study cioneworld, R2 and D1 to D6). The copies go, onto
four leaves:

- **`atomos-tsv`**, a new leaf on `thiserror` alone: every table of
  tab-separated values the driver, the rules and the product read --
  a form its reader declares once, by name and in order, each row read
  into the reader's own row type and refused at its line, written by
  the same form; and the repository's lists' declaration and rows
  (CONTRIBUTING §10), moved out of `atomos-conformance`, which reads
  them with it.
- **`atomos-syscall-process`** gains `xdg`, the XDG Base Directory
  places (the cache's and the state's): an absolute `XDG_*_HOME`, else
  under an absolute `HOME`, else refused. The driver's hardware
  captures and trend leave `$XDG_STATE_HOME/atomos/`, atomos's own
  state, for the driver's own `atomos-ci/`, where its history is.
- **`atomos-error`** gains, behind its feature `serde_json`, the one
  saying of what kind a JSON parser's fault is; it stays a leaf of
  nothing by default.
- **`atomos-crc`**, a leaf on nothing, the one CRC-32's, holds the one
  FNV-1a now, with its 128 bits beside its 64, moved out of
  `atomos-cargo`, which hashes the resolved features' inputs with it:
  so that a service of the product (the USB service's device marks, the
  cache's root files) names a thing by it without linking a reader of
  Cargo's files (the owner's one job per crate). 06-checksumleaf names
  the crate for what it holds. `atomos-ci`'s `deps::metadata` is the
  one reader of `cargo metadata`. The calendar is `jiff`'s, the workspace's one library of
  time: the engine's `moment` and the driver's hardware records compute
  no date by hand any more; the driver's release provenance and the
  product's other hand calendars are 30-httpsread's to move (its r64
  addendum).

Not taken here: **SHA-256 in the driver.** The study's way -- a digest
over `atomos-openssl` the driver links -- makes a second dependent of
OpenSSL's binding, which [decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)
§5 (the owner's) and its rule C-CRYPTO-1 refuse; linking
`atomos-cryptography` instead is what this decision took out of the
driver. The driver's `sha256sum`, coreutils' program as `ci/tools.tsv`
lists it, stays until the owner rules (the block's report, its question
1); no crate of SHA-2 of the driver's own is in the lock.

## Amendment of 2026-12-27: a person's directories in their own leaf (M22.621, block directories)

The XDG Base Directory places leave `atomos-syscall-process` for
`atomos-directories`, a leaf on `thiserror` alone that reads a person's
directories once for every program -- the driver, the command line, the
services and the desktop's programs alike (D-20261226-2153, "each core
technology once"): every base directory and the runtime directory by the
specification's rules, the search lists, and the user directories of
`user-dirs.dirs`. The 2026-12-26 amendment's `xdg` and its callers -- the
driver's index export, hardware captures and trend, history and password
lists' cache, the command line's cache and the configuration's journal
key -- read their places from it, and `xdg` is gone: one reader, as the
amendment of 2026-12-26 asked of every function both sides need. The
order is the coordinator's (ruling on the review of block directories,
2026-12-27, finding 2 (b)): the block widened past its brief to take
`xdg`'s callers once block sharedleaves had landed it. The driver's
captures and trend stay in its own `atomos-ci/`, as before.

## Amendment of 2026-12-27: a JSON fault said by the one JSON (M3.104, block jsonadopt)

serde_json is adopted as `atomos-json`, the one JSON every crate reads
and writes (decision 0007 as amended 2026-12-27), so the saying of what
kind a JSON parser's fault is moves into it: `atomos_json::Error::fault`,
in the same four wordings the 2026-12-26 amendment gave `atomos-error`'s
feature `serde_json`. The feature and its module are gone, and
`atomos-error` is a leaf of nothing again. `ci/owners.tsv` holds
`atomos_json::Error::classify` to its own crate and its tests, as it held serde_json's
to `atomos-error`. The driver and the product still say a fault by one
function, now beside the reader whose fault it is.

## Amendment of 2026-12-28: a manifest and the lock read on TOML's document, apart from what ships (M0.369, block cargoleaf)

A manifest and the lock are read on the `toml` crate's document, which
Cargo reads them with, where a hand-written reading of a part of TOML
stood: any spelling TOML has of a statement is the statement, and what a
reader cannot place is refused by its line, as before. The readers move
out of `atomos-cargo` into `atomos-cargo-workspace`, beside the members
Cargo finds from the workspace's manifest. `atomos-cargo` is linked by
shipped programs -- the image programs' build reads Cargo's configuration
with it, the recipes `cargo tree`'s answer, the recipe runner a directory
source's checksum file -- and none of them reads a manifest or the lock,
so a reading of TOML there would be code they carry and never run, ten
crates of another's in their closure. The coordinator's ruling of
2026-12-28 (neither the closure grown nor a feature giving the crate two
shapes): two crates by what they read. `atomos-cargo-workspace` is linked
by the driver, the repository's rules, `atomos-epoch` -- a build
dependency alone -- and tests, so `toml` stays a crate of the development
tools (`ci/dependencies.tsv`). Cargo's configuration keeps its strict line
reader in `atomos-cargo`, and that is the way decided, not a step (the
coordinator, 2026-12-28): the image programs' build reads it, a shipped
program links no reading of TOML, and the line reader refuses every line it
does not read, so nothing it passes over is read as absent. The `deps`
stage's rule C-CRATES-4 holds it: no program a release ships reaches
`atomos-epoch`, `atomos-cargo-workspace` or `toml`, through whatever crate
between, where `ci/legacy.sh`'s `check_epoch_unshipped` held the first
alone.

*Amended the same day (the coordinator's ruling of 2026-12-28, block
ecosystemcargogo):* the lock is not read on TOML's document. Its one
reader stays in `atomos-cargo`, strict: every line one cargo writes into a
lock of form 3 or 4, word for word, and any other refused by its number,
on no reading of TOML. A shipped program reads a lock -- the engine pins a
project's crates by it before a build fetches them (REQ-ECOSYSTEM-9) -- so
the lock is read where a shipped program may link it, and a second, wider
reader beside it would let a lock read one way to the build and another to
the CI. `atomos-cargo-workspace` reads a manifest and the members alone.

## Amendment of 2026-12-28: a process's limits beneath `atomos-syscall`

A process's limits -- `getrlimit`, `setrlimit` and `prlimit`, with
`Resource` and `Rlimit` -- moved from `atomos-syscall` into
`atomos-syscall-process`'s `limit`, the call `prlimit64` and the
`rlimit64` it writes with their SAFETY comments unchanged, so that the
driver sets every test job's soft limit of open descriptors: 1024, the
one systemd starts every service with (`DefaultLimitNOFILE=1024:524288`),
whatever limit the run was started under, so that a lane's gate, the
release lane and a run by hand judge a test alike (`atomos_ci::process`;
[the CI](../ci.md), "Supervision"). atomos-bus' policy tests failed 5 of 10 under
1024 and passed under the 524288 a gate's wrapper gave, which hid the red.
As at the move, `atomos-syscall` hands none of them on (§5d rule 11):
every caller names them in `atomos-syscall-process`, and a crate whose
tests lower a limit depends on it. The count of `unsafe` sites under the
`raw` modules does not change: one call and one `Zeroable` moved, none
added.

## Amendment of 2026-12-25: the tests admitted from the jobserver, their build a directory of its own (M0.344)

Block stage2order, roadmap M0.344 (D-20261224-0545-5: look for speed to
gain everywhere). The ledger's "no other job runs test programs" rested on
its own premise -- each test runner of the time admitted its programs by
the whole machine's load, and two side by side would each take it all --
and the premise has gone: since slice CI-6's runner (decision 0144's
runner in Rust, `atomos_ci::programs`) the runner is a client of the run's
jobserver. So:

- **One admission pool.** The runner starts a program only once it holds
  the jobserver's tokens for the cores the machine's history measured the
  program to keep busy, beside the job's own token, and where the
  machine's runnable threads leave room (`atomos_ci::programs::pool`). A
  job whose harness runs its tests on threads of its own -- coverage's
  libtest in the feature tier, the doc tests' rustdoc -- is given as many
  threads as its cores (`RUST_TEST_THREADS`) -- a quarter and an eighth of
  the machine's, two at the least -- on the job's one token, the runner's
  floor of runnable threads counting them: held as many tokens, the doc
  tests waited 2,000 s of a run with up to seven of them unused. The stage
  tells the runner to draw on the jobserver; one it cannot draw on fails
  the step rather than admitting by load alone.
  Test jobs then run side by side; only one that admits by the whole
  machine's load alone (the release tier's acceptance machines, the
  package's witness, the README's way) runs beside no other test job.
- **The test programs' build, a directory of its own.** affected,
  mechanism and the flaky tests' reruns build in `target/tests`, which the
  driver hands them as `CARGO_TARGET_DIR` -- their programs keep the keys
  of the machines' histories they had in cargo's target directory, or each
  would run alone once on every machine -- and so wait for no check's build: on 2026-12-24 the
  affected tests started at 880 s of a 2,515 s stage 2 in the median (315
  full runs), behind contract, clippy, docbuild and the doc tests on one
  directory and coverage's hold of the tests' turn. "Rather than a target
  directory per job, which would build everything twice" stands: the
  directories are per stage, and a build gets one of its own only where it
  is a configuration of its own (clippy's pass over the product's code, its
  pass over the fuzz workspace with `--cfg fuzzing`, whose flags cargo
  writes into every crate's fingerprint, so that in one directory each
  built everything again after the other: `target/clippy-product` and
  `target/clippy-fuzz`, which the plan names) or the test programs', which
  no other stage reads. The cost, a second build of the dependencies the
  test programs link, is measured in the block's report.
  *Amended 2026-12-30 (M0.344, block clippypanicsdir):* clippy's pass over
  the compositor's protocol code, a job of the driver's own with lints of
  its own (`-D clippy::indexing_slicing -D clippy::panic`), builds in
  `target/clippy-panics`, which the driver hands it as `CARGO_TARGET_DIR`:
  in the target directory its lints made the workspace's pass check 302
  crates again in every warm stage 2 (buildspeed-r3, 2026-12-29).
- **Places of its own for each test job.** Two test jobs side by side run
  the same tests at once (the affected tests and coverage): each runs in a
  temporary directory and a home of its own below the run's temporary
  directory, removed as it ends, its toolchain where the run keeps it.

## Amendment of 2026-12-28: stage 2's flakes beside affected, on its programs' measured cores (archreview-r93 R93-8)

Archreview r93, finding R93-8: the flakes job cost every stage 2 about
1,400 s. It held the whole machine, so it started only once affected had
ended, and of the 48 cores it reserved its programs kept 6.5 busy. The
amendment of 2026-12-25 put the test jobs side by side on one admission
pool; the flakes job had stayed out of it. So:

- **Beside affected, by the one admission.** In the feature tier the
  flakes job holds one core of the plan and its tests are admitted as
  affected's are, by the same code (`atomos_ci::programs::pool::Admission`,
  after the block's review: a second rule of tokens had left out the
  machine's room). A round starts a program only where the room admits it
  -- the processors less what the running programs need, or less the most
  threads the machine ran or waited for over the last half second, where
  that is more -- and once it holds a token for each core the running
  programs and that program need together, each program's need the most
  cores its own crate's program of that name kept busy in its last passing
  runs in the tier by the machine's history (`programs.tsv`), the share of
  one of the most programs at once where it never passed; the first starts
  where none runs, whatever it holds, and at most a quarter of the
  processors' programs run at once, as before. The driver tells every job
  it draws on the run's jobserver (`ATOMOS_CI_JOBSERVER`); a flakes job so
  told that finds none named refuses to go, as the runner told
  `--jobserver environment` does, since admitting by its count alone
  beside the run's other jobs is what measurement 0133 saw fail. Only a job
  started outside a run admits by its count. The release tier's flakes
  job, 42 rounds over every crate, keeps the whole machine.
- **Only the tests the change adds or edits.** In stage 2 only those can
  become unsteady by this change alone; a test made unsteady by a change
  elsewhere -- a shared helper, the toolchain, the machine -- is what stage
  3's 42 rounds over every test are for, and every other test of the
  change's crates runs once in affected. Until now stage 2 repeated every
  test program of every crate the change touched itself (`Scope::Crates`).
  Only a program's whole runs count (the coordinator's ruling on the
  block's review): the run says how often the change's tests ran and
  rules out no failure rate for their programs, and the kept count, whose
  floor and rates are a whole program's, is given none of their runs.
  A test is edited where its tokens differ from the base's -- attributes,
  signature and body, documentation, comments and whitespace aside --
  read by the inventory of ci/obsolete.tsv's rule
  (`atomos_conformance::obsolete::inventory::edited`); a trial of a
  program of its own harness by its call's tokens and the function its
  body names; a program whose trials are not all named by a literal is
  repeated whole where its files changed, said by name. Each program is
  handed its tests after `--exact` (REQ-CI-6110). Counted over develop's
  last five commits, stage 2 would have repeated 188 tests of 43 programs
  rather than 11,444 of 423.
- **Its build, a directory of its own: `target/flakes`.** affected's steps
  build a crate's binaries again in `target/tests` for each set of its
  features, and an integration test the rounds run beside them starts its
  crate's binaries by `CARGO_BIN_EXE_<name>` from there -- a binary
  replaced under a running round. This is a reason beside the two of
  2026-12-25 (a configuration of its own, the test programs' build no
  other stage reads): binaries another stage replaces while this one runs
  them. The release tier's flakes job, which runs alone, keeps
  `target/tests`. The cost, a second build of what the changed tests
  link, measured on 2026-12-28 over the block's own change (71 tests of
  six programs of four crates, on one build VM at a load of 2.3 a core):
  6.0 GB on disk; its build 40 s cold, 0 s warm and 8 s after a touch of
  atomos-conformance; its group at most 9.03 GiB, 4.64 GiB of it its own
  beside the page cache its build wrote, the rounds alone 0.35 GiB -- the
  plan's need of 10 GiB, where it had taken affected's 16 unmeasured. Its
  size is under the sweep and the limit of the `target` root, as every
  build directory below it is, so that it never fills a machine.

## Amendment of 2026-12-28: the snapshot says its form, the install records its code (M0.582, block schedulerenewed)

From 2026-12-26 (8d12fed4e1e, committed then) the toolchain snapshot's
list says each release with its day; every gate host's installed copy
was older, wrote the list undated every six hours, and its own `schedule
check` called that current, while every tree's reader counted it as no
release and `cargo xtask fold check` was red on every commit. The installed program and a tree's program meet
at two places, and each now says what the other needs:

- **The snapshot says its form.** The toolchain snapshot's refresh writes
  the number of its files' form and the moment of the stamp it writes
  next (`atomos-form`, `2 <moment>`); a reader meeting another form --
  none said, a lower or higher number, or a stamp written since by a
  program that leaves the file as it was -- judges nothing else of the
  place and names the program that wrote it with the step that renews it.
  The advisory snapshot says none: its files are cargo-deny's and cargo's.
- **The install records its code.** Beside the copy, the files of
  `atomos_ci::schedule::CODE` it was built from, compared by a tree's
  `schedule check` file by file as `schedule code <checkout>` compares a
  checkout -- the files themselves, as the amendment of 2026-12-24 has it,
  and not the program's bytes, which hold the path of the checkout it was
  built in and so differ for every other.

A gate host renews its copy from the live head -- develop, or the newest
line QA has pinned, never a lane's tree -- where `schedule code` says it
differs (the coordinator's ruling of 2026-12-25 above): the step is the
coordination's `host-snapshots.sh`, and every message that asks for an
install says the same checkout. Still compared by bytes, and so open: the
verifier the timers run beside the copy (`atomos-manual-build`), which
holds its checkout's path too, so that `schedule check toolchain-snapshot`
run by another tree than the one that installed it fails at the verifier
even where the record of the code matches. Nothing records what the
release signer (`atomos-release-signer`, the owner's command at his own
computer since decision 0115's amendment of 2026-12-30, on a signing
computer of its own from 2026-12-28 until then) was built from, so that
it may drift from the form of the lane's request unsaid; and the
release lane's loop hands its own checkout, not the live head, to
`host-snapshots.sh`, which renews that host's copy only where it is
missing (roadmap M0.582).

## Amendment of 2026-12-28: the listing of Chromium's releases read in the intake (M4.257, block browserlevel)

The software-advisory step says how far an image's browser is behind
(decision 0162 as amended 2026-12-28), by Google's listing of Chromium's
releases. Its one reader is `atomos_intake::chromiumdash`, beside the
intake rule the watch of every upstream judges a release by, so the
driver's closure grows by what the reader needs: `atomos-json`, already a
row of this table, and `serde` for the listing's entries read by their
fields. Both are crates the driver linked already; nothing of the product
comes with them. `atomos-testkit` names the reader for the address its
publisher answers the listing at, a test's dependency the driver does not
link.

## Amendment of 2026-12-28: systemd's unit files read and written once (M3.340, block unitsyntax)

systemd's unit files -- units, drop-ins and the managers' configuration,
one syntax (systemd.syntax(7)) -- were read four times, by the engine, the
module kit, the modules and the repository's rule C-HARDENING-2, each with
its own idea of a comment inside a continued line, and written by hand in
the modules. Their one reader and writer is `atomos-unit-file`, a leaf on
`atomos-text-location` and `thiserror`, so that the repository's rules may
link it and the driver still links nothing of the product: a file read as
systemd 257's parser reads it (measured, the reader's oracle against the
pinned systemd), its sections in order and each assignment at its place,
what systemd loads nothing of refused by its line and column
(C-REFUSALS-1), a command line's words and prefixes, and the typed form
the modules write every unit from, in one fixed order. It owns the format
(`ci/formats.tsv`, C-FORMATS-1); its fuzz target is `read_unit_file`. A
Desktop Entry's key file stays `atomos-desktop-entry`'s (decision 0342):
another dialect, with no continued line and a key's locale.

## Amendment of 2026-12-28: the sandbox's range read by the one reader of the account databases (M15.115, block subidranges)

The host's check `subordinate-ids` reads subuid(5), subgid(5) and
nsswitch's `subid:` through `atomos-accounts`, the one reader of the
account databases ([decision 0290](0290-one-reader-of-the-account-databases.md)),
as `newuidmap` reads them: by name or by number, in any base, with lines
that run on. atomos-accounts is a leaf with thiserror alone, so the
driver still builds while the product does not, which is what the rule
protects; one reader is right. It joins the table with its row, and
`atomos-ci`'s links name it.

## Amendment of 2026-12-28: the compositor's observation in its interface's leaf (M22.709, block sessionroad)
## Amendment of 2026-12-28: a test that starts a process runs in a process of its own (M0.558, block raceclasses1)

"Why not"'s nextest says a process per test is no model for a desktop test
binary of one compositor nor for a `harness = false` target, and that
stands. For a test that starts a process the runner now gives it one:
[decision 0144](0144-test-programs-side-by-side.md), amended the same day,
runs each test `ci/forking-tests.tsv` lists alone, `<test> --exact
--test-threads 1`, the class of descriptors inherited across another
test's fork ended where it arises (CONTRIBUTING §5d rule 59). The runner
is still cargo's, its programs still recorded as cargo starts them: a
listed test's run is one more run of its program, as the verdict's run of
a failed test again is, never a second runner.


`atomos-compositor-interface` holds the compositor's observation's events
beside its frame records (the session road, D-20261227-1526-4): one
writer, the compositor's, and one reader, the session driver's. Its
interface's name and its socket are atomos's own, built from the one
namespace (decision 0319), so the leaf links `atomos-namespace`, a leaf of
nothing that the table already holds for the table of programs. The
driver links it through `atomos-frametrace` as before, and nothing of the
product comes with it: the closure grows by no crate.

## Amendment of 2026-12-29: the driver's SHA-256 is `atomos-cryptography`'s (M3.310, block checksumleaf)

The owner ruled what the amendment of 2026-12-26 left to him (Nick,
2026-12-27 15:26, D-20261227-1526-10: "Checksums in the build program by
our own building block through OpenSSL, no foreign command started"):
the driver links `atomos-cryptography` and takes every SHA-256 there, in
its own process -- a release's sums and its lock's, the sources of the
lists of compromised passwords, a crate the watch packs, the Unicode
data's files, the keys of the test steps' programs and the secrets
stage's findings. coreutils' `sha256sum` is started nowhere, and the
readers of its answer went with the starts: a digest taken in the process
has no line to read. So the driver links one crate of the product's and
what it links, `atomos-openssl` and `atomos-secret` (with the
`atomos-syscall-process` it keeps its secret memory by), each with its row
in the table above; `atomos-openssl` keeps one dependent,
`atomos-cryptography` ([decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)
§5). What the driver loses is a build without OpenSSL's headers, which
every machine that builds atomos has (`ci/tools.tsv`, `libssl-dev`), and
the commit through the hook of a tree whose `atomos-cryptography`,
`atomos-openssl` or `atomos-secret` does not build: the hook builds the
driver, which links them now. Every other crate of the
product may still be committed broken (`atomos-xtask`'s test `hook`
breaks `atomos-syscall`, `atomos-journal` and `atomos-engine`). The digests'
text is `atomos-hexadecimal`'s (its amendment of 2026-12-30). `atomos-crc` is
`atomos-checksum` from this amendment on ([decision 0234](0234-one-crc-32.md),
its amendment of 2026-12-29).

## Amendment of 2026-12-29: the images' concordance beneath the engine (M15.150, block partsconcordance)

`cargo xtask parts verdict` holds the images of every part of a stage to
one concordance, as one run of the whole stage holds its own (decision
0318), and so does the verdict a landing moves develop by wherever its
runs are parts (`atomos_ci::partition::parts_judged`): the parts are runs
on several machines, and equal parts built on two machines were never
compared (QA, 2026-12-28, the landing look of 8d0b2706f7). The judgement
was `atomos_engine::carried`'s, which the driver may not link. So the
concordance moved into a leaf beneath both, `atomos-concordance` -- what
an image carries, its things and builds, the project's key, the kind of a
thing atomos laid, the concordance and its refusals, and a run's directory
of images read back -- on `atomos-json` and `atomos-error`. What stays the
engine's is what only a build has: the reading of an image's record, its
format (`atomos_engine::carried::read`), and the SHA-256 that names a
project's key and an image's file there (`project_key`, `entered`), which
only a build takes. The leaf takes the digests it is given and computes
none, so that it links no cryptography of its own.

## Amendment of 2026-12-28: the one matcher of shell patterns in its own leaf (M0.560, block fnmatchonce)

The rule of the amendment of 2026-12-26 -- what both sides need lives in
a leaf beneath both, never twice -- applied to the matching of shell
patterns, which the product (systemd's presets, dpkg's filters, kmod's
aliases, the sysctl globs, the hardening claims' units, systemd-boot's
`default`) and the driver (the skips' list, the members' globs, the
rules' places and pathspecs) each matched by a copy of their own:
fourteen matchers -- six of one two-pointer shape, five by recursion,
exponential in a pattern's stars, and three narrower -- and six more in
tests. They go onto `atomos-fnmatch`, a new leaf on nothing:
`fnmatch(3)` as glibc 2.41 reads a pattern, its flags `FNM_PATHNAME`,
`FNM_NOESCAPE` and `FNM_PERIOD`, held to the C library by an oracle
test. It is a leaf of its own, not a module of `atomos-cargo`, for the
reason the FNV-1a left that crate for `atomos-checksum`: a service of
the product matches a pattern without linking a reader of Cargo's files
(the owner's one job per crate). Cargo's `**`, a whole name of a
member's path, stays the members' reader's own, matched name by name
with the leaf; and systemd-boot's grammar, which reads no complement and
no class and matches nothing past a set never closed, stays the reader
of boot entries' own reading (`atomos-image`), which writes the shell
pattern of the same meaning for the leaf to match.

## Amendment of 2026-12-29: every fetch of the driver's through the one HTTPS client (block cifetch)

The owner's one HTTP library (D-20261225-0902) and his "each core
technology exists once" (D-20261226-2153) reach the driver: by the
coordinator's ruling of 2026-12-26 (coretech-r1, ruling 12, recorded as
D-20270102-1014), the driver
links `atomos-https` -- and through it `atomos-http-agent`, `atomos-http`
and `atomos-cryptography`'s TLS -- as leaves beneath it and the product
both, by this decision's own reasoning of 2026-12-26 for what both sides
need (D-20261224-0250). Six invocations of `curl`, each its own --
the lists of compromised passwords' sources, the list of Rust's manifests,
a release's manifest and its signature, the bench's copy of Debian's
archive, and the watch's index, downloads and where a repository answers
from -- become one fetch, `atomos_ci::fetch`, over the one client by two
policies of its register, `atomos_http_agent::policy::DRIVER` (HTTPS
alone, a redirect followed to HTTPS alone, as curl's `--proto-redir =https`
did for one of them and none of the others) and `BENCH_ARCHIVE` (Debian's
archive over plain HTTP, as every build asks it, no redirect). The status,
the address an answer came from after its redirects, a bound of the body
and a time for the whole are each fetch's own; a `404` and a `410` are
answers, told apart from a fetch that failed. The bench's archive reads
each request and writes each answer by `atomos-http`'s server machine,
and a request's range by its one reader, where it read and wrote them by
hand, each socket through `atomos-cryptography`'s `Uninterrupted` within
five minutes of silence (§5d rule 38), where no timeout bounded a client
that said nothing. A fetch is stopped as curl was by its job's end: the
one client hears a stop handed to its request within each step it waits
in -- connecting, the handshake, sending, the answer and the body -- each
wait cut to 50 milliseconds while a stop is held, for every user of the
client (the coordinator's ruling on the review of block cifetch, decision
1 (a)); and since a job killed outright cleans nothing up, the lists'
job removes a fetch an earlier run left, under its lock, before it takes
the sources. The driver starts `curl` nowhere; `ci/tools.tsv` keeps the package
for Vale's installer and the test daemon's oracle groups alone.

**The cost, named.** The table above is the driver's closure, and grows
by nine crates: `atomos-https`, `atomos-http-agent`, `atomos-http`,
`atomos-cryptography`, `atomos-openssl`, `atomos-secret`,
`atomos-syscall`, `atomos-ip-address` and `atomos-uri`. A change of any of
them that does not build stops the driver -- the commit-msg hook among
its users -- as a broken leaf it linked already did; they are foundation
crates, which the whole product builds on, so the driver builds whenever
the one client does. So a commit that leaves `atomos-syscall` or
`atomos-cryptography` broken no longer passes the hook: what the review of
2026-12-21 (finding 3) won is narrowed to the product beyond these nine
(REQ-CI-348), and the hook's test breaks `atomos-journal`,
`atomos-config` and `atomos-engine` where it broke `atomos-syscall` and
`atomos-cryptography` beside `atomos-journal`. The driver now links OpenSSL's libraries through
`atomos-openssl`, which decision 0261 keeps beneath `atomos-cryptography`
alone, and compiles them cold once. This takes back the amendment of
2026-12-26's "linking `atomos-cryptography` ... is what this decision
took out of the driver" for the one client's sake, as the amendment
above of the same day took it back for the driver's SHA-256, which went
onto `atomos-cryptography`'s digest by the owner's answer
(D-20261227-1526-10). It takes back as well the
reason the moves of `openat2` and of the replacement's calls into
`atomos-syscall-process` gave -- "the driver links no `atomos-syscall`, so
that it builds while `atomos-syscall` does not": the one client links it,
and the driver with it; the moves stand for their own sake, every caller
replacing a file one way. A machine builds the driver with OpenSSL's
headers and libraries (`libssl-dev`, `ci/tools.tsv`) beside Git, a C
compiler and rustup, which it did not need before: the bootstrap's one
command names the package (`docs/host-tools.md`).

Every client of the driver's judges a server's chain as the product's
programs do, by the machine's revocation source (decision 0415 item 5):
made once a run (`atomos_ci::fetch::checked`) and handed to every client
the driver makes, as the upstream watch makes its own in its main. The
source moved out of `atomos-revocation` into a crate of its own,
`atomos-revocation-reader` (D-20270102-1014): the one reader of the list,
the register's standing and the verdict, and the machine's source, which
links no journal, no catalogue and no program of the product's. What it
tells -- no list, a late one, a part unread -- it hands its program as a
value, and the program says it: the product in its journal through
`atomos-revocation`, the driver and the watch as their own output, each
in the event's one text. A machine without a list says, once a run, "no
revocation list: certificates of the public web are taken, their
revocation not known". The filters' reader belongs to the source, because
the driver judges a certificate as the product does -- by Mozilla's
CRLite filters and OneCRL's tables both --: the reader links
`atomos-clubcard`, the clubcard query adopted from Mozilla under the
MPL-2.0, a leaf of the standard library alone that brings no C library,
and the table holds both rows (D-20270102-1014).

`atomos-http` codes and decodes a body's content codings (its `coding`)
by `atomos-archive-encoder` and `atomos-archive-decoder`, whose gzip and
Zstandard link Debian's zlib and libzstd: the driver links both crates,
and `atomos-archive-methods` with them, but takes `atomos-http` without
its feature `codings`, as `atomos-http-agent` and `atomos-https` do, so
that no method of theirs, and no C library, is in its build -- the rule
of the amendment of 2026-12-30 (block driverlinksnothing) holds. A fetch
of the driver's asks no coding and refuses a coded body; an archive is
fetched as it is. Every other user of `atomos-http` names the feature.
Every Rust program for this target links glibc through its standard
library, and this decision's "no C library but OpenSSL" speaks of the
libraries a crate brings in beside it (D-20270102-1014). So the driver
links glibc as every program does, and `atomos-syscall`'s binding names
it by its own link attribute (decision 0422): README's first step names
`libc6-dev`, which `build-essential` brings already, and `ci/tools.tsv`'s
row holds that link to it, as the deps stage's graph job asks.

## Amendment of 2026-12-30: the one seeded generator beneath the driver (M0.517, block codeonce)

The workspace's one seeded generator, `Seeded` (SplitMix64 with the
multiply-shift reduction and Durstenfeld's shuffle; roadmap M3.186), moved
from `atomos-cryptography`'s `random` into `atomos-syscall-process`'s,
beside the kernel's randomness, so that every hand-written stream the
driver and the crates that link no cryptography held -- the flakes' `Draw`,
the statistics' and the bench's tests among them -- draws from it, as
§5d rule 28 asks of a helper two places need. It is no randomness and
fills no bytes; what must stay secret is still `atomos-cryptography`'s.
The flakes' seed is hashed by `atomos-checksum`'s FNV-1a, as before: its
draws are those it drew before, byte for byte.

## Amendment of 2026-12-29: `atomos-graph` among the driver's leaves (M0.641, block lockclosure)

The coordinator's ruling on the review of block lockclosure (finding 1;
decisions-r11 R11-9, 2026-12-29 21:18): `atomos-graph`, the one engine of
every graph atomos reads (decision 0159), joins the driver's leaves, as
`atomos-dns` did by the amendment of 2026-12-24. It depends on
`thiserror` alone, on nothing of this project, and does no I/O, so what
the leaves are for still holds: an edit of the product leaves the driver
compiled, and the driver builds whenever `atomos-graph` itself does. The
driver reads cargo's graph on it rather than writing a closure of its own
beside it (`atomos_ci::deps::closure`): an edge cargo declares under a
normal section or a build script's is `Requires(Hard)`, one under
development alone `Requires(Soft)`, and what a crate's test build is
built from, what its library ships and the crates a change reaches are
`Graph::closure` over them -- the affected selection's, the judging of a
red against its base, and what only a test may build in. The table above
gives it a row and names it in `atomos-ci`'s links, which C-CRATES-5
holds to the manifests.

## Amendment of 2026-12-30: cargo-machete leaves the commit tier (M0.517, block codeonce)

The `deps` stage plans `deps/machete` in the feature and release tiers,
over every crate and the fuzz targets, and no longer in the commit tier
(`atomos_ci::deps::machete_planned`). There C-DEPS-4, a rule of
`atomos-conformance` that reads every manifest and every Rust file of the
index, judges every key of every manifest's tables of dependencies by the
code it is for: whatever cargo-machete finds unused, it finds, and the
dependencies only tests name besides. The commit tier's machete judged
only the crates a change touched since `develop`, and every crate where a
change touched the workspace's manifest, which most blocks do; buildspeed
round 30 (2026-12-30, on develop 64adf22ddc5) read it as the one deps job
whose narrowing cost time, and modelled that without it, and with the
manifest read by its key (brief 05-manifestreads), 24 of the 25
commit-tier runs it read over stage 1's bound of 230 s come under it. A
`deps/machete` asked by name in the commit tier judges as before.

## Amendment of 2026-12-29: the command spelled by the command-line standard (M3.221, block toolsgrammar2)

The CI stays this program; its command is spelled as
[the command-line standard](../cli/standard.md) spells a program's
commands ([decision 0285](0285-the-command-line-standard.md); the owner's
decision of 2026-12-23, D-20261223-0659-4: one reader of command lines in
all of atomos, GNU's). `cargo xtask` is read by `atomos-arguments` from a
tree declared as data (`atomos_ci::task::grammar`; in a crate of its
own, `atomos_task_grammar::grammar`, since the amendment of 2026-12-31),
from which its help
and its surface are written, and a word it does not take is refused in
GNU's words before anything is done. Wherever this record writes `cargo
xtask ci`, read the verb of the tier:

- **The tier is the verb.** `cargo xtask validate` is stage 1, the commit
  tier; `cargo xtask test` stage 2, the feature tier; `cargo xtask
  publish` stage 3, the release tier, in place of `ci --tier <tier>`.
  `cargo xtask test <stage>...` runs the stages named alone, in no tier,
  as `ci <stage>...` did, their times kept as stages named alone were (D10
  above): the CI's stages keep their names -- `claims`, `coverage`,
  `acceptance`, `stage-one` and every other.
- **`-n/--dry-run` says the plan** and runs nothing, in place of
  `--plan`; `cargo xtask stage list` lists the stages and their tiers, in
  place of `--list`; `cargo xtask format [<path>...]` writes the form the
  rules hold, in place of `fix` (once `--fix`);
  `cargo xtask build coverage-gaps` writes the list of gaps, in place of
  `coverage --write-gaps`.
- **The commit stage is handed its input by name:** `test --message
  <FILE> commit`, which the commit hook runs, or `test --commits <RANGE>
  commit`, in place of a positional told apart by its content (CLI-024).
- **A command that judges is `validate <what>`, one that writes what is
  generated from the tree `build <what>`** (the coordinator's ruling,
  2026-12-28): `validate generated`, `validate golden`, `validate derived`,
  `validate features`, `validate fold`, `validate schedule`, `validate
  times`; `build generated`, `build golden`, `build derived` (once
  `derive` and `fold derived`), `build features`, `build binding`, `build
  unicode`, `build part-times`, `build release`, `build programs`. What
  shows is a noun with its verb: `history add` and `history show` (once
  `keep` and `stage-one`), `evidence create` (once `withhold`), `base
  show`.
- **A test of a run's record runs again** as `cargo xtask test --record
  <RUN> --only <TEST>`, in place of `cargo xtask rerun`.
- **The host:** `cargo xtask doctor` says what the host lacks, in place of
  `setup --check` (Q-318); `cargo xtask setup` installs it and writes the
  fold's merge drivers, and `setup corpus` lays the PDF corpus's files a
  gate reads (once `pdf-lab lay`); the run asks for its control groups
  itself (`__control-groups scope`).
- **The steps no person types** are hidden and begin with `__` (CLI-006):
  a job of the driver's own (`__job <id>`), and what the shell script's
  stages ask of the driver (`__claims`, `__coverage`, `__acceptance`,
  `__deadlines`, `__suites`, `__gating`, `__conservation`, `__shares`,
  `__control-groups scope|laid|enter`, ...).
- **`--version` says what every program says** ([decision
  0068](0068-every-program-names-its-commit.md)): the name, the workspace's
  version and the commit the build was stated from, by `atomos-version`,
  which the driver links for that line alone, its build script's
  `atomos-revision` with it (the table above).
- **The words of the one build of every program** (`build programs`,
  [decision 0318](0318-one-build-for-every-image.md)) are declared once,
  as `atomos-arguments` flags in `atomos-programs` (`built_by`), and read
  by the one reader of command lines in the driver's tree and in the
  README's test alike.

The stages, the tiers and the exit codes stay, as decision 0424's point 4
has them: 0 passed, 1 failed, 2 every failure classified by its run, 4
something skipped, 3 the command line is wrong (the standard's 2, which
26-clicontract's exit enum turns, with every reader of the codes named in
roadmap M3.221's row). No
former spelling is kept (decision 0082): a former word is refused as any
word the tree does not know, and nothing is warned of as former.

## Amendment of 2026-12-30: cargo-machete with `--with-metadata` (M0.517, block codeonce; laid 2027-01-01 by foldtrainb66)

Every run of the `deps` stage's machete job, over the whole tree and over
the crates a change touched alike, runs `cargo machete --with-metadata`,
as the owner's settled answer Q-008 says, where the tools' paragraph
above names it without the flag: the flag reads a package's name apart
from the name it is imported under and judges the development
dependencies too. It asks `cargo metadata` unlocked; the job runs over
the index's files written out of the repository, whose locks are
copies, and with `CARGO_NET_OFFLINE`, so that nothing in the tree is
rewritten and nothing is fetched. Measured on 2026-12-29 at bd812b9220
on atomos-build13 (cargo-machete 0.9.2; block codeonce): neither lock
changed under the flag, online or offline; without the flag it judged no
development dependency. With the flag the tool asks Cargo once a crate:
218 s of the processor over the whole tree (atomos-build8, 2026-12-29),
against 23.5 s without it and stage 1's bound of 230 s for its whole
tier -- the reason of the amendment before, that the job leaves the
commit tier, where C-DEPS-4 judges every key of every manifest.

## Amendment of 2026-12-30: a refusal of callgrind's file at its place (M15.144, block countownpart)

The bench reads callgrind's file of the count of `atomos validate` for
the count's own part (`atomos_ci::bench::instructions::read`), a text
format, and refuses a line it cannot read at its place, a line and a
column (CONTRIBUTING §6, C-REFUSALS-1). The place is the one type,
`atomos-text-location`'s `Location`, which the driver linked already
through `atomos-json`: the driver now links it itself, a leaf of no
dependency, so that nothing more is built or linked than before.

## Amendment of 2026-12-30: the CI's scheduled jobs' units from the one typed form (M0.707, block harnessbounds)

The driver writes the systemd user units of the scheduled jobs it defines
(`atomos_ci::schedule`) -- the gate machines' jobs, which `cargo xtask
schedule install` lays, and the router's, which `cargo xtask schedule
units` lays for its place -- from `atomos-unit-file`'s typed form and its
one rendering, where it filled two templates by text replacement and two
more units stood written by hand beside them. `atomos-ci` links the leaf,
which the repository's rules link already: a leaf on `atomos-text-location`
and `thiserror`, so that the driver still links nothing of the product.
Each unit carries its job's bounds, `TimeoutStartSec=` and `MemoryMax=`,
from its job's measured run (measurement 0569). The repository's rule of
the one unit writer (C-HARDENING-2) excepts the file that writes them,
`crates/atomos-ci/src/job_units.rs`: the CI's units are user units of its
own machines, which no image carries and §12's baseline does not reach.

## Amendment of 2026-12-30: the disclosure's box in the driver's closure (M3.296, block clisecrets3)

The recovery key's words are shown once, on a terminal alone (CLI-044), as
`atomos_output::Disclosure`: laid out as every summary is, but of marks
that stand for its glyphs, each glyph and the frame written held in
`atomos-secret`'s box, in secret memory and wiped when it goes. It belongs
in `atomos-output`, beside the summary it is laid out as, whose layout is
the crate's own; so `atomos-output` links `atomos-secret`, which the
driver links already through `atomos-cryptography` (the amendment of
2026-12-29 on its SHA-256): the closure grows by no crate. Nothing of the
product comes with it: the box makes no secret memory until a secret is
put in it, and the driver puts none.

## Amendment of 2026-12-31: the reference grown by desks, read by atomos's YAML reader (M15.144, block countownpart)

`cargo xtask budget verify validate-instructions-reference` counts
beside the reference the
reference grown by 64 classes of desks, to weigh what a machine more
costs (archreview-r153 R153-3 (b)). The project's file is grown where its
`desk` entry is written, which `atomos-synthetic` reads with atomos's own
YAML reader, `atomos-yaml` (decision 0126), rather than a second reader
of its lines: the leaf the bench writes its projects with now links that
reader, itself a leaf on the place type alone, and `serde` and
`thiserror` with it, so that the driver still builds while the product
does not.

## Amendment of 2026-12-31: the command tree in a crate of its own (M3.221, block commandtree)

The tree of `cargo xtask` -- its root and verbs, every command of the
driver's declared beside its work, the manual's tasks, the words its
choices take, the types its arguments are read as, and the reading of an
invocation by it, its version and its refusals -- moves out of
`atomos-ci` into `atomos-task-grammar`, a crate of its own that holds the
grammar and its words alone, none of the work its commands name (the
coordinator's ruling of 2026-12-31). `atomos-manual-build`, a program
the release builds (`crates/atomos-epoch/data/release-set.tsv`), read its
words by the tree in `atomos-ci` since the amendment of 2026-12-29, and
so linked the driver and the repository's rules beneath it, which are
never shipped; it now links the tree alone, and `atomos-ci`'s "never
shipped" holds again. The crate stands on crates the driver links
already -- `atomos-arguments`, `atomos-error`, `atomos-frametrace`,
`atomos-output`, `atomos-programs` and `atomos-version`, with `thiserror`
-- so that nothing more is built or linked than before (the table above),
and the release builds no crate it did not build already.

What the driver decides by stays in the driver: the stages and what each
runs, the suites, the scheduled jobs and the bench's scenarios keep their
registries there, and the tree holds their words alone, in the order of
the registry, which a test of the driver's holds word for word. The tiers
-- `commit`, `feature`, `after-landing`, `release` -- are words and
nothing more, and move whole with the words a run keeps (`Tier`, `Kept`),
which both programs read `--tier` by. The closed lists of the command-line
standard `cargo xtask` is held to (`atomos_ci::task::standard`) stay in
the driver: they are the conformance checks' own types, and a check,
which the manual's builder never links. Where the tree reads an argument
by the fluidity harness's own words -- a trigger's name, by the harness's
reading of a mark (`Marker::trigger`), and where tracefs is mounted by
default (`tracefs::ROOT`) -- it reads them from `atomos-frametrace`
itself, so that each stands once: the coordinator granted that edge on
2026-12-31, as the harness is in the release's closure already and
brings no crate into it.

## Amendment of 2026-12-31: the one bounded read beneath the driver (M3.403, block boundedread)

A file or a stream read to a bound is read by one reader,
`atomos-syscall-process`'s `bounded` (CONTRIBUTING §5d rule 28): it holds
no more than the bound and one byte whatever the source holds and refuses,
naming the bound and the file, what holds more. The driver's own bounded
reads -- a claim's record, a history's first line, a release's signed
files -- are on it, and `atomos-cryptography` and `atomos-directories`,
which the driver links, read their files of signatures, roots and
exceptions and `user-dirs.dirs` by it: both link `atomos-syscall-process`,
which the driver linked before, so that no crate joins the driver's
build.

## Amendment of 2026-12-31: a network card's name is read beneath the driver (M3.388, block interfacenameown)

`atomos-syscall-process` asks a card's index and flags by its name, and
the driver brings up the loopback of its tests' network that way
(`atomos_ci::flakes`). The name was checked in three places of the two
syscall crates, each by a rule of its own -- the length and the NUL, but
neither the bytes the kernel refuses nor the words it reserves -- and
readers above them held others of their own. A network card's name is now
read once beneath the system calls, by `atomos-interface-name`, a leaf
beneath `atomos-syscall-process` on `thiserror` alone, with no input or
output; the calls that name a card take its `InterfaceName` and check
nothing of their own. So the
driver links one more crate, a pure one, with its row in the table
above, and `atomos-ci` names it for the loopback (`InterfaceName::LOOPBACK`).
A commit through the hook of a tree whose `atomos-interface-name` does
not build is refused, as for every crate the driver links.

## Amendment of 2027-01-01: `atomos-syscall-process` names a moved file by `atomos-checksum`

A file moved across file systems is held under a name made from its
path by FNV-1a. `atomos-syscall-process` folded those 64 bits by hand, a
second copy of the workspace's one FNV-1a (roadmap M0.296; coretech-r130).
It now asks `atomos-checksum`, the leaf that already holds that hash.
`atomos-checksum` depends on nothing, so what the leaves are for still
holds: an edit of the product leaves the driver compiled. The table
above names it in `atomos-syscall-process`'s links. `atomos-checksum` is
offered under MIT beside Apache-2.0 for this (the coordinator,
2026-12-31, D-20261230-0011-4), so that `atomos-syscall-process` stays
permissive in its whole graph.

## Amendment of 2027-01-01: the run's jobserver a named pipe of the driver's own (roadmap M15.122, block driverfifo)

Since the engine's recipes share one job server (roadmap M15.122), a
recipe's build finds it by one path, `/run/jobserver`, where its sandbox
binds it; a pipe handed by its two descriptors has no path, and the
engine refuses one by name. The driver made its run's jobserver with the
`jobserver` crate, which makes only such a pipe (`Client::new`): on
develop 695cd572984 every effect part's `atomos build` ended at OpenZFS's
recipe with that refusal, and no test ran (QA's open-reds row
583c10f0). So "One jobserver" above is amended:

- **The named form alone.** The driver makes its run's jobserver as GNU
  make 4.4 makes its own (`--jobserver-auth=fifo:PATH`): a named pipe,
  mode `0600`, of a token a core, in a directory of the run's own, mode
  `0700`, in the run's directory
  (`atomos_syscall_process::jobserver::Server`; the mutation stage's
  copies' build has one of a token in its part's directory). Every program
  a job starts is told it in `CARGO_MAKEFLAGS`, `MAKEFLAGS` and `MFLAGS`,
  and opens it by its name; no descriptor is handed through an `exec`.
  The directory is removed as the run ends, the signals the driver notes
  among its ways out; a run that is killed leaves it in the run's
  directory, which goes with the run.
- **The driver waits for its tokens as its clients do.** The allotment
  asks for a job's token on a thread of its own that waits in a read of
  the pipe (`Waiter`), as cargo's helper threads wait in theirs, so that
  the kernel hands it its turn among them for each token given back;
  looking at the pipe at the run's tick alone, it would find every token
  taken first by a waiting cargo. It stands where the crate's helper
  thread stood. The runner of the test programs and the flakes job read
  the named form alone and refuse a pipe named by its descriptors, which
  the driver never makes.
- **The crate leaves the driver.** `jobserver` is no longer a dependency
  of `atomos-ci` or `atomos-xtask`; it stays in the lock through `cc`.
  `mknodat(2)` moved from `atomos-syscall`'s `raw::fs` to
  `atomos-syscall-process`'s `raw::file`, beside `mkdirat`, so that the
  call is made in one place for both.
- **A token a killed program held is lost,** as under make: a byte read
  from the pipe is out of it until it is written back, and a program
  ended by `SIGKILL` writes nothing. The run goes on with as many fewer
  tokens (measured by the test of the server, 2027-01-01).

## Amendment of 2027-01-01: atomos's one JSON wipes what it copies (M3.104, block jsonstreamplace)

`atomos-json` wipes what its readers copy and drop -- the scratch a text
is unescaped into, a member's value a second of its name replaces, what
was read before a refusal -- so that no copy of a secret a document
carries is left in memory given back, by the one wipe of decision 0156,
`atomos-secret`'s. The driver links `atomos-secret` already, through
`atomos-cryptography`, and its row stands above: nothing more is built or
linked than before.

## Amendment of 2027-01-01: a refusal of XML shows the document's names as another's text (M3.419, block xmlrefusals)

atomos-xml's refusals show every name and text of the document they quote
in the one quoted form of another's text, escaped and between double
quotes (CONTRIBUTING §6b), so that a document's control characters never
reach a terminal or a journal through them. The reader links that form's
crate, `atomos-terminal-text`, which the driver linked already through
`atomos-output`: a leaf of no dependency, so that nothing more is built or
linked than before.

## Amendment of 2027-01-01: a job that reads another's work, and the rustdoc stage (M0.344, block stage2split)

"Every job of a run is independent of the others" no longer holds of
every job. A build directory is held by one job at a time for the job's
whole run (the ledger, above), so a check that reads what a build wrote
and builds nothing itself held the directory while nothing was compiled:
in the docbuild stage the manual seen in Chromium and its generated pages
read by Vale, 343 s of a run's docbuild in which nothing was compiled
(buildspeed-r29, 2026-12-30), while every other job that builds in cargo's
target directory waited. Such a check is a job of its own now, with no
build directory, that names the job of its stage whose work it reads
(`atomos_ci::plan::Job::after`): the plan orders it after that job and
says so, and the run starts it only once that job passed, so that what it
reads is this run's, whatever an earlier run left; where that job did not
pass it is not run. The docbuild stage's manual is four jobs: the
manual's build and check in the target directory, and after it the
browser's look and Vale's reading, which hold no directory, and the
website's build, which holds the target directory in its turn. The
script's breaker of a stale build (`breaker_manual_browser_stale`) is held
by that order, which a test of the run holds, rather than by the time of a
mark the browser compared with the check's start. One directory a job
still holds for the whole job's run; a job that let go of it part way
would need the job to tell the driver when, which no job does.

And a stage of its own before the contract, `rustdoc`, the feature tier's
alone: `cargo doc --no-deps` over the packages a change edits, rustdoc's
every warning an error, with docbuild's configuration
(`atomos_ci::docbuild`'s `Job::Changed`), in a build directory of its own
(`target/rustdoc-edited`). A block's own documentation red -- 28 of 37 a
day a private item linked from a public one (workway-r30) -- came at the
end of docbuild's run, 19 to 30 minutes in; it comes in the first minutes
now where a run names the stage, and fail-fast ends the run there. A
stage, not a job of docbuild's, because a run asks a stage alone by its
name and a job it cannot, and because the plan starts the stages in their
order: as docbuild's job it would wait for the contract's and clippy's
builds in the same directory. A directory of its own, against the rule
that a build shares the target directory where its configuration is the
same, because the selection is what the change edits: on a block of a
line, based on develop's tip, that is most of the workspace -- 251
packages for this block -- and in the target directory their documentation
held it 14 min 35 s before the contract's build could start; beside it, in
the directory of its own, it took 447 s and 966 processor seconds, and the
whole of that stage 2 ran 1755 s against the base's 1982 s, the manual's
split included (one cold run each). docbuild documents the whole workspace
as before; no check runs less. The packages are documented with the
features Cargo resolves over the packages selected, as `cargo doc -p`
does, not over the workspace: a link to an item another member's feature
alone turns on reds here and not in docbuild, a link the package's own
build breaks.

## Amendment of 2027-01-01: the desktop's settings' summaries in `atomos-programs` (M22.617, block desktopsettings)

The desktop's settings are declared beside the desktop shell's entry in
`atomos-programs` (decision 0410 point 1), each with its one-line summary,
an atomos-gettext `Message` the Settings translate. `atomos-gettext`, a
test's dependency of the crate until now, becomes one of its own; it is in
the driver's closure already, through `atomos-preferences-model`, so
nothing the driver links is new.

## Amendment of 2026-12-24: one world with the product (M0.88, block cirust7)

The owner, typed on 2026-12-24 at 02:50 (D-20261224-0250): the CI meets
the product's quality bar or a higher one, tests for its tests included;
its tools "look, run and cache like the atomos command, on shared code,
no separate worlds". Written by block cirust7 on 2026-12-31 under the
date of the owner's words, which its carriers (00-cioneworld, cirust7,
cirust8) cite; the amendment of 2026-12-26 above (sharedleaves) already
made its first half a rule of CONTRIBUTING §5a, which this one states
whole:

- **The driver links nothing of the product and writes nothing the
  product already has.** Where both need one function, it moves where
  both reach it: into a leaf beneath both -- `atomos-syscall-process`,
  `atomos-output`, `atomos-error`, `atomos-cargo`, `atomos-debian`,
  `atomos-toolchain-file`, `atomos-epoch`, `atomos-cryptography` for a
  digest (the amendment of 2026-12-29 above, which replaced the
  `atomos-openssl` the study named), or a new leaf named in an amendment
  of this decision with its reason -- or the driver starts the product's
  program, as `cargo xtask __recipes warm` starts `atomos`. A second
  implementation in either crate set is a finding of review, and a row
  of `ci/owners.tsv` where a construction can hold it. The effect
  stage's control groups are the first such move of this block: the
  driver reads and writes its groups through
  `atomos_syscall_process::control_group`, the one reader its
  admission already used, and its own copy went.
- **`cargo xtask` is an atomos tool** in CONTRIBUTING §6b's sense and
  follows the command-line standard (docs/cli/standard.md): its grammar
  is held by the same checks as `atomos`'s (decision 0285), its exit
  codes are the standard's table (A.5, CLI-117), its output that of
  §6b. The sentence of this decision that kept the stage names, the
  tiers and the exit codes is withdrawn for the exit codes only; the
  stage names and the tiers stay. The codes move in the act that changes
  them, every caller outside the crate in the same act (03-toolsgrammar
  for the grammar, 26-clicontract for the one table).
- **Every check the driver runs is an entry of one table whose type
  requires its breakers and passers**, so that a check without them
  does not compile (03-jobbreakers, roadmap M0.299); until it lands,
  0059's breakers are asked as the stages ask them today.

The acceptance of CI-6 to CI-8 that follows from it is written on the
roadmap's rows M0.87, M0.88 and M0.89 (six points, the same note on
each): each is done only when the six hold on develop.

## Noted 2026-12-28: the image programs' build removed

The pin's reader, `atomos-toolchain-file`, is linked by the driver and
by the engine's reader of Rust's release manifests
(`atomos_engine::programs::toolchain`, which the CI's toolchain snapshot
believes a release by) -- no longer by "the image programs' build" this
record names: `atomos_engine::programs::build` was removed on 2026-12-26
(decision 0045's builder; its successor the base line's Cargo recipe,
roadmap M2.2; the block onerelease, roadmap M2.36). Cargo's
configuration, which the amendments above name the image programs' build
reading in `atomos-cargo`, is read there by the `deps` stage and the
repository's rule of the processor alone. The rest of this record stands.
