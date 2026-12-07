# The test kinds of each crate

Which kinds of test each crate has, and why it has none of a kind where it
has none (M0.17). The contract stage holds this table to the tree
(`check_test_kinds`): a crate without a row fails, and so does a row that
says `yes` where the tree has no such test, or `no` where it has one. A
kind a crate lacks is said here with its reason, which a reviewer reads.

What the tree is asked, kind by kind:

- **Unit**: a `#[test]` in the crate's `src/`.
- **Integration**: a file under the crate's `tests/`.
- **Property**: a `proptest!` anywhere in the crate.
- **Fuzz**: a target under `fuzz/targets/` that names the crate.

The kinds of a module -- its golden cases, its oracle, its claims and their
breakers, its scenario and its fault injections -- are each module's row in
`crates/atomos-modules/tests/contract.rs`, held there.

| Crate | Unit | Integration | Property | Fuzz |
| --- | --- | --- | --- | --- |
| atomos-cache | no -- a store of files, asked as its callers ask it, from its tests | yes | no -- it reads only what it wrote, under keys it made | no -- no reader of anything from outside |
| atomos-cli | yes | yes | no -- its readers are the other crates', held there | no -- its arguments are clap's to read |
| atomos-config | yes | yes | yes | yes |
| atomos-dyndns | yes | yes | yes | yes |
| atomos-engine | yes | yes | yes | yes |
| atomos-https | yes | no -- one function of its own reads; the rest is ureq and OpenSSL, asked by its callers' tests | yes | no -- the answer's head is held by its property test |
| atomos-image | yes | yes | yes | yes |
| atomos-init | yes | yes | yes | yes |
| atomos-installer | no -- not built yet (V4): it says so and fails | yes | no -- not built yet | no -- not built yet |
| atomos-jinja | yes | yes | yes | yes |
| atomos-keyring | yes | yes | yes | no -- its readers are held by property tests, the vault's format by the vault's |
| atomos-modulekit | yes | yes | no -- what it reads is the step store's, fuzzed as `apply_layer` | yes |
| atomos-modules | yes | yes | no -- writers, held to golden cases and each one's oracle | no -- reads nothing from outside |
| atomos-oci | yes | yes | yes | yes |
| atomos-output | yes | no -- what it prints is read in the command line's transcripts | no -- reads nothing | no -- reads nothing |
| atomos-pppoe | yes | yes | yes | no -- its frame readers are held by property tests |
| atomos-settings | no -- a file format, held from its tests against the schema | yes | no -- fuzzed as `read_settings` | yes |
| atomos-template | yes | yes | yes | no -- its templates are the project's own, compiled in |
| atomos-testd | yes | yes | yes | no -- runs only inside a test image (Q-102), its readers held by property tests |
| atomos-testkit | yes | yes | no -- test machinery, reads what its own runs write | no -- test machinery |
| atomos-tui | yes | no -- the installer's interface, not built yet (V4) | no -- reads only keys | no -- reads only keys |
| atomos-vault | yes | yes | yes | no -- a header that parses goes on to Argon2id with a gibibyte, which no fuzzer runs millions of times; property tests instead |
