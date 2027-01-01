// SPDX-License-Identifier: Apache-2.0

//! Where a vault entry's secret comes from, from the outside: the
//! terminal, the file its flag names, or standard input where the flag says
//! `-` -- once in a run -- kept as it came, or drawn where nobody typed it
//! (M3.296, CLI-026, CLI-030).

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::common::{self, PHRASE, run};
use super::{filled, revealed};

pub(super) fn a_secret_from_a_file_is_kept_as_it_is_and_one_that_is_no_text_shown_as_base64() {
    let at = filled("from-a-file");
    std::fs::write(at.join("token"), "first line\nsecond line\n").expect("written");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "token", "--file", "token"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // Every byte, the last line break among them, and nothing added.
    assert_eq!(
        revealed(&at, "token", PHRASE),
        (true, "first line\nsecond line\n".to_owned())
    );
    std::fs::write(at.join("key"), [0u8, 159, 146, 150]).expect("written");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "binary", "--file", "key"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        revealed(&at, "binary", PHRASE),
        (true, "AJ+Slg==".to_owned())
    );
    // An empty file, and one that is not there: nothing changed, and the
    // second before anything is asked.
    std::fs::write(at.join("empty"), "").expect("written");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "empty", "--file", "empty"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("an empty file"), "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "x", "--file", "nowhere"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("nowhere"), "{said}");
    assert!(
        !said.contains("the passphrase of your administrator key: "),
        "nothing asked: {said}"
    );
}

/// `atomos <arguments>` in `at`, its standard input `input`, on no
/// terminal: whether it succeeded, and what it said.
pub(super) fn piped(at: &Path, arguments: &[&str], input: &str) -> (bool, String) {
    let produced = common::atomos()
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(at))
        .args(arguments)
        .current_dir(at)
        .stdin(input)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (produced.status.success(), common::said(&produced))
}

/// Verifies: CLI-026, CLI-030, REQ-VAULT-240, REQ-VAULT-241 -- a secret
/// comes from the terminal, from the file its `--<secret>-file` flag
/// names, or from standard input where that says `-`, and from no flag's
/// value; `-` once in a run; and under `--yes`, from a named source alone. Technique: equivalence partition of
/// a secret's source -- {terminal, file, `-`, two `-`, neither under
/// `--yes`} -- for the two secrets of `vault set`. Oracle: the entry the
/// vault holds afterward, revealed; each refusal naming the flags, with
/// the vault as it was.
pub(super) fn a_secret_comes_from_the_terminal_a_named_file_or_standard_input_once() {
    let at = filled("sources");
    // The terminal: both typed (the person's run of `filled`), and the
    // passphrase typed for a secret from a file.
    std::fs::write(at.join("secret"), "from a file").expect("written");
    let (ok, said) = run(
        &at,
        &[
            "vault",
            "set",
            "gw.atomos.yaml",
            "typed-for",
            "--file",
            "secret",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // A file: the passphrase's one line, its line's end not part of it.
    std::fs::write(at.join("passphrase"), format!("{PHRASE}\n")).expect("written");
    let from_files = [
        "--yes",
        "vault",
        "set",
        "gw.atomos.yaml",
        "from-files",
        "--file",
        "secret",
        "--passphrase-file",
        "passphrase",
    ];
    let (ok, said) = piped(&at, &from_files, "");
    assert!(ok, "{said}");
    // `-`: standard input, to its end, for the one secret that names it.
    let (ok, said) = piped(
        &at,
        &[
            "--yes",
            "vault",
            "set",
            "gw.atomos.yaml",
            "from-input",
            "--file",
            "-",
            "--passphrase-file",
            "passphrase",
        ],
        "from standard input\n",
    );
    assert!(ok, "{said}");
    for (entry, held) in [
        ("typed-for", "from a file"),
        ("from-files", "from a file"),
        ("from-input", "from standard input\n"),
    ] {
        assert_eq!(revealed(&at, entry, PHRASE), (true, held.to_owned()));
    }
    each_source_not_named_is_refused(&at);
}

/// [`a_secret_comes_from_the_terminal_a_named_file_or_standard_input_once`]'s
/// refusals: two `-`, and a secret neither typed nor named, under `--yes`
/// or with no terminal, `test --vault`'s too, by the flag of what opens
/// the project's vault -- each with the vault in `at` as it was.
fn each_source_not_named_is_refused(at: &Path) {
    let vault = || std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    // Two `-`: refused before anything is read, naming both.
    let before = vault();
    let (ok, said) = piped(
        at,
        &[
            "--yes",
            "vault",
            "set",
            "gw.atomos.yaml",
            "twice",
            "--file",
            "-",
            "--passphrase-file",
            "-",
        ],
        &format!("{PHRASE}\nsecret\n"),
    );
    assert!(
        !ok && said.contains("--passphrase-file - and --file - both name standard input"),
        "{said}"
    );
    // Neither, under `--yes`: no terminal is asked, and the flag is named.
    let (ok, said) = piped(
        at,
        &[
            "--yes",
            "vault",
            "set",
            "gw.atomos.yaml",
            "unnamed",
            "--file",
            "secret",
        ],
        &format!("{PHRASE}\n"),
    );
    assert!(!ok && said.contains("--passphrase-file"), "{said}");
    // Nor a person's run with no terminal to type on.
    let (ok, said) = piped(
        at,
        &[
            "vault",
            "set",
            "gw.atomos.yaml",
            "untyped",
            "--file",
            "secret",
        ],
        &format!("{PHRASE}\n"),
    );
    assert!(!ok && said.contains("--passphrase-file"), "{said}");
    // A test's copy of the project's vault, under `--yes`, what opens it not
    // named: refused before anything is built, by the flag of the
    // administrator key, which opens a project's vault (realuse-r17-4). A
    // vault in a file of its own is refused by its own passphrase's flag,
    // `--vault-passphrase-file`, in `src/vault/tests.rs`
    // (`a_machine_s_vault_s_passphrase_is_asked_by_the_vault_it_opens`).
    let (ok, said) = piped(
        at,
        &["--yes", "test", "--vault", "atomos.project.vault"],
        "",
    );
    assert!(!ok && said.contains("--passphrase-file <PATH>"), "{said}");
    assert_eq!(vault(), before, "the vault as it was");
}

pub(super) fn a_generated_secret_is_letters_and_digits_nobody_typed() {
    let at = filled("generate");
    let (ok, said) = run(
        &at,
        &[
            "vault",
            "set",
            "gw.atomos.yaml",
            "db-password",
            "--generate",
            "--length",
            "40",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("Entry stored") && said.contains("40 letters and digits, never shown"),
        "{said}"
    );
    let (ok, shown) = revealed(&at, "db-password", PHRASE);
    assert!(ok);
    let shown = shown.trim_end();
    assert_eq!(shown.len(), 40);
    assert!(
        shown.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "{shown}"
    );
    assert!(!said.contains(shown), "never said");
    let (ok, said) = run(
        &at,
        &[
            "vault",
            "set",
            "gw.atomos.yaml",
            "short",
            "--generate",
            "--length",
            "8",
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("between 16 and 4096"), "{said}");
}
