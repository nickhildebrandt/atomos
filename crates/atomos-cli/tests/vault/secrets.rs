// SPDX-License-Identifier: Apache-2.0

//! Where a secret comes from, from the outside: typed on a terminal unseen,
//! read from the file its flag names or from standard input where that
//! says `-` -- once in a run -- and refused before anything is read, naming
//! its flag, where it can come from none of them. A module of its own
//! beside the vault's other cases so that neither file is longer than the
//! rule's bound (C-LENGTH-1).

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::common::vault::project_of_gw;
use super::common::{PHRASE, run, stored};
use super::{ADA, common, filled, revealed};

pub(super) fn an_empty_secret_is_refused_and_changes_nothing() {
    // Standard input that ends where the secret should be: an empty entry
    // would reach the machine as its secret, and fail there.
    let at = project_of_gw("empty-secret");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");

    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, ""),
    );
    assert!(!ok, "{said}");
    assert!(said.contains("not one"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

/// Partition of where a secret comes from, its one class without a source
/// (class P, CLI-026): no `--file`, no `--generate`, and nobody at a
/// terminal -- standard input is the test's, not one, and the passphrase
/// comes from its file -- refused before anything is read, naming the
/// secret's flag, the vault as it was.
pub(super) fn a_secret_from_nowhere_is_refused_naming_where_it_can_come_from() {
    let at = project_of_gw("no-source");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    std::fs::write(at.join("passphrase"), format!("{PHRASE}\n")).expect("written");

    let (ok, said) = piped(
        &at,
        &[
            "vault",
            "set",
            "gw.atomos.yaml",
            "pppoe-isp",
            "--passphrase-file",
            "passphrase",
        ],
        "a secret on a line\n",
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "the secret for \"pppoe-isp\" is typed on a terminal, and there is no terminal to \
             type it on: name its file with --file <PATH>"
        ),
        "{said}"
    );
    assert!(
        !said.contains("a secret on a line"),
        "what was piped in is not repeated: {said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

pub(super) fn a_secret_from_standard_input_at_a_terminal_is_refused_before_anything_is_asked() {
    // Oracle: the secret typed where it is asked for is never shown; a
    // terminal shows what is typed on it, and `--file -` reads it there as
    // any other input -- so it is refused, before the passphrase is read.
    use atomos_syscall::fs::{Mode, OFlags};

    let at = project_of_gw("input-terminal");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    std::fs::write(at.join("passphrase"), format!("{PHRASE}\n")).expect("written");
    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let typed_at = atomos_syscall::fs::open(
        terminal.path().as_path(),
        OFlags::RDWR | OFlags::NOCTTY,
        Mode::empty(),
    )
    .expect("its terminal side");
    let child = atomos_testkit::run::command(common::released::alone())
        .env(atomos_testkit::run::STATE_HOME, common::state())
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(&at))
        .current_dir(&*at)
        .args([
            "vault",
            "set",
            "gw.atomos.yaml",
            "pppoe-isp",
            "--file",
            "-",
            "--passphrase-file",
            "passphrase",
        ])
        .stdin(std::process::Stdio::from(typed_at))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    // A run that asked on the terminal waits there: refused as one that did
    // not end within the bound.
    let out = atomos_testkit::run::finished(child, Timeout::Start).expect("ended within its bound");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && said.contains(
                "--file - names standard input, which is the terminal and would show what is \
                 typed"
            )
            && !said.contains("the passphrase of your administrator key"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

/// What `controller`, a pseudo-terminal's controlling side, shows, added to
/// `shown` until `question` is in it -- what a person reads before they
/// type -- or, with none, until the terminal's other side is closed by
/// every process that had it: within the bound of a start.
fn shown_on(controller: &mut std::fs::File, question: Option<&str>, shown: &mut String) {
    use std::io::Read as _;

    use atomos_syscall::event::{PollFd, PollFlags, poll};

    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    let mut bytes = [0_u8; 1024];
    while !question.is_some_and(|question| shown.contains(question)) {
        let ready = atomos_testkit::polled::within(deadline, |left| {
            poll(&mut [PollFd::new(&*controller, PollFlags::IN)], Some(left))
        })
        .expect("polled");
        assert_eq!(ready, 1, "{question:?} not shown within the bound: {shown}");
        match controller.read(&mut bytes) {
            Ok(0) => break,
            Ok(read) => shown.push_str(&String::from_utf8_lossy(&bytes[..read])),
            // pts(4): the other side closed by all that had it.
            Err(error)
                if question.is_none()
                    && atomos_syscall_process::Errno::from_io_error(&error)
                        == Some(atomos_syscall_process::Errno::IO) =>
            {
                break;
            }
            Err(error) => panic!(
                "{question:?} not shown: {}: {shown}",
                atomos_error::said(&error)
            ),
        }
    }
}

pub(super) fn a_secret_typed_at_a_terminal_is_asked_unseen_after_the_passphrase_and_stored() {
    // Partition of where a secret comes from, its class typed (CLI-026):
    // no `--file`, no `--generate`, and a person at a terminal -- asked
    // there, after the passphrase that opens the vault, each once its
    // question shows. Oracle: the vault lists the entry, and what was
    // typed is not shown.
    use std::io::Write as _;

    use atomos_syscall::fs::{Mode, OFlags};

    let at = project_of_gw("typed");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let terminal = atomos_syscall::pseudo_terminal::open().expect("a pseudo-terminal");
    let side = || {
        atomos_syscall::fs::open(
            terminal.path().as_path(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .expect("its terminal side")
    };
    let child = atomos_testkit::run::command(common::released::alone())
        .env(atomos_testkit::run::STATE_HOME, common::state())
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(&at))
        .current_dir(&*at)
        .args(["vault", "set", "gw.atomos.yaml", "pppoe-isp"])
        .stdin(std::process::Stdio::from(side()))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::from(side()))
        .spawn()
        .expect("started");
    let mut controller = std::fs::File::from(terminal.controller);
    let mut shown = String::new();
    for (question, typed) in [
        ("the passphrase of your administrator key: ", PHRASE),
        ("the secret for \"pppoe-isp\": ", "hunter2"),
    ] {
        shown_on(&mut controller, Some(question), &mut shown);
        controller
            .write_all(format!("{typed}\n").as_bytes())
            .expect("typed");
    }
    shown_on(&mut controller, None, &mut shown);
    let out = atomos_testkit::run::finished(child, Timeout::Start).expect("ended within its bound");
    assert!(out.status.success(), "{shown}");
    assert!(
        !shown.contains("hunter2") && !shown.contains(PHRASE),
        "{shown}"
    );
    let (ok, said) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok && said.contains("pppoe-isp"), "{said}");
}

pub(super) fn a_name_the_vault_cannot_hold_is_refused_before_anything_is_asked() {
    // Nothing on standard input: had it asked for the passphrase first, the
    // refusal would have been about an empty passphrase.
    let at = project_of_gw("bad-name");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "set", "gw.atomos.yaml", "not a name"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("not a name"), "{said}");
    assert!(!said.contains("passphrase"), "{said}");
}

pub(super) fn a_passphrase_from_a_script_with_windows_line_endings_is_the_same_one() {
    // The carriage return is how the line ended, not part of the passphrase:
    // kept, the vault would open only for a script that ended its lines the
    // same way.
    let at = project_of_gw("crlf");
    let crlf = format!("{PHRASE}\r");
    let (ok, said) = run(&at, &ADA, &[&crlf, &crlf]);
    assert!(ok, "{said}");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "the same passphrase without it opens it: {said}");
}

/// `atomos <arguments>` in `at`, its standard input `input`, on no
/// terminal: whether it succeeded, and what it said.
fn piped(at: &Path, arguments: &[&str], input: &str) -> (bool, String) {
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
/// or with no terminal, `test --vault`'s too -- each with the vault in `at`
/// as it was.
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
    // A test's copy of a vault, under `--yes`, its passphrase not named:
    // refused before anything is built.
    let (ok, said) = piped(
        at,
        &["--yes", "test", "--vault", "atomos.project.vault"],
        "",
    );
    assert!(!ok && said.contains("--vault-passphrase-file"), "{said}");
    assert_eq!(vault(), before, "the vault as it was");
}
