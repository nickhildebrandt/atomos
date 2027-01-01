// SPDX-License-Identifier: Apache-2.0

//! The vault from the outside, as somebody actually uses it.
//!
//! Through the binary rather than through the library, because what is being
//! tested is the part with a person in front of it: what it asks for, what it
//! refuses, and what it leaves on the disk.
//!
//! Its network is one of its own (`atomos_testkit::network_namespace`,
//! CONTRIBUTING §5d rule 33), entered by `main` before any thread is made:
//! the resolvers a machine names, which a validation and a build ask, are
//! stand-ins of the target's own there (`common::RESOLVERS`), and nothing
//! past the loopback is reached. The oracle of what a machine's vault
//! holds, which a group of the mechanism stage names, is
//! `tests/vault_claims.rs`'s.

#[expect(
    dead_code,
    reason = "a frame's text read whole: no summary of this target's is asked for a path"
)]
mod common;

#[path = "vault/project.rs"]
mod project;
#[path = "vault/terminal.rs"]
mod terminal;

use std::path::Path;
use std::process::ExitCode;

use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::namespaces::Test;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::watched::Openings;

use common::vault::{PROJECT, project_of_gw};
use common::{PHRASE, Workspace, built_until_it_stops, run, stored};
use project::{pushed_on, with_a_tunnel, with_domain};
use terminal::shown_on;

/// `atomos admin init` of ada, the first administrator, in a machine's
/// project.
const ADA: [&str; 5] = [
    "admin",
    "init",
    "gw.atomos.yaml",
    "ada",
    "--mail=ada@example.org",
];

fn a_vault_is_made_filled_and_listed() {
    let at = project_of_gw("round-trip");

    // The first administrator, and the vault encrypted to their key.
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Administrator") && said.contains("encrypted to your key"),
        "{said}"
    );

    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "{said}");

    // No passphrase: the names are in the clear on purpose.
    let (ok, said) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    assert!(said.contains("pppoe-isp"), "{said}");

    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("it is there");
    assert!(written.starts_with("atomos project vault\n"), "{written}");
    assert!(
        !written.contains("hunter2"),
        "and the secret is not in it:\n{written}"
    );
}

fn a_vault_file_is_readable_by_nobody_else() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = project_of_gw("permissions");
    run(&at, &ADA, &[PHRASE, PHRASE]);

    let mode = std::fs::metadata(at.join("atomos.project.vault"))
        .expect("it is there")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "a file full of secrets");
}

fn two_passphrases_that_differ_make_no_vault() {
    let at = project_of_gw("mistyped");
    let (ok, said) = run(&at, &ADA, &[PHRASE, "something else"]);
    assert!(!ok, "{said}");
    assert!(said.contains("not the same"), "{said}");
    assert!(
        !at.join("atomos.project.vault").exists() && !common::administrator_key(&at).exists(),
        "and nothing was left behind"
    );
    // Nor a vault for a project that lists no administrator.
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[]);
    assert!(!ok && said.contains("lists no administrator"), "{said}");
}

fn a_second_vault_where_one_exists_is_refused() {
    // It would take every secret in the old one with no way back.
    let at = project_of_gw("twice");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("it is there");

    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yaml"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("already a vault"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("still there"),
        before,
        "and the one that was there is untouched"
    );
    // And one name is one administrator.
    let (ok, said) = run(&at, &ADA, &[PHRASE]);
    assert!(
        !ok && said.contains("lists an administrator called \"ada\" already"),
        "{said}"
    );
}

fn another_passphrase_does_not_open_it() {
    let at = project_of_gw("wrong-passphrase");
    run(&at, &ADA, &[PHRASE, PHRASE]);

    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        ("not the passphrase", "hunter2"),
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("this passphrase does not open the key"),
        "{said}"
    );
}

fn the_check_step_resolves_a_reference_against_the_vault() {
    let at = project_of_gw("resolution");
    // Its network is the settings', as its build is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let validate = [
        "validate",
        "gw.atomos.yaml",
        "--settings",
        settings.as_str(),
    ];

    // With no vault at all: a note, because a configuration is often read on a
    // machine that is not the one holding its secrets.
    let (ok, said) = run(&at, &validate, &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("no vault at ./atomos.project.vault"),
        "{said}"
    );
    assert!(said.contains(NO_OWNER_YET), "{said}");

    // With a vault that does not hold it: an error, with the line.
    run(&at, &ADA, &[PHRASE, PHRASE]);
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let (ok, said) = run(&at, &validate, &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("no entry called \"pppoe-isp\""), "{said}");
    assert!(
        said.contains("gw.atomos.yaml:5:17:"),
        "and where it is written: {said}"
    );

    // And with it: nothing to say beyond the count.
    stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    let (ok, said) = run(&at, &validate, &[]);
    assert!(ok, "{said}");
    // The one the person put in resolved; the one left, the key the build
    // makes for gw's receiver (decision 0098).
    assert!(
        said.contains("2 named; the build makes receiver_gw (for administrators)"),
        "{said}"
    );
}

/// What makes the vault of a project that lists no administrator yet, as
/// every command that lacks it says: the step that admits the first, which
/// makes the vault -- never `atomos vault init`, which refuses such a
/// project.
const NO_OWNER_YET: &str = "./atomos.project.yaml lists no administrator yet: `atomos admin init \
                            ./atomos.project.yaml <your name> --mail <address>` admits you as its \
                            first and makes the vault";

fn a_vault_that_is_not_there_is_named_with_what_makes_one() {
    // Before a passphrase is asked for, and with the command that answers
    // it: by each vault verb, and by `atomos validate`'s note.
    // Technique: partition -- a project that lists no administrator yet, as
    // an example is checked out, and one whose owner is admitted and whose
    // vault is not there, one not committed. Oracle: CONTRIBUTING §6, an
    // error names the next step exactly -- `atomos vault init` refuses a
    // project without an owner.
    let at = project_of_gw("absent");
    // Its network is the settings', as its build is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let said_by_each = |at: &Path, expected: &str| {
        for arguments in [
            &["vault", "set", "gw.atomos.yaml", "pppoe-isp"][..],
            &["vault", "delete", "gw.atomos.yaml", "pppoe-isp"][..],
            &["vault", "list", "gw.atomos.yaml"][..],
        ] {
            let (ok, said) = run(at, arguments, &[]);
            assert!(!ok, "{arguments:?}: {said}");
            assert!(said.contains(expected), "{arguments:?}: {said}");
            assert!(!said.contains("passphrase"), "asked for nothing: {said}");
        }
        let (ok, said) = run(
            at,
            &[
                "validate",
                "gw.atomos.yaml",
                "--settings",
                settings.as_str(),
            ],
            &[],
        );
        assert!(ok, "{said}");
        assert!(
            said.contains(&format!(
                "note[no-vault-to-check-against]: the secrets' names would be checked against a \
                 vault without a passphrase; {expected}"
            )),
            "{said}"
        );
    };
    said_by_each(&at, NO_OWNER_YET);
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    std::fs::remove_file(at.join("atomos.project.vault")).expect("the vault taken away");
    said_by_each(&at, "`atomos vault init ./atomos.project.yaml` makes one");
}

fn an_empty_passphrase_makes_no_key() {
    // A script with nothing on its standard input, or Enter pressed twice.
    let at = project_of_gw("empty");
    let (ok, said) = run(&at, &ADA, &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("empty passphrase"), "{said}");
    assert!(!at.join("atomos.project.vault").exists());
    assert!(!common::administrator_key(&at).exists());
}

fn a_vault_for_a_configuration_that_is_not_there_is_refused() {
    let at = project_of_gw("typo");
    let (ok, said) = run(&at, &["vault", "init", "gw.atomos.yml"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("no configuration at gw.atomos.yml"), "{said}");
    assert!(!at.join("atomos.project.vault").exists());
}

fn an_entry_that_is_not_there_says_where_to_look() {
    let at = project_of_gw("unknown-entry");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "delete", "gw.atomos.yaml", "nothing"],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("atomos vault list ./atomos.project.yaml"),
        "{said}"
    );
}

fn a_file_left_where_the_vault_is_written_is_neither_reused_nor_followed() {
    // Somebody else -- a repository's commit, another user -- can leave a
    // file beside the vault under a name of the form the writer gives what
    // it writes before it is moved into place. Reused, it would keep its own
    // mode; a link there would take the secrets to wherever it points. None
    // is the writer's, which seals every name it gives under the user's own
    // key: each is left as it is -- a link never followed -- and the vault is
    // written under a name of its own that nobody foresees.
    use std::os::unix::fs::PermissionsExt as _;

    let at = project_of_gw("leftover");
    run(&at, &ADA, &[PHRASE, PHRASE]);

    let readable = at.join(".atomos-edit.999999-0.staged.atomos.project.vault");
    std::fs::write(&readable, "left over").expect("written");
    std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o644)).expect("set");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "{said}");
    assert_eq!(
        std::fs::read_to_string(&readable).expect("left as it was"),
        "left over",
        "a file the writer did not write is never reused or taken away"
    );
    let mode = std::fs::metadata(at.join("atomos.project.vault"))
        .expect("the vault")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the vault is the owner's alone");

    let elsewhere = at.join("elsewhere");
    std::fs::write(&elsewhere, "not the vault").expect("written");
    std::fs::remove_file(&readable).expect("removed");
    std::os::unix::fs::symlink(&elsewhere, &readable).expect("a link");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "wlan-office"],
        (PHRASE, "hunter3"),
    );
    assert!(ok, "{said}");
    assert_eq!(
        std::fs::read_to_string(&elsewhere).expect("still there"),
        "not the vault",
        "the link was not followed"
    );
    assert!(
        std::fs::symlink_metadata(&readable)
            .expect("still there")
            .file_type()
            .is_symlink(),
        "the link is left as a link"
    );

    // A link in the vault's own place is refused, never written through,
    // and the vault it points to stays as it was.
    let vault = at.join("atomos.project.vault");
    let elsewhere = at.join("moved.vault");
    moved(
        Name::path(&vault),
        Name::path(&elsewhere),
        Existing::Refused,
    )
    .expect("moved");
    std::os::unix::fs::symlink(&elsewhere, &vault).expect("a link");
    let before = std::fs::read(&elsewhere).expect("the vault");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "wlan-guest"],
        (PHRASE, "hunter4"),
    );
    assert!(!ok && said.contains("is a symbolic link"), "{said}");
    assert_eq!(std::fs::read(&elsewhere).expect("the vault"), before);
}

fn an_empty_secret_is_refused_and_changes_nothing() {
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
/// terminal -- standard input is the test's, not one -- refused before the
/// passphrase is asked, naming the three sources, the vault as it was.
fn a_secret_from_nowhere_is_refused_naming_where_it_can_come_from() {
    let at = project_of_gw("no-source");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");

    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        &[PHRASE, "a secret on a line"],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "nobody is there to type the secret for \"pppoe-isp\": name where it comes from -- \
             --file <FILE>, --file - for standard input, or --generate"
        ),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

fn a_secret_from_standard_input_at_a_terminal_is_refused_before_anything_is_asked() {
    // Oracle: the secret typed where it is asked for is never shown; a
    // terminal shows what is typed on it, and `--file -` reads it there as
    // any other input -- so it is refused, before the passphrase is asked.
    use atomos_syscall::fs::{Mode, OFlags};

    let at = project_of_gw("input-terminal");
    run(&at, &ADA, &[PHRASE, PHRASE]);
    let before = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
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
        .args(["vault", "set", "gw.atomos.yaml", "pppoe-isp", "--file", "-"])
        .stdin(std::process::Stdio::from(typed_at))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    // A run that asked on the terminal waits there: ended at the bound.
    let ended = atomos_testkit::run::ended(&child, Timeout::Start).expect("waited");
    let out = child.wait_with_output().expect("its end");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        ended
            && !out.status.success()
            && said.contains("which is a terminal here and would show it as it is typed")
            && !said.contains("passphrase"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

fn a_secret_typed_at_a_terminal_is_asked_unseen_after_the_passphrase_and_stored() {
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
    let ended = atomos_testkit::run::ended(&child, Timeout::Start).expect("waited");
    let out = child.wait_with_output().expect("its end");
    assert!(ended && out.status.success(), "{shown}");
    assert!(
        !shown.contains("hunter2") && !shown.contains(PHRASE),
        "{shown}"
    );
    let (ok, said) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok && said.contains("pppoe-isp"), "{said}");
}

fn a_name_the_vault_cannot_hold_is_refused_before_anything_is_asked() {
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

fn a_passphrase_from_a_script_with_windows_line_endings_is_the_same_one() {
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

fn an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault() {
    // The machine opens the vault the image carries (Q-115): built without
    // one, it would stop at its first boot, asking for a passphrase nothing
    // opens. Refused before anything is fetched, saying how to make one --
    // of a project that admits nobody, as an example is checked out, the
    // step that admits its first administrator and makes the vault, which
    // `atomos vault init` would refuse to make there.
    // Technique: partition, the project's class without an owner.
    let at = project_of_gw("carried");
    // Of a project that admits nobody, which pushes it no version: its
    // fixture's `updates`, written for the administrator its tests admit,
    // taken out.
    let vaulted: String = include_str!("../data/machines/vaulted/vaulted.atomos.yaml")
        .lines()
        .filter(|line| !line.starts_with("updates:"))
        .flat_map(|line| [line, "\n"])
        .collect();
    let said = vaulted_built_without_its_vault(&at, &vaulted, &[]);
    assert!(
        said.contains(&format!(
            "{NO_OWNER_YET}, and `atomos vault set` puts the entries in"
        )),
        "{said}"
    );
}

fn an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault_and_its_owner_is_told_to_make_it()
 {
    // The same refusal, of a project whose owner is admitted and whose vault
    // is not there -- one not committed: the step that makes it for them.
    // Technique: partition, the project's class with an owner.
    let at = project_of_gw("owned");
    let vaulted = include_str!("../data/machines/vaulted/vaulted.atomos.yaml");
    let admitted = [
        "admin",
        "init",
        "vaulted.atomos.yaml",
        "ada",
        "--mail=ada@example.org",
    ];
    let said = vaulted_built_without_its_vault(&at, vaulted, &admitted);
    assert!(
        said.contains(
            "`atomos vault init ./atomos.project.yaml` makes one, and `atomos vault set` puts \
             the entries in"
        ),
        "{said}"
    );
}

/// The vaulted fixture's project in `at`, its machine's file `vaulted`;
/// where `admitted` is an `atomos admin init`, its first administrator
/// admitted by it, with the choices written that apply from the admission
/// on, and the vault the admission made taken away again: what `atomos
/// build` of its machine said, which is a refusal, before anybody was asked
/// anything or anything was fetched.
fn vaulted_built_without_its_vault(at: &Path, vaulted: &str, admitted: &[&str]) -> String {
    std::fs::write(at.join("vaulted.atomos.yaml"), vaulted).expect("a configuration");
    std::fs::write(
        at.join("atomos.project.yaml"),
        include_str!("../data/machines/vaulted/atomos.project.yaml"),
    )
    .expect("its project");
    if !admitted.is_empty() {
        let (ok, said) = run(at, admitted, &[PHRASE, PHRASE]);
        assert!(ok, "{said}");
        atomos_config::recommended::write(at).expect("its choices written");
        lost_with_its_copies(at);
    }
    let programs = common::stand_ins_but(at, &[]);
    let (ok, said) = run(
        at,
        &[
            "--yes",
            "build",
            "vaulted.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("there is no vault to make it from at ./atomos.project.vault"),
        "{said}"
    );
    assert!(!said.contains("passphrase:"), "nobody was asked: {said}");
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
    said
}

fn an_image_that_keeps_its_domain_is_not_built_without_the_program_that_keeps_it() {
    // The program comes with the vault, as the keyring does; one that is not
    // there is named, with the directory it was looked for in and how it is
    // built, before anything is fetched.
    let at = project_of_gw("dyndns");
    with_domain(&at);
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    \
         role: consumer\n    address: dhcp\n    \
         socket: pci-0000:00:10.0\n    tagged: false\nvault:\n  unlock: passphrase\n\
         dyndns:\n  rfc2136: ns1.example.net\n  \
         key_name: office-update.example.net\n  key: vault:tsig\n",
    )
    .expect("a configuration");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "tsig"],
        (PHRASE, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="),
    );
    assert!(ok, "{said}");
    let programs = common::stand_ins_but(&at, &["atomos-dyndns"]);
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        common::says_whole(
            &said,
            &format!(
                "atomos-dyndns is not in {programs}, where this atomos takes its programs from \
                 (--programs, or beside it): a working copy builds it with `cargo xtask \
                 build programs`, and target/release/atomos-dyndns belongs into {programs}"
            )
        ),
        "{said}"
    );
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
}

/// The project in `at` with every held finding its machines raise
/// acknowledged (decision 0154): its one administrator (decision 0097), a
/// receiver the internet reaches, what a machine without a pool keeps in
/// memory -- a test of the vault on a bench that boots nothing.
fn as_its_bench(at: &Path) {
    common::administrator::held_acknowledged(
        at,
        "a test of the vault, on a bench that boots nothing",
    );
}

/// The project's `gw` given a domain and the tunnel it serves, and its vault
/// made: a machine whose clock is certified by the internal CA (Q-263) and
/// whose access has a server key (Q-132 3a), neither of them made yet.
fn gw_with_a_tunnel(name: &str) -> Workspace {
    let at = project_of_gw(name);
    with_domain(&at);
    with_a_tunnel(&at);
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    role: consumer\n    address: dhcp\n  \
         - network: vpn\n    role: provider\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\n\
         vault:\n  unlock: passphrase\n",
    )
    .expect("a configuration");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    as_its_bench(&at);
    // The sensor's preshared key, which its side made and the project's
    // vault keeps (decision 0066): no key of the build's is made for it.
    let (ok, said) = run(
        &at,
        &[
            "vpn",
            "add",
            "sensor-hall",
            "--network",
            "vpn",
            "--key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "--preshared-key",
            "-",
        ],
        &[PHRASE, "cHJlc2hhcmVkIGtleSBvZiB0aGUgdmF1bHRlZCBsYWI="],
    );
    assert!(ok && said.contains("nothing shown"), "{said}");
    at
}

fn a_build_makes_the_root_and_the_server_key_the_vault_lacks_once() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = gw_with_a_tunnel("made-by-the-build");
    // Its way out is the settings', as its build is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let validate = [
        "validate",
        "gw.atomos.yaml",
        "--settings",
        settings.as_str(),
    ];
    // Not made yet is no mistake of the configuration's: said, as what the
    // build makes, and why each is wanted.
    let (ok, said) = run(&at, &validate, &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("the build makes ca_issuing_gw (for networks.role), receiver_gw (for")
            && said.contains("wireguard_vpn (for wireguard.network)"),
        "{said}"
    );

    // The build makes both before it reads anything of them, and says where.
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(
        said.contains(
            "Make ca_root, ca_issuing_gw, wireguard_vpn, receiver_gw in ./atomos.project.vault"
        ),
        "{said}"
    );
    // The root a compartment of its own, the machine's intermediate an entry
    // its vault carries (Q-485).
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(
        ok && listed.contains("signing/ca_root")
            && listed.contains("ca_issuing_gw")
            && listed.contains("wireguard_vpn"),
        "{listed}"
    );
    // Beside the keys their public parts alone: the root's certificate,
    // readable, for the devices that are to trust it, and the server's public
    // half, for its peers -- no private half on the disk.
    let kept = at.join("atomos.project.keys");
    let root = std::fs::read_to_string(kept.join("ca-root.crt")).expect("the root");
    assert!(root.starts_with("-----BEGIN CERTIFICATE-----\n"), "{root}");
    let mode = std::fs::metadata(kept.join("ca-root.crt"))
        .expect("the root")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
    let public = std::fs::read_to_string(kept.join("wireguard-vpn.pub")).expect("the public half");
    assert_eq!(
        public.trim_end().len(),
        44,
        "a key as wg writes one: {public}"
    );
    let mut files: Vec<String> = std::fs::read_dir(&kept)
        .expect("the keys")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    // And the lock the vault was written under, which no other build held,
    // and the vaults written here, as they were sealed: the first
    // administrator's, and the build's.
    assert_eq!(
        files,
        [
            "atomos.project.vault.1",
            "atomos.project.vault.2",
            "ca-issuing-gw.crt",
            "ca-root.crt",
            "receiver-gw.pem",
            "vault.lock",
            "wireguard-vpn.pub"
        ]
    );
    assert_eq!(
        std::fs::read(kept.join("atomos.project.vault.1")).expect("the newest"),
        std::fs::read(at.join("atomos.project.vault")).expect("the vault"),
        "the newest is the vault as the build wrote it"
    );
    let (ok, validated) = run(&at, &validate, &[]);
    assert!(ok && validated.contains("all in the vault"), "{validated}");
    assert!(!validated.contains("ca-root-ending"), "{validated}");
    a_root_near_its_end_is_said(&at, &validate, &kept, &root);

    // Once: the second build finds them, and makes nothing.
    let again = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(!again.contains("Make ca_root"), "{again}");
    assert_eq!(
        std::fs::read_to_string(kept.join("ca-root.crt")).expect("still there"),
        root
    );
    assert_eq!(
        std::fs::read_to_string(kept.join("wireguard-vpn.pub")).expect("still there"),
        public
    );
}

/// The project's CA root near its end, said by `validate` and by a build:
/// its certificate in `kept` an old root's meanwhile, and `root` put back.
fn a_root_near_its_end_is_said(at: &Path, validate: &[&str], kept: &Path, root: &str) {
    // A root within two months of its end is said, from its certificate
    // beside the keys and without a passphrase (Q-485: "the CLI warns well
    // before expiry"); a root made thirty days short of its lifetime ago.
    let lifetime = atomos_cryptography::policy::INTERNAL_CERTIFICATES.root_days - 30;
    let old = atomos_pki::authority::Root::made(
        "office",
        "office.example.com",
        std::time::SystemTime::now()
            - std::time::Duration::from_secs(u64::try_from(lifetime * 86_400).expect("positive")),
    )
    .expect("an old root");
    std::fs::write(
        kept.join("ca-root.crt"),
        old.certificate().expect("its certificate"),
    )
    .expect("written");
    let (ok, validated) = run(at, validate, &[]);
    assert!(
        ok && validated.contains("ca-root-ending")
            && validated.contains("the project's CA root ends on")
            && validated.contains("`atomos key rotate ca-root` makes another"),
        "{validated}"
    );
    // A build says it too, as it reads the configuration: in a copy of the
    // project, so that what it goes on to do leaves this one as it was.
    let copy = tempfile::tempdir().expect("a directory of the test's own");
    common::copied(at, copy.path());
    let built = built_until_it_stops(copy.path(), "gw.atomos.yaml");
    assert!(
        built.contains("ca-root-ending") && built.contains("the project's CA root ends on"),
        "{built}"
    );
    std::fs::write(kept.join("ca-root.crt"), root).expect("put back");
}

/// Verifies: REQ-VAULT-359 (realuse-r21-1, the coordinator's ruling of
/// 2026-12-31): a project's folder put back never loses what a build wrote into
/// its vault. Technique: state transition, realuse-r21's story 7 whole -- the
/// first build, the folder put back as `git checkout -- .` puts it back, the
/// next build, the restore, the build again. Oracle: the round's account (the
/// build made the CA's root and the machine's compartment; the next one
/// refused with no way back but a rotation), and the same root -- its
/// certificate and its key -- and the same machine's passphrase and vault
/// after the restore.
fn a_folder_put_back_after_a_build_is_said_and_restored_with_the_same_authority() {
    // A gateway whose clock the internal CA certifies and whose vault opens
    // at boot, on a socket of its own, so that its first build makes the
    // CA's root and the machine's compartment, as the round's did.
    let at = gw_with_a_tunnel("put-back");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    \
         role: consumer\n    address: dhcp\n  - network: vpn\n    role: provider\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
    )
    .expect("gw, on a socket of its own");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let vault = at.join("atomos.project.vault");
    let before = std::fs::read(&vault).expect("the vault before the build");
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(
        said.contains("Make ca_root") && said.contains("atomos-init is not in"),
        "{said}"
    );
    // The root's key is the vault's compartment `signing/ca_root`, which
    // no command reveals: the vault restored byte for byte below holds it.
    let root = std::fs::read(at.join("atomos.project.keys/ca-root.crt")).expect("the root");
    let (ok, passphrase) = revealed(&at, "machines/gw/passphrase", PHRASE);
    assert!(ok, "{passphrase}");
    let (ok, its_vault) = revealed(&at, "machines/gw/vault", PHRASE);
    assert!(ok, "{its_vault}");
    let built = std::fs::read(&vault).expect("the vault the build wrote");

    // The folder put back: the vault as it was before the build, the keys
    // directory, out of the folder's history, as the build left it.
    std::fs::write(&vault, &before).expect("put back");
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(
        said.contains("the build stops before it writes anything: ./atomos.project.vault")
            && said.contains("`atomos vault restore -p ./atomos.project.yaml`")
            && said.contains("`--dry-run` says what comes back")
            && !said.contains("atomos key rotate"),
        "{said}"
    );
    assert_eq!(std::fs::read(&vault).expect("the vault"), before);

    // Rehearsed: what comes back said, nothing asked, nothing written.
    let (ok, rehearsed) = run(&at, &["vault", "restore", "--dry-run"], &[]);
    assert!(
        ok && rehearsed.contains("Vault would be restored")
            && rehearsed.contains("ca_root")
            && rehearsed.contains("machines/gw"),
        "{rehearsed}"
    );
    assert_eq!(std::fs::read(&vault).expect("the vault"), before);

    // Restored: the vault the build wrote, byte for byte.
    let (ok, restored) = run(&at, &["vault", "restore"], &[PHRASE]);
    assert!(ok && restored.contains("Vault restored"), "{restored}");
    assert_eq!(std::fs::read(&vault).expect("the vault"), built);

    // The build goes on, with the same authority -- the CA's root, its
    // certificate and its key -- and the same machine's passphrase and
    // vault: nothing made anew.
    let again = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(
        again.contains("atomos-init is not in") && !again.contains("Make "),
        "{again}"
    );
    assert_eq!(
        std::fs::read(at.join("atomos.project.keys/ca-root.crt")).expect("the root"),
        root
    );
    assert_eq!(
        revealed(&at, "machines/gw/passphrase", PHRASE),
        (true, passphrase)
    );
    assert_eq!(
        revealed(&at, "machines/gw/vault", PHRASE),
        (true, its_vault)
    );
    let (ok, restored) = run(&at, &["vault", "restore", "--dry-run"], &[]);
    assert!(ok && restored.contains("Nothing to restore"), "{restored}");
}

fn a_project_s_test_and_build_make_the_root_before_they_build_any_machine() {
    // A desk with no vault of its own, first of the project's machines, and
    // the router whose clock is certified by the root, which the desk
    // trusts: the root is made before either is built, so that neither is
    // built without it (M3.5).
    let at = project_of_gw("project-build");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: desk\n    instances: one\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(at.join("desk.atomos.yaml"), "networks:\n  - network: lan\n").expect("a desk");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n  - network: lan\n    role: provider\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
    )
    .expect("a router");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    as_its_bench(&at);
    let programs = common::stand_ins_but(&at, &["atomos-init"]);
    let arguments = |command| {
        [
            "--yes",
            command,
            "--programs",
            programs.as_str(),
            "--cache",
            "cache",
        ]
    };
    // A test of the project makes it before it builds the first machine.
    let (ok, said) = run(&at, &arguments("test"), &[PHRASE]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("Make ca_root, ca_issuing_gw, receiver_gw in ./atomos.project.vault")
            && said.contains("Derived for the project"),
        "{said}"
    );
    let root = std::fs::read_to_string(at.join("atomos.project.keys/ca-root.crt"))
        .unwrap_or_else(|why| panic!("the root: {why}\n{said}"));
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(ok && listed.contains("signing/ca_root"), "{listed}");

    // A build of the project finds it, and makes nothing. The desk's build,
    // the first, stops at its unbound network, the router's never begins,
    // and the desk's makes nothing, having no vault: the root there is the
    // one made before either.
    let (ok, said) = run(&at, &arguments("build"), &[PHRASE]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("the network lan is bound to no socket")
            && said.contains("--> ./desk.atomos.yaml:2:14"),
        "{said}"
    );
    assert!(!said.contains("Make ca_root"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.keys/ca-root.crt")).expect("the root"),
        root
    );
}

fn a_public_part_whose_entry_the_vault_lacks_stops_the_build_rather_than_being_made_over() {
    let at = gw_with_a_tunnel("orphaned");
    let kept = at.join("atomos.project.keys");
    std::fs::create_dir_all(&kept).expect("the keys");
    std::fs::write(
        kept.join("wireguard-vpn.pub"),
        "AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=\n",
    )
    .expect("an old public half");
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(
        said.contains("holds no wireguard_vpn")
            && said.contains("`atomos key rotate wireguard --of vpn`"),
        "{said}"
    );
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(
        ok && !listed.contains("ca_root"),
        "nothing was made: {listed}"
    );
}

fn a_build_that_cannot_write_the_vault_names_what_it_was_to_keep() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = gw_with_a_tunnel("unwritable");
    let programs = common::stand_ins_but(&at, &[]);
    let sealed = std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    std::fs::set_permissions(&*at, std::fs::Permissions::from_mode(0o500)).expect("read-only");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[PHRASE],
    );
    std::fs::set_permissions(&*at, std::fs::Permissions::from_mode(0o700)).expect("writable again");
    assert!(!ok, "{said}");
    // The vault, its copies and the keys' public halves are one write of
    // several files: refused as a whole, before any of them is put in
    // place; what could not be written is that write's journal, beside the
    // vault, `.atomos-edit.<the write's id>.journal.partial`.
    let after = said
        .split_once(
            "making ca_root, ca_issuing_gw, wireguard_vpn, receiver_gw in \
             ./atomos.project.vault: keeping ca_root, ca_issuing_gw, wireguard_vpn, receiver_gw \
             in ./atomos.project.vault: ",
        )
        .map_or_else(|| panic!("{said}"), |(_, after)| after);
    let (file, _) = after
        .split_once(" could not be written, and nothing was changed")
        .unwrap_or_else(|| panic!("{said}"));
    let id = file
        .strip_prefix("./.atomos-edit.")
        .and_then(|named| named.strip_suffix(".journal.partial"))
        .unwrap_or_else(|| panic!("the write's journal: {file}"));
    assert!(!id.is_empty() && !id.contains(['/', '.', ' ']), "{said}");
    assert_eq!(
        std::fs::read(at.join("atomos.project.vault")).expect("the vault"),
        sealed,
        "{said}"
    );
}

fn rotation_makes_a_derived_key_anew_and_says_what_is_to_be_built_again() {
    let at = gw_with_a_tunnel("rotated");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "token"],
        (PHRASE, "typed by a person"),
    );
    assert!(ok, "{said}");

    // By the network it is of: the server key, and its public half beside
    // the keys -- the gateway to build again.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "wireguard", "--of", "vpn"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("Rotated")
            && said.contains("wireguard_vpn")
            && said.contains("Build again")
            && said.contains("Machines    gw"),
        "{said}"
    );
    let kept = at.join("atomos.project.keys");
    let first = std::fs::read_to_string(kept.join("wireguard-vpn.pub")).expect("the public half");
    // By its entry, the project named by a machine's file: another key in
    // its place.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "key",
            "rotate",
            "wireguard",
            "--project",
            "gw.atomos.yaml",
            "--of",
            "wireguard_vpn",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let second = std::fs::read_to_string(kept.join("wireguard-vpn.pub")).expect("the new half");
    assert_ne!(first, second);
    assert!(
        said.contains("atomos.project.keys/wireguard-vpn.pub"),
        "{said}"
    );

    // The root, likewise: the project's one, which needs no name -- and
    // with it what it issued.
    let (ok, said) = run(&at, &["--yes", "key", "rotate", "ca-root"], &[PHRASE]);
    assert!(
        ok && said.contains("the project's CA root")
            && said.contains("the intermediate gw issues its servers' certificates from"),
        "{said}"
    );
    let root = std::fs::read_to_string(kept.join("ca-root.crt")).expect("the root");
    let (ok, said) = run(&at, &["--yes", "key", "rotate", "ca-root"], &[PHRASE]);
    assert!(ok, "{said}");
    assert_ne!(
        std::fs::read_to_string(kept.join("ca-root.crt")).expect("the new root"),
        root
    );
    assert!(!kept.join("ca-root.crt.partial").exists());

    // What a person put in is no key the project derives: refused before
    // anything is asked, naming the keys of the kind it does derive.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "wireguard", "--of", "token"],
        &[],
    );
    assert!(
        !ok && said.contains(
            "atomos.project.yaml derives no wireguard key of \"token\": it derives one of vpn"
        ),
        "{said}"
    );
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(ok && listed.contains("token"), "{listed}");
}

fn the_root_made_anew_makes_each_machine_s_telemetry_certificate_anew_under_it() {
    let at = gw_with_a_tunnel("telemetry-rotated");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    std::fs::write(
        at.join("atomos.project.yaml"),
        project.replacen(
            "domain: office.example.com\n",
            "domain: office.example.com\ntelemetry:\n  to: https://telemetry.office.example.com\n",
            1,
        ),
    )
    .expect("a project that ships its journals");
    atomos_config::recommended::write(&at).expect("its choices written");
    let kept = at.join("atomos.project.keys");
    // Not issued before the root that issues it is there.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "ca-root", "--of", "telemetry_gw"],
        &[PHRASE],
    );
    assert!(
        !ok && said
            .contains("the project's vault keeps no signing/ca_root, the CA root that issues it"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "key", "rotate", "ca-root"], &[PHRASE]);
    assert!(ok, "{said}");
    // Rotated by its entry: the machine's certificate alone.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "ca-root", "--of", "telemetry_gw"],
        &[PHRASE],
    );
    assert!(ok && said.contains("telemetry_gw"), "{said}");
    let certificate =
        std::fs::read_to_string(kept.join("telemetry-gw.crt")).expect("the machine's chain");
    let root = std::fs::read_to_string(kept.join("ca-root.crt")).expect("the root");
    // The root made anew: the certificate with it, after it, under it.
    let (ok, said) = run(&at, &["--yes", "key", "rotate", "ca-root"], &[PHRASE]);
    assert!(
        ok && said.contains("ca_root, ca_issuing_gw, telemetry_gw")
            && said.contains("Machines    gw"),
        "{said}"
    );
    assert_ne!(
        std::fs::read_to_string(kept.join("ca-root.crt")).expect("the new root"),
        root
    );
    let renewed = std::fs::read_to_string(kept.join("telemetry-gw.crt")).expect("the new chain");
    assert_ne!(renewed, certificate);
}

fn a_backup_s_keys_are_made_anew_by_their_entries_with_their_public_halves() {
    // Q-454: the hub pulls with a key of its own, and each endpoint answers
    // with one; atomos makes each, and makes it anew as a tunnel's, its
    // public half beside the project for the other end.
    let at = Workspace::new("vault-backup-keys");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: keeper\n    \
         instances: one\n  - name: files\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("keeper.atomos.yaml"),
        "networks:\n  - network: lab\n    address: 10.9.0.2\nvault:\n  unlock: \
         passphrase\npools:\n  - name: backups\n    disks: 2\n    holds: [backups]\n",
    )
    .expect("the hub");
    std::fs::write(
        at.join("files.atomos.yaml"),
        "networks:\n  - network: lab\n    address: 10.9.0.20\nvault:\n  unlock: \
         passphrase\npools:\n  - name: data\n    disks: 2\n    encrypted: true\n    \
         datasets:\n      - name: srv\n        path: /srv\n",
    )
    .expect("a machine it pulls");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    let public = at.join("atomos.project.keys/backup-pull-keeper.pub");
    let mut halves = Vec::new();
    for _ in 0..2 {
        let (ok, said) = run(
            &at,
            &[
                "--yes",
                "key",
                "rotate",
                "backup",
                "--of",
                "backup_pull_keeper",
            ],
            &[PHRASE],
        );
        assert!(ok, "{said}");
        let half = std::fs::read_to_string(&public).expect("the public half, for the endpoint");
        assert!(half.starts_with("ssh-ed25519 "), "{half}");
        halves.push(half);
    }
    assert_ne!(halves[0], halves[1], "made anew");
    // Every one of the backup's keys is the project's to make, and named
    // where another is asked for.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "backup", "--of", "token"],
        &[],
    );
    assert!(
        !ok && said.contains("derives no backup key of \"token\"")
            && said.contains("backup_host_files")
            && said.contains("backup_host_keeper")
            && said.contains("backup_restore_files"),
        "{said}"
    );
}

fn a_project_that_derives_nothing_has_nothing_to_rotate() {
    let at = project_of_gw("nothing-derived");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    pushed_on(&at, "gw", "wan");
    // gw with a vault, an administrator admitted: its receiver's key is the
    // one thing the project derives (decision 0098) -- no root, and no
    // receiver's key of another machine.
    let (ok, said) = run(&at, &["--yes", "key", "rotate", "ca-root"], &[]);
    assert!(
        !ok && said.contains(
            "atomos.project.yaml derives no key of the kind ca-root: no machine of it needs one"
        ),
        "{said}"
    );
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "receiver", "--of", "nosuch"],
        &[],
    );
    assert!(
        !ok && said.contains(
            "atomos.project.yaml derives no receiver key of \"nosuch\": it derives one of gw"
        ),
        "{said}"
    );
    // gw with none: nothing gives a receiver a key, and none is derived.
    std::fs::write(at.join("gw.atomos.yaml"), "# gw, with no vault\n").expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    let (ok, said) = run(&at, &["--yes", "key", "rotate", "receiver"], &[]);
    assert!(
        !ok && said.contains("derives no key of the kind receiver: no machine of it needs one"),
        "{said}"
    );
}

fn an_entry_the_project_file_names_and_nobody_put_in_is_said_of_the_project_file() {
    // A secret a person types -- the shop's WLAN passphrase, written in the
    // project -- is none the build makes: its absence is an error, said where
    // it is written, with the verb that puts it in.
    let at = project_of_gw("project-entry");
    // Berlin's zone is kept by five countries: where a radio is, the site
    // says which.
    std::fs::write(
        at.join("atomos.project.yaml"),
        PROJECT
            .replacen(
                "machines:\n",
                "  - name: shop\n    internet: none\n    wifi:\n      ssid: Shop Floor\n      \
                 passphrase: vault:shop-wifi\nmachines:\n",
                1,
            )
            .replacen(
                "timezone: Europe/Berlin\n",
                "timezone: Europe/Berlin\n    country: DE\n",
                1,
            ),
    )
    .expect("a project with a WLAN");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    socket: 3c:22:fb:5a:10:00\n    tagged: false\n  - network: shop\n    \
         socket: 3c:22:fb:5a:10:01\nhardware: [wifi]\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine on it");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(
        !ok && said.contains("./atomos.project.yaml:")
            && said.contains(
                "networks.wifi.passphrase: the vault holds no entry called \"shop-wifi\""
            )
            && said.contains("`atomos vault set ./gw.atomos.yaml shop-wifi`"),
        "{said}"
    );

    // Put in eleven characters, one short of SAE's floor: a build holds it
    // to the floor where it brings the machine's vault up to date -- the
    // secret never said, the field named on the project's line -- and keeps
    // no compartment of the machine.
    let (ok, said) = stored(&at, &["vault", "set", "shop-wifi"], (PHRASE, "eleven char"));
    assert!(ok, "{said}");
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(
        said.contains("\"shop-wifi\", which atomos.project.yaml: networks.wifi.passphrase:14:19")
            && said.contains("shorter than the 12 characters")
            && !said.contains("eleven char"),
        "{said}"
    );
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(ok && !listed.contains("machines/gw"), "{listed}");
}

fn a_project_s_vault_is_the_project_s_whichever_of_its_files_is_named() {
    // One vault for every machine: beside the project's file, named by its
    // directory, by a machine's file or by nothing at all.
    let at = project_of_gw("project");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: \
         Europe/Berlin
machines:
  - name: gw
    instances: one
",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "packages: [vim]
",
    )
    .expect("a machine");
    let (ok, said) = run(
        &at,
        &["admin", "init", ".", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert!(at.join("atomos.project.vault").is_file(), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "vault",
            "set",
            "gw.atomos.yaml",
            "token",
            "--generate",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, listed) = run(&at, &["vault", "list", "."], &[]);
    assert!(ok && listed.contains("token"), "{listed}");
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(ok && listed.contains("token"), "{listed}");
    assert!(!at.join("gw.atomos.vault").exists());
}

/// The project's vault in `at` lost, and with it every copy this computer
/// kept of it beside the keys -- the vault gone for good, which `atomos
/// vault init` makes anew -- each taken by its name.
fn lost_with_its_copies(at: &Path) {
    std::fs::remove_file(at.join("atomos.project.vault")).expect("the vault taken away");
    for kept in 1..=3 {
        let copy = at.join(format!("atomos.project.keys/atomos.project.vault.{kept}"));
        if copy.exists() {
            std::fs::remove_file(copy).expect("its copy taken away");
        }
    }
}

/// A vault with the configuration's one entry in it, `pppoe-isp`.
fn filled(name: &str) -> Workspace {
    let at = project_of_gw(name);
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "{said}");
    at
}

/// `text`, a project's file, with the keys of `name`'s seed and their
/// proof taken out of `name`'s entry: an entry listed by its key alone.
fn unseeded(text: &str, name: &str) -> String {
    let mut entry = "";
    let mut in_proof = false;
    let mut kept = String::new();
    for line in text.split_inclusive('\n') {
        if let Some(listed) = line.trim_end().strip_prefix("  - name: ") {
            entry = listed;
        }
        let field = line.trim_start();
        in_proof = (in_proof && line.starts_with("      ")) || field.starts_with("proof: ");
        let seeded = ["signing: ", "recipient: ", "login: "]
            .iter()
            .any(|key| field.starts_with(key));
        if entry == name && (seeded || in_proof) {
            continue;
        }
        kept.push_str(line);
    }
    kept
}

/// The fingerprint of the administrator key at `key`, as its `.pub` says it.
fn fingerprint_of(key: &Path) -> String {
    let mut public = key.as_os_str().to_owned();
    public.push(".pub");
    let line = std::fs::read_to_string(public).expect("the public key");
    atomos_vault::administrator::PublicKey::read(&line)
        .expect("a key")
        .fingerprint()
}

/// What `vault show --reveal` prints of `entry`, opened with `phrase`.
fn revealed(at: &Path, entry: &str, phrase: &str) -> (bool, String) {
    let output = common::atomos()
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(at))
        .args(["vault", "show", "gw.atomos.yaml", entry, "--reveal"])
        .current_dir(at)
        .stdin(format!("{phrase}\n"))
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

fn a_secret_is_shown_only_when_it_is_asked_for_by_name() {
    // Q-224: printed with --reveal, as it was put in and nothing added -- what
    // a script takes from it is the secret; refused without, before anything
    // is asked.
    let at = filled("show");
    let (ok, said) = run(&at, &["vault", "show", "gw.atomos.yaml", "pppoe-isp"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("--reveal"), "{said}");
    assert_eq!(
        revealed(&at, "pppoe-isp", PHRASE),
        (true, "hunter2".to_owned())
    );
    let (ok, _) = revealed(&at, "nothing_here", PHRASE);
    assert!(!ok);
    let (ok, _) = revealed(&at, "pppoe-isp", "not the passphrase at all");
    assert!(!ok);
}

fn a_machine_s_compartment_is_listed_by_its_name_alone_and_shown_by_entry() {
    // Q-489: what atomos keeps of a machine's -- its vault and the
    // passphrase it opens with -- is in the machine's compartment of the
    // project's vault. `list` names the compartment and nothing it holds,
    // with no passphrase; `show` reveals an entry of it by the compartment's
    // name before the entry's; a name before the last `/` that is no
    // compartment's is refused before anything is asked. The compartment
    // made as every one is: by a build of the machine, which keeps its vault
    // there -- a build that stops at its init, which is not there.
    let at = filled("compartment");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    \
         pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("gw, on a socket of its own");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("atomos-init is not in"), "{said}");

    let (ok, listed) = run(&at, &["vault", "list", "gw.atomos.yaml"], &[]);
    assert!(ok, "{listed}");
    assert!(
        listed.contains("Compartments") && listed.contains("machines/gw"),
        "{listed}"
    );
    // The machine's own passphrase, which the build made: 32 random bytes,
    // in lowercase hexadecimal, opening the vault the compartment keeps.
    let (ok, own) = revealed(&at, "machines/gw/passphrase", PHRASE);
    assert!(ok, "{own}");
    assert!(
        own.len() == 64
            && own
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "{own}"
    );
    let (ok, vault) = revealed(&at, "machines/gw/vault", PHRASE);
    assert!(ok, "{vault}");
    atomos_vault::Vault::open(
        &vault,
        &atomos_secret::SecretBox::new(Box::from(own.as_str())),
    )
    .expect("the machine's vault opens with its own passphrase");
    assert!(
        !listed.contains("passphrase") && !listed.contains(&own),
        "what a compartment holds is not listed: {listed}"
    );
    let (ok, _) = revealed(&at, "machines/gw/missing", PHRASE);
    assert!(!ok, "no such entry of the compartment");
    let (ok, said) = run(
        &at,
        &[
            "vault",
            "show",
            "gw.atomos.yaml",
            "keys/gw/passphrase",
            "--reveal",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("\"keys/gw/passphrase\" names no entry of a compartment")
            && !said.contains("passphrase of your administrator key:"),
        "{said}"
    );
}

fn a_secret_from_a_file_is_kept_as_it_is_and_one_that_is_no_text_shown_as_base64() {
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
        &[],
    );
    assert!(!ok && said.contains("nowhere"), "{said}");
}

fn a_generated_secret_is_letters_and_digits_nobody_typed() {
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

/// Verifies: REQ-BUILD-696. Technique: partition over the vault's
/// commands that read the project's file -- a vault made, an entry renamed.
/// Oracle: §14b (the fix round's finding 4): the project's command ran
/// once in each run.
fn a_vault_made_and_an_entry_renamed_read_the_project_once() {
    let at = project_of_gw("once");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    lost_with_its_copies(&at);
    common::counting_variable(&at, "stamp");
    let ada = fingerprint_of(&common::administrator_key(&at));
    let (ok, said) = run(
        &at,
        &["vault", "init", "gw.atomos.yaml", "--fingerprint", &ada],
        &[],
    );
    assert!(ok, "{said}");
    assert_eq!(common::runs_of(&at, "stamp"), 1, "vault init: {said}");
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "{said}");
    let before = common::runs_of(&at, "stamp");
    let (ok, said) = run(
        &at,
        &["vault", "rename", "gw.atomos.yaml", "pppoe-isp", "isp"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert_eq!(
        common::runs_of(&at, "stamp") - before,
        1,
        "vault rename: {said}"
    );
}

fn an_entry_renamed_keeps_its_secret_and_its_references_are_named() {
    let at = filled("rename");
    let (ok, said) = run(
        &at,
        &["vault", "rename", "gw.atomos.yaml", "pppoe-isp", "isp"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // The machine's file still says the old name, on its fifth line.
    assert!(
        said.contains("vault:pppoe-isp on line 5 of ./gw.atomos.yaml"),
        "{said}"
    );
    assert_eq!(revealed(&at, "isp", PHRASE), (true, "hunter2".to_owned()));
    assert!(!revealed(&at, "pppoe-isp", PHRASE).0);
    // A name taken already, and one that is not there: refused before
    // anything is asked.
    let (ok, said) = run(
        &at,
        &["vault", "set", "gw.atomos.yaml", "other", "--generate"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    for (from, to, said_it) in [
        ("isp", "other", "already"),
        ("nothing", "isp2", "no entry called"),
        ("isp", "ca_issuing_gw", "the CA's issuing intermediates"),
    ] {
        let (ok, said) = run(&at, &["vault", "rename", "gw.atomos.yaml", from, to], &[]);
        assert!(!ok && said.contains(said_it), "{from} {to}: {said}");
    }
}

fn an_administrator_admitted_opens_every_entry_and_one_removed_nothing_new() {
    let at = filled("admitted");
    let anna = at.join("anna/id_atomos");
    let as_anna = |arguments: &[&str], typed: &[&str]| common::run_as(&at, &anna, arguments, typed);

    // Anna asks, and is no administrator until Ada admits her.
    let (ok, said) = as_anna(
        &["admin", "init", "anna", "--mail", "anna@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok && said.contains("atomos admin add anna"), "{said}");
    let (ok, said) = as_anna(&["vault", "verify"], &[PHRASE]);
    assert!(!ok && said.contains("not encrypted to the key"), "{said}");
    let (ok, said) = as_anna(
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("is no administrator's"), "{said}");

    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Administrator admitted"), "{said}");
    let (ok, said) = as_anna(&["vault", "show", "pppoe-isp", "--reveal"], &[PHRASE]);
    assert!(ok && said.contains("hunter2"), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("admits \"anna\" already"), "{said}");

    // One admitted by a key given, and one nobody listed.
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk",
            "--fingerprint=SHA256:08lqAB+AvvpQgj1Y+zzYkfiN9L8mrn/GOW6d5mvArj8",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["admin", "add", "nobody", "--right", "full"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("lists nobody called \"nobody\""),
        "{said}"
    );

    // Ada removes Anna: the vault encrypted anew, and every entry said.
    let kept = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Administrator removed") && said.contains("atomos vault set pppoe-isp"),
        "{said}"
    );
    let (ok, said) = as_anna(&["vault", "verify"], &[PHRASE]);
    assert!(!ok && said.contains("not encrypted to the key"), "{said}");
    assert_ne!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        kept
    );
    assert!(
        revealed(&at, "pppoe-isp", PHRASE).0,
        "Ada's key opens it still"
    );
    let (ok, said) = run(&at, &["admin", "remove", "ada"], &[PHRASE]);
    assert!(!ok && said.contains("another owner removes you"), "{said}");
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(
        !ok && said.contains("lists nobody called \"anna\""),
        "{said}"
    );
}

fn the_first_administrator_removed_leaves_the_remover_first() {
    let at = filled("founder");
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = common::run_as(&at, &anna, &["admin", "remove", "ada"], &[PHRASE]);
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        !project.contains("name: ada") && project.contains("by: anna"),
        "{project}"
    );
    let (ok, said) = common::run_as(&at, &anna, &["vault", "verify"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "verify"], &[PHRASE]);
    assert!(!ok && said.contains("not encrypted to the key"), "{said}");
}

fn a_vault_is_checked_entry_by_entry_and_a_key_made_only_under_a_strong_passphrase() {
    let at = filled("verify");
    let (ok, said) = run(&at, &["vault", "verify", "gw.atomos.yaml"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(said.contains("1, each opened"), "{said}");
    let (ok, said) = run(
        &at,
        &["vault", "verify", "gw.atomos.yaml"],
        &["not the one either"],
    );
    assert!(!ok, "{said}");
    // Q-223: whoever comes by the key's file can try passphrases against it.
    let weak = project_of_gw("weak");
    let (ok, said) = run(&weak, &ADA, &["abc123", "abc123"]);
    assert!(!ok && said.contains("too weak"), "{said}");
}

fn a_vault_verb_takes_the_project_in_the_working_directory_where_none_is_named() {
    // The entry alone, in the project's directory.
    let at = filled("found");
    let (ok, said) = run(&at, &["vault", "set", "token", "--generate"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "list"], &[]);
    assert!(ok && said.contains("token"), "{said}");
    let (ok, said) = run(&at, &["vault", "rename", "token", "api-token"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(revealed(&at, "api-token", PHRASE).0);
}

fn an_entry_no_machine_of_the_project_refers_to_is_said() {
    // Every entry has a reason: one no machine refers to is a secret kept
    // for nothing, said by name -- and a machine's own passphrase, which its
    // build keeps there, is not one of them.
    let at = project_of_gw("unused");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    pppoe:\n      \
         username: ISP-user\n      password: vault:isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    for entry in ["isp", "stale"] {
        let (ok, said) = stored(&at, &["--yes", "vault", "set", entry], (PHRASE, "a secret"));
        assert!(ok, "{said}");
    }
    // Its one machine's network is the settings', as its build is given
    // them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let (ok, said) = run(
        &at,
        &["validate", ".", "--settings", settings.as_str()],
        &[],
    );
    assert!(ok, "{said}");
    let warned: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("warning[vault-entry-unused]"))
        .collect();
    assert_eq!(warned.len(), 1, "{said}");
    assert!(
        warned[0].contains("holds stale that") && !warned[0].contains("isp"),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-712. Technique: partition. Oracle: specification.
///
/// An entry no machine read refers to, beside a machine whose file is
/// refused (R89-5, the brief onemachinefacts item 4): a reference only a
/// refused file may make is said with its refusal, never as an entry no
/// machine refers to, and never silently dropped.
fn an_entry_a_refused_file_may_refer_to_is_said_with_its_refusal() {
    let at = project_of_gw("unread");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n  - name: \
         desk\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    pppoe:\n      \
         username: ISP-user\n      password: vault:isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    std::fs::write(at.join("desk.atomos.yaml"), "").expect("a machine");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    for entry in ["isp", "stale"] {
        let (ok, said) = stored(&at, &["--yes", "vault", "set", entry], (PHRASE, "a secret"));
        assert!(ok, "{said}");
    }
    // The desk's file is refused as it is read: what it refers to is not
    // known.
    let desk = std::fs::read_to_string(at.join("desk.atomos.yaml")).expect("the desk");
    std::fs::write(at.join("desk.atomos.yaml"), format!("{desk}colour: blue\n")).expect("refused");
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let (ok, said) = run(
        &at,
        &[
            "validate",
            "gw.atomos.yaml",
            "--settings",
            settings.as_str(),
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(!said.contains("warning[vault-entry-unused]"), "{said}");
    let warned: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("warning[another-machine-refused]"))
        .collect();
    assert_eq!(warned.len(), 3, "{said}");
    assert!(warned[0].contains("the file of desk is refused"), "{said}");
    assert!(
        warned[1].contains("the file of desk beyond what it tells"),
        "{said}"
    );
    assert!(
        warned[2].contains("holds stale, which no machine read refers to")
            && !warned[2].contains("isp"),
        "{said}"
    );
}

/// `atomos validate` of each end of the link of
/// [`a_link_s_two_keys_are_made_into_the_project_s_vault_one_for_each_end`]
/// in `at`, as each is built: alone, its two networks the settings'
/// (Q-119) -- a project's build takes no machine's settings. Whether both
/// were valid, and what both said.
fn each_end_validated(at: &Path) -> (bool, String) {
    [
        ("gw-berlin", ["lan-ber", "uplink-ber"]),
        ("gw-hamburg", ["lan-ham", "uplink-ham"]),
    ]
    .iter()
    .map(|(end, networks)| {
        let settings = common::fixtures::settings_binding_slots(at, end, networks);
        let file = format!("{end}.atomos.yaml");
        run(
            at,
            &["validate", file.as_str(), "--settings", settings.as_str()],
            &[],
        )
    })
    .fold((true, String::new()), |(every, all), (ok, said)| {
        (every && ok, all + &said)
    })
}

fn a_link_s_two_keys_are_made_into_the_project_s_vault_one_for_each_end() {
    // Q-274: each end's private half in the project's vault, under the link's
    // name and the end's, and its public half beside the project, where the
    // other end's build reads it -- both made by the build of either end.
    let at = project_of_gw("project-link");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: \
         lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: lan-ham\n    range: \
         192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    instances: one\n  - \
         name: gw-hamburg\n    instances: one\nlinks:\n  - name: ber-ham\n    between: \
         [gw-berlin, gw-hamburg]\n",
    )
    .expect("a project");
    for (machine, lan, uplink, address) in [
        ("gw-berlin", "lan-ber", "uplink-ber", "dhcp"),
        (
            "gw-hamburg",
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!(
                "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
                 consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\nvault:\n  unlock: passphrase\n"
            ),
        )
        .expect("a machine");
    }
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    as_its_bench(&at);
    // Before the keys are made, each end names its own, which the build makes.
    let (ok, said) = each_end_validated(&at);
    assert!(
        ok && said.contains("the build makes ca_issuing_gw-berlin (for networks.role)")
            && said.contains("wireguard_ber-ham_gw-berlin"),
        "{said}"
    );
    // The build of one end makes both ends' keys -- the other end's public
    // half is what its tunnel is configured with -- and the root both ends'
    // clocks are certified from (Q-263).
    let said = built_until_it_stops(&at, "gw-berlin.atomos.yaml");
    assert!(
        said.contains(
            "Make ca_root, ca_issuing_gw-berlin, wireguard_ber-ham_gw-berlin, \
             wireguard_ber-ham_gw-hamburg, receiver_gw-berlin in ./atomos.project.vault"
        ),
        "{said}"
    );
    let mut halves = Vec::new();
    for end in ["gw-berlin", "gw-hamburg"] {
        let public = std::fs::read_to_string(
            at.join(format!("atomos.project.keys/wireguard-ber-ham-{end}.pub")),
        )
        .expect("the public half");
        assert_eq!(public.trim_end().len(), 44, "{end}: {public}");
        halves.push(public);
    }
    // The other end's build finds them, and makes its own issuing
    // intermediate, under the root the first made (Q-485), and its own
    // receiver's key (decision 0098) alone.
    let said = built_until_it_stops(&at, "gw-hamburg.atomos.yaml");
    assert!(
        said.contains("Make ca_issuing_gw-hamburg, receiver_gw-hamburg in ./atomos.project.vault"),
        "{said}"
    );
    let (ok, listed) = run(&at, &["vault", "list"], &[]);
    assert!(
        ok && listed.contains("wireguard_ber-ham_gw-berlin")
            && listed.contains("wireguard_ber-ham_gw-hamburg"),
        "{listed}"
    );
    let (ok, said) = each_end_validated(&at);
    assert!(ok && said.contains("all in the vault"), "{said}");
    // Rotated by the link's name: both ends' keys anew, and both ends to be
    // built again.
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "wireguard", "--of", "ber-ham"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("gw-berlin's key of the link ber-ham")
            && said.contains("gw-hamburg's key of the link ber-ham")
            && said.contains("gw-berlin, gw-hamburg"),
        "{said}"
    );
    for (end, before) in ["gw-berlin", "gw-hamburg"].iter().zip(&halves) {
        let now = std::fs::read_to_string(
            at.join(format!("atomos.project.keys/wireguard-ber-ham-{end}.pub")),
        )
        .expect("the public half");
        assert_ne!(&now, before, "{end}");
    }
    receivers_chosen_by_name(&at);
}

/// In `at`, whose two gateways each have a receiver's key and share the
/// link ber-ham: which of several keys of a kind is rotated is named by
/// `--of`, and a name the project derives none of is refused naming what
/// it derives -- each before the passphrase is asked.
fn receivers_chosen_by_name(at: &Path) {
    let (ok, said) = run(at, &["--yes", "key", "rotate", "receiver"], &[PHRASE]);
    assert!(
        !ok && said.contains("derives 2 receiver keys -- of gw-berlin, gw-hamburg -- so --of"),
        "{said}"
    );
    let (ok, said) = run(
        at,
        &["--yes", "key", "rotate", "wireguard", "--of", "nosuch"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("derives no wireguard key of \"nosuch\": it derives one of ber-ham"),
        "{said}"
    );
    // Named, the one end's receiver's key alone, and that end alone to be
    // built again.
    let (ok, said) = run(
        at,
        &["--yes", "key", "rotate", "receiver", "--of", "gw-hamburg"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("receiver_gw-hamburg")
            && !said.contains("receiver_gw-berlin")
            && common::says_whole(&said, "Machines gw-hamburg"),
        "{said}"
    );
}

fn a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault() {
    // The access is the network's, declared in the project; its end is the
    // network's provider, whose server key the build makes into the
    // project's vault and whose public half it writes beside it.
    let at = project_of_gw("project-tunnel");
    std::fs::remove_file(at.join("gw.atomos.yaml")).expect("no single file here");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: vpn\n    \
         range: 10.99.0.0/24\n    vpn:\n      peers:\n        - name: sensor-hall\n          \
         tunnel: split\n          address: 10.99.0.2\n          key: \
         AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=\nmachines:\n  - name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: vpn\n    role: provider\n  - network: uplink\n    role: consumer\n    \
         address: dhcp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    as_its_bench(&at);
    // Its way out is the settings', as its build is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["uplink"]);
    // Before its key is made, the router names a secret the build makes --
    // and the root its clock's NTS is served with (Q-263) -- and the
    // sensor's preshared key, which no build makes: refused, naming the
    // command that keeps it (decision 0066).
    let (ok, said) = run(
        &at,
        &["validate", ".", "--settings", settings.as_str()],
        &[],
    );
    assert!(
        !ok && said.contains("wireguard_preshared_vpn_sensor-hall")
            && said.contains("atomos vpn add sensor-hall --network vpn"),
        "{said}"
    );
    // Kept as the device's side is given it, and the access's server key
    // made with it, which the device's configuration names.
    let (ok, said) = run(
        &at,
        &[
            "vpn",
            "add",
            "sensor-hall",
            "--network",
            "vpn",
            "--key",
            "AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=",
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Make wireguard_vpn") && said.contains("PresharedKey = "),
        "{said}"
    );
    assert!(at.join("atomos.project.keys/wireguard-vpn.pub").is_file());
    let (ok, said) = run(
        &at,
        &["validate", ".", "--settings", settings.as_str()],
        &[],
    );
    assert!(
        ok && said.contains("ca_issuing_gw (for networks.role)"),
        "{said}"
    );
    let said = built_until_it_stops(&at, "gw.atomos.yaml");
    assert!(said.contains("Make ca_root, ca_issuing_gw"), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "validate",
            ".",
            "--expectations",
            "--settings",
            settings.as_str(),
        ],
        &[],
    );
    assert!(ok, "{said}");
    // The tunnel's key, the sensor's preshared key, the CA's root, and the
    // receiver's key (decision 0098).
    assert!(said.contains("4 named, all in the vault"), "{said}");
    assert!(said.contains("vault:holds/wireguard_vpn"), "{said}");
    assert!(
        said.contains("vault:holds/wireguard_preshared_vpn_sensor-hall"),
        "{said}"
    );
    assert!(
        said.contains("networks.vpn.peers.address:16") && said.contains("networks.name:10"),
        "{said}"
    );
    assert!(!said.contains("vault-entry-unused"), "{said}");
    a_second_device_is_let_in_and_taken_out_again(&at);
}

/// A second device of the project of [`a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault`]
/// at `at`, let in from the command line with what it sends through the
/// tunnel -- refused full, which the router routes nowhere, before anything
/// is asked; rehearsed and let in split -- and taken out again: the
/// project's file as the sensor alone left it.
fn a_second_device_is_let_in_and_taken_out_again(at: &Path) {
    let project = at.join("atomos.project.yaml");
    let before = std::fs::read_to_string(&project).expect("the project");
    let phone = [
        "vpn",
        "add",
        "phone",
        "--network",
        "vpn",
        "--address",
        "10.99.0.3",
        "--key",
        "BAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiM=",
        "--tunnel",
    ];
    let (ok, said) = run(at, &[&phone[..], &["full"][..]].concat(), &[]);
    assert!(
        !ok && said.contains("nothing routes it from \"vpn\" to uplink"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&project).expect("the project"),
        before
    );
    let (ok, said) = run(at, &[&phone[..], &["split", "--dry-run"][..]].concat(), &[]);
    assert!(
        ok && said.contains("Device not let in: a dry run"),
        "{said}"
    );
    let (ok, said) = run(at, &[&phone[..], &["split"][..]].concat(), &[PHRASE]);
    assert!(
        ok && said.contains("Device written into the project"),
        "{said}"
    );
    let written = std::fs::read_to_string(&project).expect("the project");
    assert!(
        written.contains("phone") && written.contains("10.99.0.3"),
        "{written}"
    );
    let (ok, said) = run(
        at,
        &["vpn", "remove", "phone", "--network", "vpn"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Device removed") && said.contains("wireguard_preshared_vpn_phone"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&project).expect("the project"),
        before
    );
}

/// The passphrase [`under_a_passphrase`] seals its vault under.
const BEFORE_0057: &str = "the passphrase of a vault sealed before decision 0057";

/// Bert's key, given with `--key` where a list is changed behind the vault's back.
const BERT: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk";

/// A vault sealed under [`BEFORE_0057`], as a project's vault was before
/// decision 0057, at the floor's cost: its entries `pppoe-isp` and
/// `wlan_office`.
fn under_a_passphrase() -> String {
    use atomos_secret::{Buffer, SecretBox};
    let mut vault = atomos_vault::Vault::create(
        &SecretBox::new(Box::from(BEFORE_0057)),
        atomos_cryptography::password::Cost::FLOOR,
    )
    .expect("a vault");
    for (name, secret) in [
        ("pppoe-isp", "hunter2"),
        ("wlan_office", "the wireless passphrase"),
    ] {
        vault
            .put(name, &Buffer::from(secret.as_bytes()))
            .expect("put");
    }
    vault.written().expect("written")
}

fn a_vault_of_another_form_beside_a_project_is_refused_and_never_taken() {
    // A machine's form, sealed under a passphrase -- as a project's vault
    // was before decision 0057 -- is no project's vault: every verb that
    // reads it says what it is, decision 0082 and what to do, and no first
    // administrator takes it over.
    // Beside a project with an administrator, whose key opens every
    // project's vault: refused by every verb, with or without the key.
    let at = filled("another-form-admitted");
    let written = under_a_passphrase();
    std::fs::write(at.join("atomos.project.vault"), &written).expect("the vault");
    for (args, answers) in [
        (&["vault", "list"][..], &[][..]),
        (
            &["vault", "show", "pppoe-isp", "--reveal"][..],
            &[PHRASE][..],
        ),
    ] {
        let (ok, said) = run(&at, args, answers);
        assert!(
            !ok && said.contains("sealed under a passphrase")
                && said.contains("decision 0082")
                && said.contains("move it away")
                && said.contains("`atomos vault init`")
                && !said.contains("not a vault that can be read"),
            "{args:?}: {said}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        written
    );
    // Beside a project that admits nobody yet: no first administrator takes
    // it over.
    let at = project_of_gw("another-form");
    std::fs::write(at.join("atomos.project.vault"), &written).expect("the vault");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(
        !ok && said.contains("sealed under a passphrase") && said.contains("decision 0082"),
        "{said}"
    );
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("admits no administrator") && said.contains("move it away"),
        "{said}"
    );
    assert!(
        !std::fs::read_to_string(at.join("atomos.project.yaml"))
            .expect("the project")
            .contains("administrators:"),
        "the list as it was"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        written
    );
}

fn an_admission_that_would_lose_its_admitter_is_refused_and_one_removed_is_admitted_again() {
    let at = filled("orphaned");
    let anna = at.join("anna/id_atomos");
    let bert = at.join("bert/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    common::asks(&at, &bert, "bert", PHRASE);
    let (ok, said) = common::run_as(
        &at,
        &anna,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&bert),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");

    // Bert cannot remove the one who admitted him: his admission would be
    // nobody's.
    let (ok, said) = common::run_as(&at, &bert, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(!ok && said.contains("admitted you"), "{said}");
    // Ada can, and admits Bert again herself.
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(!project.contains("by: anna"), "{project}");
    let (ok, said) = common::run_as(&at, &bert, &["vault", "verify"], &[PHRASE]);
    assert!(ok, "{said}");

    // One listed already is admitted by name, never by a key given again.
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk",
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("lists \"bert\" already"), "{said}");
}

fn a_vault_encrypted_to_keys_nobody_lists_is_not_taken_by_a_new_first_administrator() {
    let at = filled("unlisted");
    std::fs::write(at.join("atomos.project.yaml"), PROJECT).expect("the list taken out");
    let eve = at.join("eve/id_atomos");
    let (ok, said) = common::run_as(
        &at,
        &eve,
        &["admin", "init", "eve", "--mail", "eve@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(!ok && said.contains("admits no administrator"), "{said}");
    assert!(!eve.exists(), "and nothing was made");
}

fn a_vault_made_for_the_listed_administrators_holds_what_is_put_in_and_taken_out() {
    let at = project_of_gw("made-for-the-list");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    atomos_config::recommended::write(&at).expect("its choices written");
    std::fs::remove_file(at.join("atomos.project.vault")).expect("the vault taken away");
    let (ok, said) = run(&at, &["vault", "init"], &[]);
    assert!(
        !ok && said.contains("--fingerprint"),
        "nobody vouched: {said}"
    );
    // Where this computer keeps the vault it wrote last, none is made over
    // it: the restore is named, and the command that keeps that there is
    // none, to start anew.
    let ada = fingerprint_of(&common::administrator_key(&at));
    let (ok, said) = run(&at, &["vault", "init", "--fingerprint", &ada], &[]);
    assert!(
        !ok && said.contains("`atomos vault restore -p atomos.project.yaml`")
            && said.contains(
                "where it was taken away to start anew, `atomos vault accept -p \
                 atomos.project.yaml` keeps that there is none"
            ),
        "{said}"
    );
    let (ok, said) = run(&at, &["vault", "accept", "--dry-run"], &[]);
    assert!(
        ok && said.contains("Vault would be accepted") && said.contains("that there is none"),
        "{said}"
    );
    let (ok, said) = run(&at, &["vault", "accept"], &[]);
    assert!(ok && said.contains("Vault accepted"), "{said}");
    let (ok, said) = run(&at, &["vault", "init", "--fingerprint", &ada], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains("Vault created") && said.contains("ada"),
        "{said}"
    );
    let (ok, said) = stored(&at, &["vault", "set", "token"], (PHRASE, "a secret"));
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "delete", "token"], &[PHRASE]);
    assert!(ok && said.contains("Entry deleted"), "{said}");

    // Without the key: said where it was looked for, and what makes one.
    let (ok, said) = common::run_as(
        &at,
        &at.join("nobody/id_atomos"),
        &["vault", "verify"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("there is no administrator key at"),
        "{said}"
    );

    // The last administrator removed leaves a vault with nothing to rotate.
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(ok && said.contains("the vault holds no entry"), "{said}");
}

/// Verifies: REQ-VAULT-287. Technique: scenario. Oracle: specification.
/// A secret deleted while another is set -- as `atomos vault delete` runs
/// while a build makes another machine's passphrase -- each command under
/// the vault's one lock, which the test holds until the kernel says both
/// have opened its file to ask for it, the second started once the first
/// has (the kernel tells two openings in a row unread as one). Whichever
/// takes it first, the second reads what the first wrote: the vault's names
/// are the set one alone.
fn two_commands_that_write_the_vault_at_once_each_keep_what_the_other_wrote() {
    let at = filled("two-writers");
    let lock = at.join("atomos.project.keys/vault.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .expect("the vault's lock");
    let held = Locked::exclusive(file).expect("held by the test");
    let mut openings = Openings::of(&lock);
    let (asked, removed, set) = std::thread::scope(|both| {
        let removing = both.spawn(|| {
            run(
                &at,
                &["vault", "delete", "gw.atomos.yaml", "pppoe-isp"],
                &[PHRASE],
            )
        });
        let first = openings.reached(1, Timeout::Start.duration());
        let setting = both.spawn(|| {
            stored(
                &at,
                &["vault", "set", "gw.atomos.yaml", "other"],
                (PHRASE, "a secret"),
            )
        });
        let asked = first && openings.reached(2, Timeout::Start.duration());
        drop(held);
        (
            asked,
            removing.join().expect("the removal ended"),
            setting.join().expect("the setting ended"),
        )
    });
    assert!(asked, "each command asks for the vault's lock");
    assert!(removed.0, "{}", removed.1);
    assert!(set.0, "{}", set.1);
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let sealed = atomos_vault::project::read(&written).expect("a project's vault");
    assert_eq!(sealed.names().collect::<Vec<_>>(), ["other"]);
}

fn a_key_swapped_into_a_pending_entry_is_refused_and_the_one_vouched_for_admitted() {
    let at = filled("swapped-key");
    let anna = at.join("anna/id_atomos");
    let eve = at.join("eve/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let asked = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");

    // Nobody there to ask, with or without --yes, and no fingerprint.
    let (ok, said) = run(&at, &["admin", "add", "anna", "--right", "full"], &[PHRASE]);
    assert!(!ok && said.contains("--fingerprint"), "{said}");
    let (ok, said) = run(
        &at,
        &["--yes", "admin", "add", "anna", "--right", "full"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("--fingerprint"), "{said}");

    // Eve's key put into Anna's entry: the keys of Anna's seed are vouched
    // for by Anna's key, which the entry no longer names (decision 0452).
    common::asks(&at, &eve, "eve", PHRASE);
    let eve_s = std::fs::read_to_string(eve.with_extension("pub")).expect("eve's key");
    let anna_s = std::fs::read_to_string(anna.with_extension("pub")).expect("anna's key");
    let swapped = asked.replace(anna_s.trim(), eve_s.trim());
    std::fs::write(at.join("atomos.project.yaml"), &swapped).expect("the key swapped");
    let add = [
        "admin",
        "add",
        "anna",
        "--right=full",
        "--fingerprint",
        &fingerprint_of(&anna),
    ];
    let (ok, said) = run(&at, &add, &[PHRASE]);
    assert!(!ok && said.contains("administrators.proof"), "{said}");
    // And with the keys of her seed taken out, an entry by its key alone:
    // Anna's fingerprint does not match.
    std::fs::write(at.join("atomos.project.yaml"), unseeded(&swapped, "anna"))
        .expect("the key swapped, the seed's keys gone");
    let (ok, said) = run(&at, &add, &[PHRASE]);
    assert!(!ok && said.contains("none of those given"), "{said}");
    let (ok, said) = common::run_as(&at, &eve, &["vault", "verify"], &[PHRASE]);
    assert!(!ok && said.contains("not encrypted to the key"), "{said}");

    // The entry as Anna made it, and her fingerprint: admitted.
    std::fs::write(at.join("atomos.project.yaml"), &asked).expect("put back");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
            "--fingerprint",
            "SHA256:x",
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("SHA256:x was given, and is nobody's"),
        "{said}"
    );
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint_of(&anna),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
}

fn a_list_changed_behind_the_vault_s_back_is_refused_naming_the_difference() {
    let at = filled("swapped-list");
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let anna_s = fingerprint_of(&anna);
    let without_anna = std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &anna_s,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");

    // The vault put back as it was before her: the file admits her, and the
    // vault neither keeps her nor is encrypted to her.
    let with_anna = std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    std::fs::write(at.join("atomos.project.vault"), &without_anna).expect("put back");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            BERT,
            "--fingerprint=SHA256:08lqAB+AvvpQgj1Y+zzYkfiN9L8mrn/GOW6d5mvArj8",
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains(&format!(
            "{anna_s}, whom the project's file admits and the vault does not"
        )),
        "{said}"
    );
    std::fs::write(at.join("atomos.project.vault"), &with_anna).expect("as it is");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            BERT,
            "--fingerprint=SHA256:08lqAB+AvvpQgj1Y+zzYkfiN9L8mrn/GOW6d5mvArj8",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");

    // Anna's entry taken out of the file, the vault still encrypted to her.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let (from, to) = (
        project.find("  - name: anna").expect("her entry"),
        project.find("  - name: bert").expect("his entry"),
    );
    let changed = format!("{}{}", &project[..from], &project[to..]);
    std::fs::write(at.join("atomos.project.yaml"), &changed).expect("the list changed");
    let elsewhere = project_of_gw("swapped-list-eve");
    let eve = elsewhere.join("eve/id_atomos");
    let (ok, said) = common::run_as(
        &elsewhere,
        &eve,
        &["admin", "init", "eve", "--mail", "eve@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let eve_s = std::fs::read_to_string(eve.with_extension("pub")).expect("eve's key");
    for arguments in [
        &[
            "admin",
            "add",
            "eve",
            "--right=full",
            "--mail=eve@example.org",
            "--key",
            eve_s.trim(),
            &format!("--fingerprint={}", fingerprint_of(&eve)),
        ][..],
        &["admin", "remove", "bert"][..],
    ] {
        let (ok, said) = run(&at, arguments, &[PHRASE]);
        assert!(
            !ok && said.contains(&format!(
                "{anna_s}, whom the vault admits and the project's file does not"
            )),
            "{arguments:?}: {said}"
        );
        assert_eq!(
            std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
            changed,
            "nothing written"
        );
    }
}

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&common::RESOLVERS, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "a_vault_is_made_filled_and_listed",
        body: a_vault_is_made_filled_and_listed,
    },
    Test {
        name: "a_folder_put_back_after_a_build_is_said_and_restored_with_the_same_authority",
        body: a_folder_put_back_after_a_build_is_said_and_restored_with_the_same_authority,
    },
    Test {
        name: "a_vault_file_is_readable_by_nobody_else",
        body: a_vault_file_is_readable_by_nobody_else,
    },
    Test {
        name: "two_passphrases_that_differ_make_no_vault",
        body: two_passphrases_that_differ_make_no_vault,
    },
    Test {
        name: "a_second_vault_where_one_exists_is_refused",
        body: a_second_vault_where_one_exists_is_refused,
    },
    Test {
        name: "a_machine_s_compartment_is_listed_by_its_name_alone_and_shown_by_entry",
        body: a_machine_s_compartment_is_listed_by_its_name_alone_and_shown_by_entry,
    },
    Test {
        name: "another_passphrase_does_not_open_it",
        body: another_passphrase_does_not_open_it,
    },
    Test {
        name: "the_check_step_resolves_a_reference_against_the_vault",
        body: the_check_step_resolves_a_reference_against_the_vault,
    },
    Test {
        name: "a_vault_that_is_not_there_is_named_with_what_makes_one",
        body: a_vault_that_is_not_there_is_named_with_what_makes_one,
    },
    Test {
        name: "an_empty_passphrase_makes_no_key",
        body: an_empty_passphrase_makes_no_key,
    },
    Test {
        name: "a_vault_for_a_configuration_that_is_not_there_is_refused",
        body: a_vault_for_a_configuration_that_is_not_there_is_refused,
    },
    Test {
        name: "an_entry_that_is_not_there_says_where_to_look",
        body: an_entry_that_is_not_there_says_where_to_look,
    },
    Test {
        name: "a_file_left_where_the_vault_is_written_is_neither_reused_nor_followed",
        body: a_file_left_where_the_vault_is_written_is_neither_reused_nor_followed,
    },
    Test {
        name: "an_empty_secret_is_refused_and_changes_nothing",
        body: an_empty_secret_is_refused_and_changes_nothing,
    },
    Test {
        name: "a_secret_from_nowhere_is_refused_naming_where_it_can_come_from",
        body: a_secret_from_nowhere_is_refused_naming_where_it_can_come_from,
    },
    Test {
        name: "a_secret_from_standard_input_at_a_terminal_is_refused_before_anything_is_asked",
        body: a_secret_from_standard_input_at_a_terminal_is_refused_before_anything_is_asked,
    },
    Test {
        name: "a_secret_typed_at_a_terminal_is_asked_unseen_after_the_passphrase_and_stored",
        body: a_secret_typed_at_a_terminal_is_asked_unseen_after_the_passphrase_and_stored,
    },
    Test {
        name: "a_name_the_vault_cannot_hold_is_refused_before_anything_is_asked",
        body: a_name_the_vault_cannot_hold_is_refused_before_anything_is_asked,
    },
    Test {
        name: "a_passphrase_from_a_script_with_windows_line_endings_is_the_same_one",
        body: a_passphrase_from_a_script_with_windows_line_endings_is_the_same_one,
    },
    Test {
        name: "an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault",
        body: an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault,
    },
    Test {
        name: "an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault_and_its_owner_is_told_to_make_it",
        body:
            an_image_whose_vault_opens_at_boot_is_not_built_without_the_vault_and_its_owner_is_told_to_make_it,
    },
    Test {
        name: "an_image_that_keeps_its_domain_is_not_built_without_the_program_that_keeps_it",
        body: an_image_that_keeps_its_domain_is_not_built_without_the_program_that_keeps_it,
    },
    Test {
        name: "a_build_makes_the_root_and_the_server_key_the_vault_lacks_once",
        body: a_build_makes_the_root_and_the_server_key_the_vault_lacks_once,
    },
    Test {
        name: "a_project_s_test_and_build_make_the_root_before_they_build_any_machine",
        body: a_project_s_test_and_build_make_the_root_before_they_build_any_machine,
    },
    Test {
        name: "a_public_part_whose_entry_the_vault_lacks_stops_the_build_rather_than_being_made_over",
        body: a_public_part_whose_entry_the_vault_lacks_stops_the_build_rather_than_being_made_over,
    },
    Test {
        name: "a_build_that_cannot_write_the_vault_names_what_it_was_to_keep",
        body: a_build_that_cannot_write_the_vault_names_what_it_was_to_keep,
    },
    Test {
        name: "rotation_makes_a_derived_key_anew_and_says_what_is_to_be_built_again",
        body: rotation_makes_a_derived_key_anew_and_says_what_is_to_be_built_again,
    },
    Test {
        name: "the_root_made_anew_makes_each_machine_s_telemetry_certificate_anew_under_it",
        body: the_root_made_anew_makes_each_machine_s_telemetry_certificate_anew_under_it,
    },
    Test {
        name: "a_backup_s_keys_are_made_anew_by_their_entries_with_their_public_halves",
        body: a_backup_s_keys_are_made_anew_by_their_entries_with_their_public_halves,
    },
    Test {
        name: "a_project_that_derives_nothing_has_nothing_to_rotate",
        body: a_project_that_derives_nothing_has_nothing_to_rotate,
    },
    Test {
        name: "an_entry_the_project_file_names_and_nobody_put_in_is_said_of_the_project_file",
        body: an_entry_the_project_file_names_and_nobody_put_in_is_said_of_the_project_file,
    },
    Test {
        name: "a_project_s_vault_is_the_project_s_whichever_of_its_files_is_named",
        body: a_project_s_vault_is_the_project_s_whichever_of_its_files_is_named,
    },
    Test {
        name: "a_secret_is_shown_only_when_it_is_asked_for_by_name",
        body: a_secret_is_shown_only_when_it_is_asked_for_by_name,
    },
    Test {
        name: "a_secret_from_a_file_is_kept_as_it_is_and_one_that_is_no_text_shown_as_base64",
        body: a_secret_from_a_file_is_kept_as_it_is_and_one_that_is_no_text_shown_as_base64,
    },
    Test {
        name: "a_generated_secret_is_letters_and_digits_nobody_typed",
        body: a_generated_secret_is_letters_and_digits_nobody_typed,
    },
    Test {
        name: "a_vault_made_and_an_entry_renamed_read_the_project_once",
        body: a_vault_made_and_an_entry_renamed_read_the_project_once,
    },
    Test {
        name: "an_entry_renamed_keeps_its_secret_and_its_references_are_named",
        body: an_entry_renamed_keeps_its_secret_and_its_references_are_named,
    },
    Test {
        name: "an_administrator_admitted_opens_every_entry_and_one_removed_nothing_new",
        body: an_administrator_admitted_opens_every_entry_and_one_removed_nothing_new,
    },
    Test {
        name: "the_first_administrator_removed_leaves_the_remover_first",
        body: the_first_administrator_removed_leaves_the_remover_first,
    },
    Test {
        name: "a_vault_is_checked_entry_by_entry_and_a_key_made_only_under_a_strong_passphrase",
        body: a_vault_is_checked_entry_by_entry_and_a_key_made_only_under_a_strong_passphrase,
    },
    Test {
        name: "a_vault_verb_takes_the_project_in_the_working_directory_where_none_is_named",
        body: a_vault_verb_takes_the_project_in_the_working_directory_where_none_is_named,
    },
    Test {
        name: "an_entry_no_machine_of_the_project_refers_to_is_said",
        body: an_entry_no_machine_of_the_project_refers_to_is_said,
    },
    Test {
        name: "an_entry_a_refused_file_may_refer_to_is_said_with_its_refusal",
        body: an_entry_a_refused_file_may_refer_to_is_said_with_its_refusal,
    },
    Test {
        name: "a_link_s_two_keys_are_made_into_the_project_s_vault_one_for_each_end",
        body: a_link_s_two_keys_are_made_into_the_project_s_vault_one_for_each_end,
    },
    Test {
        name: "a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault",
        body: a_project_s_tunnel_takes_its_server_key_from_the_project_s_vault,
    },
    Test {
        name: "a_vault_of_another_form_beside_a_project_is_refused_and_never_taken",
        body: a_vault_of_another_form_beside_a_project_is_refused_and_never_taken,
    },
    Test {
        name: "an_admission_that_would_lose_its_admitter_is_refused_and_one_removed_is_admitted_again",
        body:
            an_admission_that_would_lose_its_admitter_is_refused_and_one_removed_is_admitted_again,
    },
    Test {
        name: "a_vault_encrypted_to_keys_nobody_lists_is_not_taken_by_a_new_first_administrator",
        body: a_vault_encrypted_to_keys_nobody_lists_is_not_taken_by_a_new_first_administrator,
    },
    Test {
        name: "a_vault_made_for_the_listed_administrators_holds_what_is_put_in_and_taken_out",
        body: a_vault_made_for_the_listed_administrators_holds_what_is_put_in_and_taken_out,
    },
    Test {
        name: "two_commands_that_write_the_vault_at_once_each_keep_what_the_other_wrote",
        body: two_commands_that_write_the_vault_at_once_each_keep_what_the_other_wrote,
    },
    Test {
        name: "a_key_swapped_into_a_pending_entry_is_refused_and_the_one_vouched_for_admitted",
        body: a_key_swapped_into_a_pending_entry_is_refused_and_the_one_vouched_for_admitted,
    },
    Test {
        name: "a_list_changed_behind_the_vault_s_back_is_refused_naming_the_difference",
        body: a_list_changed_behind_the_vault_s_back_is_refused_naming_the_difference,
    },
];
