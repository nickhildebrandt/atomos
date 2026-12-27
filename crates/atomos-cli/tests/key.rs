// SPDX-License-Identifier: Apache-2.0

//! `atomos key` from the outside (CLI-003, CLI-027, CLI-060; roadmap
//! M3.43): a machine's PCR policy key and its Secure Boot db key made where
//! there is none, rehearsed first, and never over one that is there
//! (decisions 0063, 0065); and each verb
//! refusing, before anything is read or asked, a flag of another kind of
//! key than the one it names; the rehearsals of `key create recovery` and
//! `admin set`, and one file named for a recovery key's words and its blank
//! sheet. What each act does to the recovery key, the administrator's key
//! and what the vault derives is held where those acts were held before:
//! `tests/admin.rs`, `tests/vault.rs`, `tests/ssh_hosts.rs`.

#[expect(
    dead_code,
    reason = "the helpers of the targets that run a project's administrators and builds"
)]
mod common;

use std::os::unix::fs::PermissionsExt as _;

use atomos_syscall_process::replacement::{Existing, Name, moved};

use common::founding::{admits, files_of, founded, project_with, public_of};
use common::{PHRASE, Workspace, run, says_whole};

/// A project of two machines, `gw` and `desk`, as `atomos init` would have
/// left its first machine's keys -- `gw`'s PCR policy key gone, as where it
/// was lost or the machine added after.
fn project_without_gw_s_policy_key(name: &str) -> Workspace {
    let at = Workspace::new(&format!("key-{name}"));
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n  - name: desk\n    instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "desk"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    let keys = at.join("atomos.project.keys/gw");
    common::signing_keys(&keys);
    std::fs::remove_file(keys.join("pcr-policy.key")).expect("lost");
    at
}

/// The key's life in three runs (class S, a state's transitions, its oracle
/// the file itself): rehearsed, the checks made and nothing written; made,
/// the builder's alone; asked for again, refused, the key as it was.
#[test]
fn a_machine_s_pcr_policy_key_is_rehearsed_made_and_never_made_again() {
    let at = project_without_gw_s_policy_key("pcr-policy");
    let policy = at.join("atomos.project.keys/gw/pcr-policy.key");

    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "pcr-policy",
            "--machine",
            "gw",
            "--dry-run",
        ],
        &[],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("PCR policy key would be made") && said.contains("Machine  gw"),
        "{said}"
    );
    assert!(!policy.exists(), "a rehearsal made the key: {said}");

    let (ok, said) = run(
        &at,
        &["key", "create", "pcr-policy", "--machine", "gw"],
        &[],
    );
    assert!(ok, "{said}");
    assert!(said.contains("PCR policy key made"), "{said}");
    let permissions = std::fs::metadata(&policy)
        .expect("made")
        .permissions()
        .mode();
    assert_eq!(permissions & 0o777, 0o600, "{said}");
    let made = std::fs::read(&policy).expect("made");

    for rehearsed in [false, true] {
        let mut arguments = vec!["key", "create", "pcr-policy", "--machine", "gw"];
        if rehearsed {
            arguments.push("-n");
        }
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(!ok, "{said}");
        assert!(said.contains("is never replaced"), "{said}");
        assert_eq!(std::fs::read(&policy).expect("kept"), made, "{said}");
    }
}

/// Partition of `--machine` (class P): left out, and naming a machine the
/// project has not -- each refused, saying what to name, nothing made.
#[test]
fn a_pcr_policy_key_is_made_for_one_machine_the_project_has() {
    let at = project_without_gw_s_policy_key("pcr-policy-machine");
    let (ok, said) = run(&at, &["key", "create", "pcr-policy"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("name the machine with --machine"), "{said}");

    let (ok, said) = run(
        &at,
        &["key", "create", "pcr-policy", "--machine", "router"],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("the project has no machine called \"router\"; its machines are"),
        "{said}"
    );
    assert!(!at.join("atomos.project.keys/gw/pcr-policy.key").exists());
    assert!(!at.join("atomos.project.keys/router").exists());
}

/// The db key's life (class S, a state's transitions, its oracle the files
/// themselves; REQ-SIGN-62): a second for a project that has one -- `gw`'s
/// -- refused, saying to copy it; for a project that has none, rehearsed,
/// nothing written; made for `desk` as `atomos init` makes the first
/// machine's, the key the builder's alone beside its certificate; asked for
/// again, for `desk` and for `gw`, refused, every file as it was.
#[test]
fn a_project_s_secure_boot_db_key_is_rehearsed_made_once_and_never_made_over() {
    let at = project_without_gw_s_policy_key("secure-boot-db");
    let (gw, desk) = (
        at.join("atomos.project.keys/gw"),
        at.join("atomos.project.keys/desk"),
    );
    let (key, certificate) = (
        desk.join("secure-boot-db.key"),
        desk.join("secure-boot-db.crt"),
    );
    let create = |machine: &str, rehearsed: bool| {
        let mut arguments = vec!["key", "create", "secure-boot-db", "--machine", machine];
        if rehearsed {
            arguments.push("-n");
        }
        run(&at, &arguments, &[])
    };
    let (ok, said) = run(&at, &["key", "create", "secure-boot-db"], &[]);
    assert!(
        !ok && said.contains("name the machine with --machine"),
        "{said}"
    );
    let (ok, said) = create("desk", false);
    assert!(
        !ok && said.contains("is the project's Secure Boot db key")
            && said.contains("copy it and its certificate into"),
        "{said}"
    );
    assert!(!desk.exists(), "{said}");
    for half in ["secure-boot-db.key", "secure-boot-db.crt"] {
        std::fs::remove_file(gw.join(half)).expect("the project's pair taken away");
    }

    let (ok, said) = create("desk", true);
    assert!(
        ok && said.contains("Secure Boot db key would be made") && said.contains("Machine  desk"),
        "{said}"
    );
    assert!(!desk.exists(), "a rehearsal made the directory: {said}");
    let (ok, said) = create("desk", false);
    assert!(ok && said.contains("Secure Boot db key made"), "{said}");
    let mode = |path: &std::path::Path| {
        std::fs::metadata(path).expect("made").permissions().mode() & 0o777
    };
    assert_eq!((mode(&key), mode(&certificate)), (0o600, 0o644), "{said}");
    let pair = (
        std::fs::read(&key).expect("the key"),
        std::fs::read_to_string(&certificate).expect("the certificate"),
    );
    assert!(
        pair.1.starts_with("-----BEGIN CERTIFICATE-----"),
        "{}",
        pair.1
    );

    for (machine, refusal) in [
        ("desk", "a Secure Boot db key is never made over one"),
        ("gw", "is the project's Secure Boot db key"),
    ] {
        for rehearsed in [false, true] {
            let (ok, said) = create(machine, rehearsed);
            assert!(!ok && said.contains(refusal), "{said}");
        }
    }
    assert_eq!(
        (
            std::fs::read(&key).expect("kept"),
            std::fs::read_to_string(&certificate).expect("kept")
        ),
        pair
    );
    assert!(material_of(&gw).is_empty(), "nothing made for gw");
}

/// The Secure Boot halves in `keys`.
fn material_of(keys: &std::path::Path) -> Vec<String> {
    ["secure-boot-db.key", "secure-boot-db.crt"]
        .into_iter()
        .filter(|half| keys.join(half).exists())
        .map(str::to_owned)
        .collect()
}

/// Every pairing of a verb's kind with a flag that is another kind's
/// (class P, one case per flag a kind has no use for): refused, the flag
/// and the kind named, before any project file is read -- the project here
/// has neither a vault nor an administrator.
#[test]
fn a_flag_of_another_kind_of_key_is_refused_naming_both() {
    let at = project_without_gw_s_policy_key("other-kinds");
    for (arguments, flag, kind) in [
        (
            &["create", "recovery", "--machine", "gw"][..],
            "--machine",
            "recovery",
        ),
        (&["create", "recovery", "--keys", "k"], "--keys", "recovery"),
        (
            &[
                "create",
                "pcr-policy",
                "--machine",
                "gw",
                "--recovery-key-output",
                "r",
            ],
            "--recovery-key-output",
            "pcr-policy",
        ),
        (
            &[
                "create",
                "pcr-policy",
                "--machine",
                "gw",
                "--blank-sheet-output",
                "s",
            ],
            "--blank-sheet-output",
            "pcr-policy",
        ),
        (
            &[
                "create",
                "secure-boot-db",
                "--machine",
                "desk",
                "--recovery-key-output",
                "r",
            ],
            "--recovery-key-output",
            "secure-boot-db",
        ),
        (&["rotate", "recovery", "--of", "x"], "--of", "recovery"),
        (
            &["rotate", "recovery", "--at-once"],
            "--at-once",
            "recovery",
        ),
        (
            &["rotate", "administrator", "--of", "x"],
            "--of",
            "administrator",
        ),
        (
            &["rotate", "administrator", "--recovery-key-output", "r"],
            "--recovery-key-output",
            "administrator",
        ),
        (
            &["rotate", "ca-root", "--blank-sheet-output", "s"],
            "--blank-sheet-output",
            "ca-root",
        ),
        (&["rotate", "ca-root", "--at-once"], "--at-once", "ca-root"),
        (
            &["rotate", "wireguard", "--of", "vpn", "--at-once"],
            "--at-once",
            "wireguard",
        ),
    ] {
        let mut line = vec!["key"];
        line.extend_from_slice(arguments);
        let (ok, said) = run(&at, &line, &[]);
        assert!(!ok, "{line:?}: {said}");
        assert!(
            said.contains(&format!(
                "{flag} is for another kind of key than {kind}, which has no use for it"
            )),
            "{line:?}: {said}"
        );
    }
    assert!(!at.join("atomos.project.keys/gw/pcr-policy.key").exists());
    assert!(!at.join("atomos.project.keys/desk").exists());
    assert!(!at.join("r").exists() && !at.join("s").exists());
}

/// The rehearsals of `admin set` and `key create recovery` (class S, the
/// files the act changes before and after as the oracle, CLI-060): each says
/// what the act would do and who would sign it -- the key at the keyboard
/// known by its public half -- with nothing on standard input, so nothing
/// asked, and every file as it was; and each refuses what its act refuses,
/// a project with no vault among it.
#[test]
fn a_rehearsal_says_what_the_act_would_do_and_writes_and_asks_nothing() {
    let at = project_with("rehearsals", "");
    founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    admits(&at, &anna, "anna");
    let before = files_of(&at);
    // No terminal here: the passphrase's file named, as the act's would be
    // (CLI-060), and not read.
    let (_held, passphrase) = common::passphrase_file(PHRASE);
    let passphrase = passphrase.display().to_string();

    let (ok, said) = run(
        &at,
        &[
            "admin",
            "set",
            "anna",
            "--right=diagnostics",
            "--dry-run",
            "--passphrase-file",
            &passphrase,
        ],
        &[],
    );
    assert!(
        ok && said.contains("Administrator would be appointed anew")
            && says_whole(&said, "Was full")
            && says_whole(&said, "Is diagnostics")
            && says_whole(&said, "Would be signed by ada")
            && said.contains("encrypted anew without them"),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");

    // A script's run: the words go to a file named, and are read back
    // from it, as the act's would (CLI-044), and neither it nor the sheet
    // is written.
    let sheet = at.join("sheet.txt");
    let sheet_text = sheet.display().to_string();
    let words = at.join("words.txt");
    let words_text = words.display().to_string();
    let creating = [
        "--yes",
        "key",
        "create",
        "recovery",
        "--recovery-key-output",
        &words_text,
        "--recovery-key-file",
        &words_text,
        "--passphrase-file",
        &passphrase,
        "-n",
    ];
    let (ok, said) = run(
        &at,
        &[&creating[..], &["--blank-sheet-output", &sheet_text]].concat(),
        &[],
    );
    assert!(
        ok && said.contains("Recovery key would be made")
            && says_whole(&said, "Made by ada")
            && says_whole(&said, &format!("Blank sheet written to {sheet_text}")),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");
    assert!(!sheet.exists() && !words.exists(), "{said}");

    // A person's, on a terminal, with nothing named: the words shown there
    // once and typed back from the paper -- and nothing asked, the line a
    // person would type left untyped.
    let (ok, said) = run(&at, &["key", "create", "recovery", "-n"], &[PHRASE]);
    assert!(
        ok && said.contains("Recovery key would be made")
            && says_whole(&said, "shown once, and typed back from the paper")
            && !said.contains("passphrase of your administrator key: "),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");

    // What the act refuses, the rehearsal refuses: no vault to keep it in.
    moved(
        Name::path(&at.join("atomos.project.vault")),
        Name::path(&at.join("elsewhere.vault")),
        Existing::Replaced,
    )
    .expect("moved away");
    for arguments in [
        &[
            "admin",
            "set",
            "anna",
            "--right=diagnostics",
            "-n",
            "--passphrase-file",
            &passphrase,
        ][..],
        &creating,
    ] {
        let (ok, said) = run(&at, arguments, &[]);
        assert!(
            !ok && said.contains("there is no vault at"),
            "{arguments:?}: {said}"
        );
    }
}

/// The rehearsals' other partitions (class P): an appointment that leaves
/// the vault as it is, and one that gains it; a recovery key's words to a
/// file; and who acts, known by the public half beside the key -- none
/// there, or one that does not read, refused naming it.
#[test]
fn a_rehearsal_says_each_way_the_vault_goes_and_who_acts_by_the_public_half() {
    let at = project_with("rehearsals-each", "");
    founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    admits(&at, &anna, "anna");
    let (ok, said) = run(
        &at,
        &["admin", "set", "anna", "--right=diagnostics"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let before = files_of(&at);
    let (_held, passphrase) = common::passphrase_file(PHRASE);
    let passphrase = passphrase.display().to_string();
    for (rights, vault) in [
        (
            &["--right=diagnostics", "--right=lock"][..],
            "atomos.project.vault, as it is",
        ),
        (&["--right=full"], "encrypted to their key as well"),
    ] {
        let mut arguments = vec![
            "admin",
            "set",
            "anna",
            "-n",
            "--passphrase-file",
            &passphrase,
        ];
        arguments.extend_from_slice(rights);
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(ok && says_whole(&said, vault), "{arguments:?}: {said}");
        assert_eq!(files_of(&at), before, "{said}");
    }
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "key",
            "create",
            "recovery",
            "--recovery-key-output",
            &paper_text,
            "--recovery-key-file",
            &paper_text,
            "--passphrase-file",
            &passphrase,
            "-n",
        ],
        &[],
    );
    assert!(
        ok && says_whole(
            &said,
            &format!("Words written to {paper_text}, and read back from {paper_text}")
        ),
        "{said}"
    );
    assert!(!paper.exists(), "{said}");

    let public = public_of(&common::administrator_key(&at));
    let kept = at.join("public-kept");
    moved(Name::path(&public), Name::path(&kept), Existing::Replaced).expect("moved away");
    let rehearsed = [
        "admin",
        "set",
        "anna",
        "--right=full",
        "-n",
        "--passphrase-file",
        &passphrase,
    ];
    let (ok, said) = run(&at, &rehearsed, &[]);
    assert!(
        !ok && said.contains("the public half of your administrator key, which tells a rehearsal"),
        "{said}"
    );
    std::fs::write(&public, "no key\n").expect("written");
    let (ok, said) = run(&at, &rehearsed, &[]);
    assert!(
        !ok && said.contains("holds no administrator's public key"),
        "{said}"
    );
    moved(Name::path(&kept), Name::path(&public), Existing::Replaced).expect("put back");
    let (ok, said) = run(&at, &rehearsed, &[]);
    assert!(ok, "{said}");
}

/// Partition of the files a recovery key's words and blank sheet go to
/// (class P): one file named for both, however it is spelt, is refused
/// before anything is written or asked.
#[test]
fn one_file_for_the_words_and_the_blank_sheet_is_refused_before_anything_is_written() {
    let at = project_with("recovery-one-file", "");
    founded(&at);
    let before = files_of(&at);
    let paper_text = at.join("paper.txt").display().to_string();
    for sheet in [paper_text.as_str(), "./paper.txt"] {
        let (ok, said) = run(
            &at,
            &[
                "key",
                "create",
                "recovery",
                "--recovery-key-output",
                &paper_text,
                "--blank-sheet-output",
                sheet,
            ],
            &[],
        );
        assert!(
            !ok && said.contains(
                "--recovery-key-output and --blank-sheet-output name one file: the words and the \
                 blank sheet go to two"
            ),
            "{sheet}: {said}"
        );
        assert_eq!(files_of(&at), before, "{said}");
        assert!(!at.join("paper.txt").exists(), "{said}");
    }
}
