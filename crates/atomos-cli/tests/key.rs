// SPDX-License-Identifier: Apache-2.0

//! `atomos key` from the outside (CLI-003, CLI-027, CLI-060; roadmap
//! M3.43, M4.26): a machine's PCR policy key and its Secure Boot key set
//! made where there is none, rehearsed first, and never over one that is
//! there (decisions 0063, 0065; crypto-policy section 3.6); and each verb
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

/// A machine's key set's life (class S, a state's transitions over its
/// enrolment record, its oracle the files and the vault themselves;
/// REQ-SIGN-62, crypto-policy section 3.6): `gw` holds the project's
/// `rsa-4096` set, as `atomos init` leaves it, and `desk` none. For `desk`,
/// `rsa-4096` is refused, saying to copy `gw`'s; `rsa-3072` without the
/// firmware that wanted it refused, and `rsa-4096` with one; `rsa-3072`
/// rehearsed, nothing asked or written; made, PK and KEK into the vault, the
/// db key the builder's alone beside the three certificates and the record;
/// asked for again, recorded anew and nothing made; another set over it
/// refused, every file as it was. `gw`'s set recorded alone, no key made.
#[test]
fn a_machine_s_key_set_is_refused_rehearsed_made_recorded_and_never_made_over() {
    let at = project_without_gw_s_policy_key("secure-boot");
    founded(&at);
    let desk = at.join("atomos.project.keys/desk");
    let create = |machine: &str, more: &[&str], typed: &[&str]| {
        let mut arguments = vec!["key", "create", "secure-boot", "--machine", machine];
        arguments.extend_from_slice(more);
        run(&at, &arguments, typed)
    };
    let fallback = ["--set", "rsa-3072", "--firmware", "HP V75 Ver. 01.13.02"];
    let vault = || std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let before = vault();

    let (ok, said) = create("desk", &[&fallback[..], &["-n"]].concat(), &[]);
    assert!(
        ok && said.contains("Secure Boot key set would be made")
            && says_whole(&said, "Machine   desk")
            && says_whole(&said, "Set       rsa-3072"),
        "{said}"
    );
    assert!(!desk.exists(), "a rehearsal made the directory: {said}");
    assert_eq!(vault(), before, "a rehearsal wrote the vault");

    let (ok, said) = create("desk", &fallback, &[PHRASE]);
    assert!(ok && said.contains("Secure Boot key set made"), "{said}");
    assert_ne!(vault(), before, "PK and KEK were not kept in the vault");
    let mode_of = |file: &str| {
        std::fs::metadata(desk.join(file))
            .expect("made")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(
        [
            "secure-boot-db.key",
            "secure-boot-db.crt",
            "secure-boot-pk.crt",
            "secure-boot-kek.crt",
            "secure-boot-enrolment.yaml",
        ]
        .map(mode_of),
        [0o600, 0o644, 0o644, 0o644, 0o644],
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(desk.join("secure-boot-enrolment.yaml")).expect("recorded"),
        "set: rsa-3072\nfirmware: \"HP V75 Ver. 01.13.02\"\n"
    );
    let made = material_of(&desk);
    let after = vault();

    // Asked for again, with the firmware's name corrected: the set is
    // there, so it is recorded anew and nothing made or asked.
    let (ok, said) = create(
        "desk",
        &["--set", "rsa-3072", "--firmware", "HP V75 Ver. 01.13.03"],
        &[],
    );
    assert!(
        ok && said.contains("Secure Boot key set recorded"),
        "{said}"
    );
    assert!(
        std::fs::read_to_string(desk.join("secure-boot-enrolment.yaml"))
            .expect("recorded")
            .contains("01.13.03")
    );
    for (machine, more, refusal) in [
        (
            "desk",
            &[][..],
            "holds the Secure Boot key set rsa-3072: a machine changes its set only from keys \
             that hold none",
        ),
        (
            "desk",
            &["--set", "rsa-2048", "--firmware", "HP"],
            "holds the Secure Boot key set rsa-3072",
        ),
    ] {
        for rehearsed in [&[][..], &["-n"]] {
            let (ok, said) = create(machine, &[more, rehearsed].concat(), &[]);
            assert!(!ok && said.contains(refusal), "{more:?}: {said}");
        }
    }
    assert_eq!(material_of(&desk), made);
    assert_eq!(vault(), after);
}

/// A key set asked for wrongly (class P, one case per way): no machine
/// named, a set of another machine's to be copied, a weaker set without
/// its firmware, `rsa-4096` with one, a set that is none -- each refused,
/// nothing made; and gw's set, made by `init`, recorded by the command
/// alone, nothing made or kept anew.
#[test]
fn a_key_set_asked_wrongly_is_refused_and_init_s_is_recorded_alone() {
    let at = project_without_gw_s_policy_key("secure-boot-asked");
    founded(&at);
    let (gw, desk) = (
        at.join("atomos.project.keys/gw"),
        at.join("atomos.project.keys/desk"),
    );
    let create = |machine: &str, more: &[&str]| {
        let mut arguments = vec!["key", "create", "secure-boot", "--machine", machine];
        arguments.extend_from_slice(more);
        run(&at, &arguments, &[])
    };
    let (ok, said) = run(&at, &["key", "create", "secure-boot"], &[]);
    assert!(
        !ok && said.contains("name the machine with --machine"),
        "{said}"
    );
    for (more, refusal) in [
        (
            &[][..],
            "holds the project's Secure Boot key set rsa-4096, made once and copied",
        ),
        (&["--set", "rsa-3072"], "name it with --firmware"),
        (
            &["--set", "rsa-4096", "--firmware", "HP"],
            "leave out --firmware",
        ),
        (&["--set", "rsa-1024"], "rsa-1024"),
    ] {
        let (ok, said) = create("desk", more);
        assert!(!ok && said.contains(refusal), "{more:?}: {said}");
    }
    assert!(!desk.exists());
    let vault = || std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let before = vault();
    let gw_s = material_of(&gw);
    let (ok, said) = create("gw", &[]);
    assert!(
        ok && said.contains("Secure Boot key set recorded"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(gw.join("secure-boot-enrolment.yaml")).expect("recorded"),
        "set: rsa-4096\n"
    );
    assert_eq!(material_of(&gw), gw_s);
    assert_eq!(vault(), before);
}

/// The key set's files in `keys`, as they are.
fn material_of(keys: &std::path::Path) -> Vec<Option<Vec<u8>>> {
    [
        "secure-boot-db.key",
        "secure-boot-db.crt",
        "secure-boot-pk.crt",
        "secure-boot-kek.crt",
    ]
    .into_iter()
    .map(|file| std::fs::read(keys.join(file)).ok())
    .collect()
}

/// Each verb's kind with a flag that is another kind's: the verb's words,
/// the flag, and the kind named in the refusal.
const OTHER_KINDS_FLAGS: &[(&[&str], &str, &str)] = &[
    (
        &["create", "recovery", "--machine", "gw"],
        "--machine",
        "recovery",
    ),
    (&["create", "recovery", "--keys", "k"], "--keys", "recovery"),
    (
        &["create", "recovery", "--set", "rsa-4096"],
        "--set",
        "recovery",
    ),
    (
        &[
            "create",
            "pcr-policy",
            "--machine",
            "gw",
            "--firmware",
            "HP",
        ],
        "--firmware",
        "pcr-policy",
    ),
    (
        &[
            "create",
            "pcr-policy",
            "--machine",
            "gw",
            "--recovery-key-file",
            "r",
        ],
        "--recovery-key-file",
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
            "secure-boot",
            "--machine",
            "desk",
            "--recovery-key-file",
            "r",
        ],
        "--recovery-key-file",
        "secure-boot",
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
        &["rotate", "administrator", "--recovery-key-file", "r"],
        "--recovery-key-file",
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
];

/// Every pairing of a verb's kind with a flag that is another kind's
/// (class P, one case per flag a kind has no use for): refused, the flag
/// and the kind named, before any project file is read -- the project here
/// has neither a vault nor an administrator.
#[test]
fn a_flag_of_another_kind_of_key_is_refused_naming_both() {
    let at = project_without_gw_s_policy_key("other-kinds");
    for &(arguments, flag, kind) in OTHER_KINDS_FLAGS {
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

    let (ok, said) = run(
        &at,
        &["admin", "set", "anna", "--right=diagnostics", "--dry-run"],
        &[],
    );
    assert!(
        ok && said.contains("Administrator would be appointed anew")
            && says_whole(&said, "Was full")
            && says_whole(&said, "Is diagnostics")
            && says_whole(&said, "Signed by ada")
            && said.contains("encrypted anew without them"),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");

    let sheet = at.join("sheet.txt");
    let sheet_text = sheet.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
            "-n",
        ],
        &[],
    );
    assert!(
        ok && said.contains("Recovery key would be made")
            && says_whole(&said, "Made by ada")
            && says_whole(&said, &format!("Blank sheet written to {sheet_text}")),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");
    assert!(!sheet.exists(), "{said}");

    // What the act refuses, the rehearsal refuses: no vault to keep it in.
    moved(
        Name::path(&at.join("atomos.project.vault")),
        Name::path(&at.join("elsewhere.vault")),
        Existing::Replaced,
    )
    .expect("moved away");
    for arguments in [
        &["admin", "set", "anna", "--right=diagnostics", "-n"][..],
        &["key", "create", "recovery", "-n"],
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
    for (rights, vault) in [
        (
            &["--right=diagnostics", "--right=lock"][..],
            "atomos.project.vault, as it is",
        ),
        (&["--right=full"], "encrypted to their key as well"),
    ] {
        let mut arguments = vec!["admin", "set", "anna", "-n"];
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
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &paper_text,
            "-n",
        ],
        &[],
    );
    assert!(
        ok && says_whole(
            &said,
            &format!("Words written to {paper_text}, and typed back")
        ),
        "{said}"
    );
    assert!(!paper.exists(), "{said}");

    let public = public_of(&common::administrator_key(&at));
    let kept = at.join("public-kept");
    moved(Name::path(&public), Name::path(&kept), Existing::Replaced).expect("moved away");
    let rehearsed = ["admin", "set", "anna", "--right=full", "-n"];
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
/// (class P): one file named for both is refused before anything is
/// written or asked.
#[test]
fn one_file_for_the_words_and_the_blank_sheet_is_refused_before_anything_is_written() {
    let at = project_with("recovery-one-file", "");
    founded(&at);
    let before = files_of(&at);
    let paper_text = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &paper_text,
            "--blank-sheet-output",
            &paper_text,
        ],
        &[],
    );
    assert!(
        !ok && said.contains(
            "--recovery-key-file and --blank-sheet-output name one file: the words and the blank \
             sheet go to two"
        ),
        "{said}"
    );
    assert_eq!(files_of(&at), before, "{said}");
    assert!(!at.join("paper.txt").exists(), "{said}");
}
