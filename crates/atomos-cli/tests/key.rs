// SPDX-License-Identifier: Apache-2.0

//! `atomos key` from the outside (CLI-003, CLI-027, CLI-060; roadmap
//! M3.43, M4.26): a machine's PCR policy key and the project's Secure Boot
//! key set made where there is none, rehearsed first, and never over one
//! that is there, a further, weaker set made for a machine whose firmware
//! does not take the first one's strength and the machine recorded with it
//! (decisions 0063, 0065; crypto-policy section 3.6); and each verb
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
    for file in ["pcr-policy.key", "pcr-policy-ready.key"] {
        std::fs::remove_file(keys.join(file)).expect("lost");
    }
    at
}

/// Verifies: REQ-SIGN-81. Technique: state-transition. Oracle: specification.
///
/// The keys' life in four runs (class S, a state's transitions, its oracle
/// the files themselves): rehearsed, the checks made and nothing written;
/// made, both, each the builder's alone; asked for again, refused, the keys
/// as they were; the `ready` phase's lost, it alone made again beside the
/// first as it was.
#[test]
fn a_machine_s_pcr_policy_keys_are_rehearsed_made_and_never_made_again() {
    let at = project_without_gw_s_policy_key("pcr-policy");
    let directory = at.join("atomos.project.keys/gw");
    let files = ["pcr-policy.key", "pcr-policy-ready.key"].map(|file| directory.join(file));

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
        said.contains("PCR policy keys would be made") && said.contains("Machine  gw"),
        "{said}"
    );
    for file in &files {
        let name = file.file_name().expect("named").to_string_lossy();
        assert!(said.contains(name.as_ref()), "{said}");
        assert!(!file.exists(), "a rehearsal made a key: {said}");
    }

    let (ok, said) = run(
        &at,
        &["key", "create", "pcr-policy", "--machine", "gw"],
        &[],
    );
    assert!(ok, "{said}");
    assert!(said.contains("PCR policy keys made"), "{said}");
    let made = files.clone().map(|file| {
        let permissions = std::fs::metadata(&file).expect("made").permissions().mode();
        assert_eq!(permissions & 0o777, 0o600, "{said}");
        std::fs::read(&file).expect("made")
    });
    assert_ne!(made[0], made[1], "two keys");

    for rehearsed in [false, true] {
        let mut arguments = vec!["key", "create", "pcr-policy", "--machine", "gw"];
        if rehearsed {
            arguments.push("-n");
        }
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(!ok, "{said}");
        assert!(said.contains("are never replaced"), "{said}");
        assert_eq!(
            files.clone().map(|file| std::fs::read(file).expect("kept")),
            made,
            "{said}"
        );
    }

    // One key made alone is said as one, beside the other kept: never as
    // keys, which would read as the vault's key replaced too.
    std::fs::remove_file(&files[1]).expect("lost");
    for rehearsed in [true, false] {
        let mut arguments = vec!["key", "create", "pcr-policy", "--machine", "gw"];
        if rehearsed {
            arguments.push("-n");
        }
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(ok, "{said}");
        let title = if rehearsed {
            "PCR policy key would be made"
        } else {
            "PCR policy key made"
        };
        assert!(
            said.contains(title) && !said.contains("PCR policy keys"),
            "{said}"
        );
        assert!(
            said.lines()
                .any(|line| line.contains("File") && line.contains("pcr-policy-ready.key"))
                && said
                    .lines()
                    .any(|line| line.contains("Kept") && line.contains("pcr-policy.key")),
            "the `ready` phase's key alone: {said}"
        );
        assert!(
            said.lines()
                .filter(|line| line.contains("pcr-policy.key"))
                .all(|line| line.contains("Kept")),
            "the first key never said as made: {said}"
        );
        assert_eq!(files[1].exists(), !rehearsed, "{said}");
    }
    assert_eq!(std::fs::read(&files[0]).expect("kept"), made[0]);
    assert_ne!(std::fs::read(&files[1]).expect("made"), made[1]);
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
    assert!(
        !at.join("atomos.project.keys/gw/pcr-policy-ready.key")
            .exists()
    );
    assert!(!at.join("atomos.project.keys/router").exists());
}

/// The project's first key set's life (class S, a state's transitions, its
/// oracle the files and the vault themselves; REQ-SIGN-62, crypto-policy
/// section 3.6): one place, the project's keys above its machines' own
/// (Q-405). A second for a project that has one refused, the set as it
/// was; for a project that has none, rehearsed, nothing written or asked;
/// made as `atomos init` makes it, `rsa-4096`, PK and KEK into the vault,
/// the db key the builder's alone beside the three certificates, and no
/// machine's directory given a copy; asked for again, refused, every file
/// as it was.
#[test]
fn a_project_s_first_key_set_is_rehearsed_made_once_and_never_made_over() {
    let at = project_without_gw_s_policy_key("secure-boot");
    founded(&at);
    let project = at.join("atomos.project.keys");
    let create = |rehearsed: bool, typed: &[&str]| {
        let mut arguments = vec!["key", "create", "secure-boot"];
        if rehearsed {
            arguments.push("-n");
        }
        run(&at, &arguments, typed)
    };
    let vault = || std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let made_by_init = material_of(&project);
    for rehearsed in [false, true] {
        let (ok, said) = create(rehearsed, &[]);
        assert!(
            !ok && said.contains(
                "atomos.project.keys/secure-boot-db.key is there: a Secure Boot key set, and a \
                 set is never made over one"
            ),
            "{said}"
        );
    }
    assert_eq!(material_of(&project), made_by_init);
    for file in SET_FILES {
        std::fs::remove_file(project.join(file)).expect("the project's set taken away");
    }
    let before = vault();

    let (ok, said) = create(true, &[]);
    assert!(
        ok && said.contains("Secure Boot key set would be made")
            && common::summary::report_line(&said, "Project") == "office"
            && common::summary::report_line(&said, "Set")
                == "the project's first Secure Boot key set, rsa-4096",
        "{said}"
    );
    assert!(
        material_of(&project).iter().all(Option::is_none),
        "a rehearsal made it: {said}"
    );
    assert_eq!(vault(), before, "a rehearsal wrote the vault");
    let (ok, said) = create(false, &[PHRASE]);
    assert!(ok && said.contains("Secure Boot key set made"), "{said}");
    assert_ne!(vault(), before, "PK and KEK were not kept in the vault");
    let mode = |file: &str| {
        std::fs::metadata(project.join(file))
            .expect("made")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(SET_FILES.map(mode), [0o600, 0o644, 0o644, 0o644], "{said}");
    let laid = material_of(&project);
    let after = vault();

    for rehearsed in [false, true] {
        let (ok, said) = create(rehearsed, &[]);
        assert!(!ok && said.contains("never made over one"), "{said}");
    }
    assert_eq!(material_of(&project), laid);
    assert_eq!(vault(), after);
    for machine in ["gw", "desk"] {
        assert!(
            material_of(&project.join(machine))
                .iter()
                .all(Option::is_none),
            "the set is the project's, and {machine}'s directory holds none"
        );
        assert!(
            !project
                .join(machine)
                .join("secure-boot-enrolment.yaml")
                .exists(),
            "a machine is recorded by its build or by --machine alone"
        );
    }
}

/// A further set (class S; the coordinator's ruling on bootkeysets,
/// 2026-12-31, crypto-policy section 3.6): one set per project, and a
/// further, weaker one only for a machine whose firmware does not take the
/// first one's strength -- said as such when it is made, rehearsed first,
/// lying whole in its own directory of the project's keys, and the
/// machine's record naming it by its name and its db certificate's
/// fingerprint. Asked for again, recorded anew and nothing made; a machine
/// on the first set recorded alone, nothing made.
#[test]
fn a_weaker_further_set_is_said_made_for_its_machine_alone_and_recorded() {
    let at = project_without_gw_s_policy_key("secure-boot-further");
    founded(&at);
    let project = at.join("atomos.project.keys");
    let (further, record) = (
        project.join("secure-boot.rsa-3072"),
        project.join("desk/secure-boot-enrolment.yaml"),
    );
    let create = |more: &[&str], typed: &[&str]| {
        let mut arguments = vec!["key", "create", "secure-boot"];
        arguments.extend_from_slice(more);
        run(&at, &arguments, typed)
    };
    let fallback = [
        "--machine",
        "desk",
        "--set",
        "rsa-3072",
        "--firmware",
        "HP V75 Ver. 01.13.02",
    ];
    let vault = || std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let first = material_of(&project);
    let before = vault();
    let said_as_further = "a further Secure Boot key set, rsa-3072, for desk's firmware \"HP V75 \
                           Ver. 01.13.02\", which does not take the first set's strength";

    let (ok, said) = create(&[&fallback[..], &["-n"]].concat(), &[]);
    assert!(
        ok && said.contains("Secure Boot key set would be made")
            && common::summary::report_line(&said, "Machine") == "desk"
            && common::summary::report_line(&said, "Set") == said_as_further,
        "{said}"
    );
    assert!(!further.exists(), "a rehearsal made the set: {said}");
    assert!(!record.exists(), "a rehearsal wrote the record: {said}");
    assert_eq!(vault(), before, "a rehearsal wrote the vault");

    let (ok, said) = create(&fallback, &[PHRASE]);
    assert!(
        ok && said.contains("Secure Boot key set made")
            && common::summary::report_line(&said, "Set") == said_as_further,
        "{said}"
    );
    assert_ne!(vault(), before, "PK and KEK were not kept in the vault");
    let made = material_of(&further);
    assert!(made.iter().all(Option::is_some), "the set lies whole");
    assert_eq!(material_of(&project), first, "the first set as it was");
    let recorded = std::fs::read_to_string(&record).expect("recorded");
    assert!(
        recorded.starts_with("set: rsa-3072\nfingerprint: sha256:")
            && recorded.ends_with("\nfirmware: \"HP V75 Ver. 01.13.02\"\n"),
        "{recorded}"
    );
    assert!(
        material_of(&project.join("desk"))
            .iter()
            .all(Option::is_none),
        "nothing private lies with a machine"
    );
    let after = vault();

    // Asked for again, the firmware's name corrected: the set is there, so
    // the machine is recorded anew and nothing made or asked.
    let (ok, said) = create(
        &[
            "--machine",
            "desk",
            "--set",
            "rsa-3072",
            "--firmware",
            "HP V75 Ver. 01.13.03",
        ],
        &[],
    );
    assert!(
        ok && said.contains("Secure Boot key set recorded"),
        "{said}"
    );
    assert!(
        std::fs::read_to_string(&record)
            .expect("recorded")
            .contains("01.13.03")
    );
    assert_eq!(material_of(&further), made);
    assert_eq!(vault(), after);
}

/// A key set asked for wrongly (class P, one case per way): a weaker set
/// for no machine, with its firmware or without, a weaker one for a
/// machine without the firmware that wants it, and `rsa-4096` with one --
/// each refused, nothing made; and gw, on the project's first set, recorded
/// by the command alone, nothing made or kept anew.
#[test]
fn a_key_set_asked_wrongly_is_refused_and_a_machine_on_the_first_is_recorded_alone() {
    let at = project_without_gw_s_policy_key("secure-boot-asked");
    founded(&at);
    let project = at.join("atomos.project.keys");
    let create = |more: &[&str]| {
        let mut arguments = vec!["key", "create", "secure-boot"];
        arguments.extend_from_slice(more);
        run(&at, &arguments, &[])
    };
    let vault = || std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    let (first, before) = (material_of(&project), vault());
    for (more, refusal) in [
        (
            &["--set", "rsa-2048"][..],
            "is weaker than rsa-4096 and recorded only for a firmware that refused it",
        ),
        (
            &["--set", "rsa-2048", "--firmware", "HP"],
            "name the machine with --machine",
        ),
        (
            &["--machine", "gw", "--set", "rsa-2048"],
            "name it with --firmware",
        ),
        (
            &["--machine", "gw", "--firmware", "HP"],
            "leave out --firmware",
        ),
    ] {
        let (ok, said) = create(more);
        assert!(!ok && said.contains(refusal), "{more:?}: {said}");
    }
    assert!(!project.join("secure-boot.rsa-2048").exists());

    let (ok, said) = create(&["--machine", "gw"]);
    assert!(
        ok && said.contains("Secure Boot key set recorded"),
        "{said}"
    );
    let recorded =
        std::fs::read_to_string(project.join("gw/secure-boot-enrolment.yaml")).expect("recorded");
    assert!(
        recorded.starts_with("set: rsa-4096\nfingerprint: sha256:")
            && !recorded.contains("firmware"),
        "{recorded}"
    );
    assert_eq!(material_of(&project), first);
    assert_eq!(vault(), before);
}

/// A project made before the key sets (class S; the coordinator's ruling on
/// bootkeysets, 2026-12-31): its one db key pair, no PK or KEK, is its first
/// set, read where it lies, and goes on unchanged -- a machine is not
/// recorded on it, and no set is made over it.
#[test]
fn a_project_s_one_pair_made_before_the_sets_is_kept_as_it_lies() {
    let at = project_without_gw_s_policy_key("secure-boot-pair");
    founded(&at);
    let project = at.join("atomos.project.keys");
    for file in ["secure-boot-pk.crt", "secure-boot-kek.crt"] {
        std::fs::remove_file(project.join(file)).expect("as the pair was made");
    }
    let pair = material_of(&project);
    let before = std::fs::read(at.join("atomos.project.vault")).expect("the vault");
    for more in [&[][..], &["--machine", "gw"], &["--machine", "gw", "-n"]] {
        let mut arguments = vec!["key", "create", "secure-boot"];
        arguments.extend_from_slice(more);
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(!ok, "{more:?}: {said}");
        assert!(
            said.contains("never made over one")
                || said.contains(
                    "holds the project's one Secure Boot db key pair, made before the key sets"
                ),
            "{more:?}: {said}"
        );
    }
    assert_eq!(material_of(&project), pair);
    assert!(!project.join("gw/secure-boot-enrolment.yaml").exists());
    assert_eq!(
        std::fs::read(at.join("atomos.project.vault")).expect("the vault"),
        before
    );
}

/// A project laid out before the db key's one place (M8.52): its pair in a
/// machine's directory, none above (class S; the review of projectdbkey,
/// finding 1). `atomos key create secure-boot`, rehearsed or not, makes no
/// set -- the machines' firmware trusts the pair -- and names the files and
/// where they go; moved up, the project has its pair.
#[test]
fn a_db_key_left_in_a_machine_s_directory_is_named_and_never_made_over() {
    let at = project_without_gw_s_policy_key("secure-boot-db-left");
    let project = at.join("atomos.project.keys");
    for file in ["secure-boot-pk.crt", "secure-boot-kek.crt"] {
        std::fs::remove_file(project.join(file)).expect("the layout before held none");
    }
    for half in ["secure-boot-db.key", "secure-boot-db.crt"] {
        moved(
            Name::path(&project.join(half)),
            Name::path(&project.join("gw").join(half)),
            Existing::Replaced,
        )
        .expect("kept as the layout before kept it");
    }
    for rehearsed in [false, true] {
        let mut arguments = vec!["key", "create", "secure-boot"];
        if rehearsed {
            arguments.push("-n");
        }
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(
            !ok && said.contains("no Secure Boot key set is made, as ")
                && said.contains("atomos.project.keys/gw/secure-boot-db.crt, ")
                && said.contains(
                    "atomos.project.keys/gw/secure-boot-db.key lies in a machine's directory, \
                     where nothing reads it"
                )
                && said.contains("Move the pair the machines' firmware trusts up into "),
            "{said}"
        );
        assert!(
            material_of(&project).iter().all(Option::is_none),
            "a key made over it: {said}"
        );
    }
    for half in ["secure-boot-db.key", "secure-boot-db.crt"] {
        moved(
            Name::path(&project.join("gw").join(half)),
            Name::path(&project.join(half)),
            Existing::Replaced,
        )
        .expect("moved up");
    }
    let (ok, said) = run(&at, &["key", "create", "secure-boot"], &[]);
    assert!(!ok && said.contains("never made over one"), "{said}");
}

/// The files of a Secure Boot key set, in order.
const SET_FILES: [&str; 4] = [
    "secure-boot-db.key",
    "secure-boot-db.crt",
    "secure-boot-pk.crt",
    "secure-boot-kek.crt",
];

/// The files of a Secure Boot key set in `keys`, each where it is there.
fn material_of(keys: &std::path::Path) -> Vec<Option<Vec<u8>>> {
    SET_FILES
        .into_iter()
        .map(|file| std::fs::read(keys.join(file)).ok())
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
            &["create", "secure-boot", "--recovery-key-file", "r"],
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
        (
            &["rotate", "workload-secret", "--recovery-key-file", "r"],
            "--recovery-key-file",
            "workload-secret",
        ),
        (
            &["rotate", "workload-secret", "--of", "x", "--at-once"],
            "--at-once",
            "workload-secret",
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

/// Partition of the project a workload's secret is rotated in (class P):
/// one with no vault is refused, saying so, before anything is asked --
/// the rotation itself is the unit tests' of `generations`.
#[test]
fn a_workload_s_secret_is_rotated_in_a_project_that_has_a_vault() {
    let at = project_without_gw_s_policy_key("workload-secret");
    let (ok, said) = run(&at, &["key", "rotate", "workload-secret"], &[]);
    assert!(!ok, "{said}");
    assert!(said.contains("there is no vault at"), "{said}");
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
            && says_whole(&said, "Would be signed by ada")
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
