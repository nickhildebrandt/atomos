// SPDX-License-Identifier: Apache-2.0

//! `atomos key rotate` from the outside: a key the project derives made
//! anew by its kind or its entry, what it issued made anew under it, and
//! what is to be built again said; a secret a person put in, or a kind no
//! machine of the project needs, refused before anything is asked; and a
//! successor's removal of the one gone told the command that makes each
//! anew, read from the file as the removal leaves it (D-20261229-2152-16,
//! -17).

use crate::{
    ADA, PHRASE, Workspace, as_its_bench, common, gw_with_a_tunnel, project_of_gw, pushed_on, run,
    stored,
};

pub(super) fn rotation_makes_a_derived_key_anew_and_says_what_is_to_be_built_again() {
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

/// Verifies: REQ-IDENTITY-329. Technique: scenario. Oracle: specification.
///
/// Ada's key is gone, the recovery key admitted bert as her successor, and
/// bert removes her (D-20261229-2152-17): every key she could read is said
/// with the command that makes it anew -- the project's derived keys read
/// from its file as the removal leaves it, of one administrator, since the
/// file before, of two persons without a plane, is one no machine reads
/// (D-20261229-2152-16).
pub(super) fn a_successor_removing_the_one_gone_is_told_how_each_derived_key_is_made_anew() {
    // A project without a plane -- gw provides nothing -- whose gw takes
    // pushed versions: its receiver's key is one the project derives.
    let at = project_of_gw("successor-rotations");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let (ok, said) = stored(
        &at,
        &["vault", "set", "gw.atomos.yaml", "pppoe-isp"],
        (PHRASE, "hunter2"),
    );
    assert!(ok, "{said}");
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(
        &at,
        &["--yes", "key", "rotate", "receiver", "--of", "gw"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    std::fs::remove_file(common::administrator_key(&at)).expect("ada's key gone");
    let bert = at.join(".bert/id_atomos");
    common::asks(&at, &bert, "bert", PHRASE);
    let fingerprint = common::opened(&bert)
        .public()
        .expect("public")
        .fingerprint();
    let (ok, said) = common::run_as(
        &at,
        &bert,
        &[
            "admin",
            "add",
            "bert",
            "--recovery",
            "--recovery-key-file",
            &paper,
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    // Two persons without a plane: the file before the removal is one no
    // machine reads.
    let file = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &file)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let second = atomos_config::project::administration::beyond_the_one(&read, None);
    assert_eq!(
        second.map(|second| (second.one, second.second)),
        Some(("ada".to_owned(), "bert".to_owned())),
        "{file}"
    );
    let again = at.join("paper-again.txt").display().to_string();
    let (ok, said) = common::run_as(
        &at,
        &bert,
        &[
            "admin",
            "remove",
            "ada",
            "--rotate-recovery",
            "--recovery-key-output",
            &again,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Administrator removed"), "{said}");
    assert!(
        common::says_whole(
            &said,
            "made by atomos: `atomos key rotate receiver --of gw`"
        ) && !common::says_whole(&said, "they do not read now"),
        "{said}"
    );
}

pub(super) fn the_root_made_anew_makes_each_machine_s_telemetry_certificate_anew_under_it() {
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

pub(super) fn a_backup_s_keys_are_made_anew_by_their_entries_with_their_public_halves() {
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

pub(super) fn a_project_that_derives_nothing_has_nothing_to_rotate() {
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
