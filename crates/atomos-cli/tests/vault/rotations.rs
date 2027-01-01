// SPDX-License-Identifier: Apache-2.0

//! The keys a project derives, made anew (`atomos key rotate`): a derived
//! key rotated and what is to be built again said, and a successor's
//! removal of the one gone told the command that makes each anew, read
//! from the file as the removal leaves it (D-20261229-2152-16, -17).

use super::common::{self, PHRASE, run, stored};
use super::{ADA, as_its_bench, gw_with_a_tunnel, project_of_gw, pushed_on};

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
        &["key", "create", "recovery", "--recovery-key-file", &paper],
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
            "--recovery-key-file",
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
