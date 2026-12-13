// SPDX-License-Identifier: Apache-2.0

//! The virtual machine target, its formats and its pools' sizes.

use super::VM;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_virtual_machine_with_its_pools_sized_at_the_image_is_valid() {
    let config = atomos_config::read("vm.yaml", VM).expect("a valid vm");
    assert_eq!(
        config.artefacts(),
        [atomos_config::schema::Artefact::Qcow2],
        "built as its disk when the file does not say"
    );
    // And the stateless one, with no storage at all.
    atomos_config::read("vm.yaml", "name: runner\ntarget: vm\n")
        .expect("a VM needs no data partition");
    // And one whose pool is encrypted, its keys reaching it as its vault
    // does, from the hypervisor: the machine makes the pool and its keys,
    // never the build (Q-370, Q-399).
    atomos_config::read(
        "vm.yaml",
        &format!(
            "{}vault:\n  unlock: hypervisor\n",
            VM.replace("disks: 1", "disks: 1\n      encrypted: true")
        ),
    )
    .expect("an encrypted pool on a virtual machine");
}

#[test]
fn each_target_takes_every_format_that_fits_it_at_once() {
    // A virtual machine as every disk a hypervisor takes, and the bare UKI
    // beside them (Q-085).
    let config = atomos_config::read(
        "vm.yaml",
        &format!("{VM}outputs: [qcow2, vmdk, vhd, raw, uki]\n"),
    )
    .expect("a vm built as every disk");
    assert_eq!(config.artefacts().len(), 5);
    // A real machine as its UKI and a boot stick, and one booted over the
    // network as a stick as well.
    for source in [
        "name: gw\noutputs: [uki, raw]\n",
        "name: gw\ntarget: network_boot\noutputs: [uki, raw]\n",
    ] {
        atomos_config::read("gw.yaml", source).unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn a_target_nobody_wrote_is_said_rather_than_pointed_at() {
    // A default has no line. Pointing at line 1 sent the reader to whatever
    // was there -- a comment, the schema -- so the problem says it instead.
    let c = expect_contradiction(&VM.replace("target: vm\n", ""));
    assert!(c.related.is_empty(), "{c}");
    assert!(
        c.problem
            .contains("`target` is not written, so it is installation"),
        "{}",
        c.problem
    );
    let c = expect_contradiction(&VM.replace("target: vm\n", "target: installation\n"));
    assert_eq!(c.related.len(), 1, "a written target is pointed at: {c}");
    assert!(!c.problem.contains("not written"), "{}", c.problem);

    let c = expect_contradiction("name: gw\noutputs: [qcow2]\n");
    assert!(c.related.is_empty(), "{c}");
    assert!(c.problem.contains("not written"), "{}", c.problem);
}

#[test]
fn what_would_make_a_virtual_machine_contradict_itself_is_refused() {
    use std::fmt::Write as _;

    use atomos_config::error::Error;

    // Sixteen more beside the one there is.
    let seventeen = (0..16).fold("      subvolumes:\n".to_owned(), |mut out, i| {
        let _ = write!(
            out,
            "        - name: extra{i}\n          path: /srv/extra{i}\n"
        );
        out
    });

    for (source, says) in [
        (
            VM.replace("target: vm\n", ""),
            "sizes for a virtual machine's disk",
        ),
        (
            VM.replace(
                "      size: 8GiB\n",
                "      size: 8GiB\n    - pool: logs\n      size: 1GiB\n",
            ),
            "a pool that does not exist",
        ),
        (
            VM.replace("vm:\n  pools:\n    - pool: data\n      size: 8GiB\n", ""),
            "has no size",
        ),
        (VM.replace("disks: 1", "disks: 2"), "more than one disk"),
        // What the build cannot make of the pool it makes (Q-118).
        (
            VM.replace("      subvolumes:\n", &seventeen),
            "more subvolumes than a virtual machine's pool",
        ),
        // Its disk is the build's, attached as one of the machine's own: it
        // is never on one anybody can take out (Q-370).
        (
            VM.replace("disks: 1", "disks: 1\n      external: true"),
            "the hypervisor attaches as one of the machine's own",
        ),
        (format!("{VM}outputs: [uki]\n"), "asked for no disk"),
        (
            format!("{VM}outputs: [qcow2, live_installer]\n"),
            "asked for an installer",
        ),
        ("name: gw\noutputs: [qcow2]\n".to_owned(), "not virtual"),
        ("name: gw\noutputs: [uki, vmdk]\n".to_owned(), "not virtual"),
        (
            "name: gw\ntarget: network_boot\noutputs: [vhd]\n".to_owned(),
            "not virtual",
        ),
    ] {
        let error = match atomos_config::read("vm.yaml", &source) {
            Err(error @ (Error::Contradiction(_) | Error::Invalid(_))) => error,
            other => panic!("expected a refusal for:\n{source}\ngot {other:?}"),
        };
        assert!(error.to_string().contains(says), "{error}\nfor:\n{source}");
    }
}

#[test]
fn a_pool_s_size_is_large_enough_for_a_filesystem_and_small_enough_for_a_disk() {
    use atomos_config::error::Error;

    let Err(Error::Parse { message, .. }) =
        atomos_config::read("vm.yaml", &VM.replace("size: 8GiB", "size: 8GB"))
    else {
        panic!("8GB is no size");
    };
    assert!(message.contains("a size"), "{message}");
    for (size, problem) in [
        ("64MiB", "smaller than a pool can be"),
        ("511MiB", "smaller than a pool can be"),
        // Past what a qcow2 disk can be and still be opened.
        ("1025TiB", "larger than a virtual machine's disk"),
    ] {
        let source = VM.replace("size: 8GiB", &format!("size: {size}"));
        let Err(Error::Invalid(invalid)) = atomos_config::read("vm.yaml", &source) else {
            panic!("{size} should be refused");
        };
        assert_eq!(invalid.field, "vm.pools.size");
        assert!(invalid.problem.contains(problem), "{}", invalid.problem);
    }
}

/// The floor under a pool's size holds what the first pool keeps (Q-287)
/// beside what ZFS keeps back of it: the larger of a thirty-second and
/// 128 MiB, at most half -- `spa_slop_shift` and `spa_min_slop` of OpenZFS
/// 2.4 -- twice over.
#[test]
fn the_smallest_pool_holds_what_the_first_pool_keeps_twice_over() {
    use atomos_config::schema::storage::KEYRING_RESERVATION;
    use atomos_config::schema::vm::MINIMUM_POOL;

    // What ZFS keeps back of a pool of `bytes`: its slop space.
    let kept_back = |bytes: u64| {
        let slop = (bytes / 32).max(128 << 20);
        slop.min(bytes / 2)
    };
    let kept = KEYRING_RESERVATION + MINIMUM_POOL / 10;
    assert!(
        MINIMUM_POOL - kept_back(MINIMUM_POOL) >= 2 * kept,
        "{} and {kept}",
        kept_back(MINIMUM_POOL)
    );
    // And no smaller: at half the floor it is not twice over.
    let half = MINIMUM_POOL / 2;
    assert!(half - kept_back(half) < 2 * (KEYRING_RESERVATION + half / 10));
    // ZFS's own least, 64 MiB, far under it.
    const { assert!(MINIMUM_POOL >= 64 << 20) };
}

#[test]
fn a_size_on_a_virtual_machine_with_no_pools_says_there_are_none() {
    use atomos_config::error::Error;

    let Err(Error::Invalid(invalid)) = atomos_config::read(
        "vm.yaml",
        "name: runner\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 8GiB\n",
    ) else {
        panic!("a size for a pool that is not there");
    };
    assert_eq!(invalid.field, "vm.pools.pool");
    assert!(
        invalid.expected.contains("there are none"),
        "{}",
        invalid.expected
    );
}
