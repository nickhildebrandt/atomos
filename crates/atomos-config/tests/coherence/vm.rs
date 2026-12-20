// SPDX-License-Identifier: Apache-2.0

//! The virtual machine target, its formats and its pools' sizes.

use super::VM;
use crate::common::projects::alone;

#[test]
fn a_virtual_machine_whose_pools_are_sized_is_valid() {
    let config = alone(VM).expect("a valid vm");
    assert_eq!(
        config.artefacts(),
        [atomos_config::schema::Artefact::Qcow2],
        "built as the disk its file names"
    );
    // And the stateless one, with no storage at all.
    alone("target: vm\noutputs: [qcow2]\n").expect("a VM needs no data partition");
    // And one whose pool is encrypted, its keys reaching it as its vault
    // does, from the hypervisor: the machine makes the pool and its keys,
    // never the build (Q-370, Q-399).
    alone(&format!(
        "{}vault:\n  unlock: hypervisor\n",
        VM.replace("disks: 1", "disks: 1\n    encrypted: true")
    ))
    .expect("an encrypted pool on a virtual machine");
}

#[test]
fn each_target_takes_every_format_that_fits_it_at_once() {
    // A virtual machine as every disk a hypervisor takes, and the bare UKI
    // beside them (Q-085).
    let config = alone(&VM.replace("outputs: [qcow2]", "outputs: [qcow2, vmdk, vhd, raw, uki]"))
        .expect("a vm built as every disk");
    assert_eq!(config.artefacts().len(), 5);
    // A real machine as its UKI alone, which follows from its target: its
    // disks and its medium are the installer's (decision 0133).
    let config = alone("").unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(config.artefacts(), [atomos_config::schema::Artefact::Uki]);
}

#[test]
fn what_would_make_a_virtual_machine_contradict_itself_is_refused() {
    use std::fmt::Write as _;

    use atomos_config::error::Error;

    // Sixteen more beside the one there is.
    let seventeen = (0..16).fold("    datasets:\n".to_owned(), |mut out, i| {
        let _ = write!(out, "      - name: extra{i}\n        path: /srv/extra{i}\n");
        out
    });

    for (source, says) in [
        (
            VM.replace("target: vm\noutputs: [qcow2]\n", ""),
            "sizes for a virtual machine's disk",
        ),
        (VM.replace("    capacity: 8GiB\n", ""), "has no capacity"),
        (VM.replace("disks: 1", "disks: 2"), "more than one disk"),
        // What the build cannot make of the pool it makes (Q-118).
        (
            VM.replace("    datasets:\n", &seventeen),
            "more datasets than a virtual machine's pool",
        ),
        // Its disk is the build's, attached as one of the machine's own: it
        // is never on one anybody can take out (Q-370).
        (
            VM.replace("disks: 1", "disks: 1\n    external: true"),
            "the hypervisor attaches as one of the machine's own",
        ),
        (
            VM.replace("outputs: [qcow2]", "outputs: [uki]"),
            "disk's format is not written",
        ),
        ("outputs: [qcow2]\n".to_owned(), "not virtual"),
        ("outputs: [raw, vmdk]\n".to_owned(), "not virtual"),
        ("outputs: [raw]\n".to_owned(), "not virtual"),
        (
            "target: installation\noutputs: [vhd]\n".to_owned(),
            "not virtual",
        ),
    ] {
        let error = match alone(&source) {
            Err(error @ (Error::Contradiction(_) | Error::Invalid(_))) => error,
            other => panic!("expected a refusal for:\n{source}\ngot {other:?}"),
        };
        assert!(
            error.to_string().contains(says),
            "{}\nfor:\n{source}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_pool_s_size_is_large_enough_for_a_filesystem_and_small_enough_for_a_disk() {
    use atomos_config::error::Error;

    let Err(Error::Parse { message, .. }) = alone(&VM.replace("capacity: 8GiB", "capacity: 8GB"))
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
        let source = VM.replace("capacity: 8GiB", &format!("capacity: {size}"));
        let Err(Error::Invalid(invalid)) = alone(&source) else {
            panic!("{size} should be refused");
        };
        assert_eq!(invalid.field, "pools.capacity");
        assert!(invalid.problem.contains(problem), "{}", invalid.problem);
    }
}

/// The floor under a pool's size holds what the first pool keeps (Q-287)
/// twice over, a tenth of the pool for the journal and the runtime vault's
/// 64 MiB, in what OpenZFS leaves of it: whole metaslabs, less its slop and
/// the pool's metadata ([`atomos_config::schema::storage::reservable`]).
#[test]
fn the_smallest_pool_holds_what_the_first_pool_keeps_twice_over() {
    use atomos_config::schema::storage::{KEYRING_RESERVATION, pool_size, reservable};
    use atomos_config::schema::vm::MINIMUM_POOL;

    // A virtual machine's pool is one partition: one top-level device.
    let kept = |partition: u64| KEYRING_RESERVATION + pool_size(partition, 1) / 10;
    assert!(
        reservable(MINIMUM_POOL, 1) >= 2 * kept(MINIMUM_POOL),
        "{} and {}",
        reservable(MINIMUM_POOL, 1),
        kept(MINIMUM_POOL)
    );
    // And no smaller: at half the floor it is not twice over.
    let half = MINIMUM_POOL / 2;
    assert!(reservable(half, 1) < 2 * kept(half));
    // ZFS's own least, 64 MiB, far under it.
    const { assert!(MINIMUM_POOL >= 64 << 20) };
}

/// The journal is sized by its pool (decision 0100: no field), so the
/// least partition a virtual machine's pool is keeps it.
#[test]
fn the_least_partition_keeps_the_journal_s_tenth() {
    alone(&VM.replace("capacity: 8GiB", "capacity: 512MiB")).expect("a tenth fits the least");
}
