// SPDX-License-Identifier: Apache-2.0

//! The virtual machine target and its pools' sizes.

use super::VM;
use crate::common::projects::alone;

#[test]
fn a_virtual_machine_whose_pools_are_sized_is_valid() {
    alone(VM).expect("a valid vm");
    // And the stateless one, with no storage at all.
    alone("target: vm\n").expect("a VM needs no data partition");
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
fn what_would_make_a_virtual_machine_contradict_itself_is_refused() {
    use atomos_config::error::Error;

    for (source, says) in [
        (
            VM.replace("target: vm\n", ""),
            "sizes for a virtual machine's disk",
        ),
        (VM.replace("    capacity: 8GiB\n", ""), "has no capacity"),
        (VM.replace("disks: 1", "disks: 2"), "more than one disk"),
        // Its disk is the installer's, attached as one of the machine's own:
        // it is never on one anybody can take out (Q-370).
        (
            VM.replace("disks: 1", "disks: 1\n    external: true"),
            "the hypervisor attaches as one of the machine's own",
        ),
    ] {
        let error = match alone(&source) {
            Err(error @ (Error::Contradiction(_) | Error::Invalid(_))) => error,
            other => panic!("expected a refusal for:\n{source}\ngot {other:?}"),
        };
        assert!(
            error.to_string().contains(says),
            "{}\nfor:\n{source}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_size_that_is_no_size_is_refused_as_one() {
    use atomos_config::error::Error;

    let Err(Error::Parse { message, .. }) = alone(&VM.replace("capacity: 8GiB", "capacity: 8GB"))
    else {
        panic!("8GB is no size");
    };
    assert!(message.contains("a size"), "{message}");
}

/// The bounds of a virtual machine's pools, at each side of each: the least
/// partition a pool is, 640 MiB (Q-287, Q-509, the floor's own test below), and a
/// pebibyte for all of them together, what a qcow2 disk QEMU opens holds
/// beside its ESP, the system's two slots and its table (decisions 0061,
/// 0141). Boundary-value analysis: the
/// bound accepted, a byte past it refused -- and the refusal says the bound
/// as the field writes it, the one a person then writes.
#[test]
fn a_pool_s_size_is_held_to_its_bounds_and_the_refusal_names_them() {
    use atomos_config::error::Error;

    let two = |data: &str, more: &str| {
        format!(
            "{}  - name: more\n    capacity: {more}\n    disks: 1\n    \
             datasets:\n      - name: kept\n        path: /srv/kept\n",
            VM.replace("capacity: 8GiB", &format!("capacity: {data}"))
        )
    };
    let least = VM.replace("capacity: 8GiB", "capacity: 640MiB");
    let a_pebibyte = two("1048575GiB", "1GiB");
    for source in [&least, &a_pebibyte] {
        alone(source)
            .unwrap_or_else(|error| panic!("{}\nfor:\n{source}", atomos_error::said(&error)));
    }
    for (source, problem, bound) in [
        (
            VM.replace("capacity: 8GiB", "capacity: 671088639B"),
            "smaller than a pool can be",
            "640MiB",
        ),
        (
            VM.replace("capacity: 8GiB", "capacity: 64MiB"),
            "smaller than a pool can be",
            "640MiB",
        ),
        (
            two("1048575GiB", "1073741825B"),
            "larger than a virtual machine's disk",
            "1024TiB",
        ),
        (
            VM.replace("capacity: 8GiB", "capacity: 1025TiB"),
            "larger than a virtual machine's disk",
            "1024TiB",
        ),
    ] {
        let Err(Error::Invalid(invalid)) = alone(&source) else {
            panic!("should be refused:\n{source}");
        };
        assert_eq!(invalid.field, "pools.capacity");
        assert!(invalid.problem.contains(problem), "{}", invalid.problem);
        assert!(
            invalid
                .expected
                .starts_with("at least 640MiB, and 1024TiB at most for all the pools together"),
            "{}",
            invalid.expected
        );
        assert!(invalid.remedy.contains(bound), "{}", invalid.remedy);
        // The floor of every pool alone: what the pool that keeps the
        // journal needs beside it is the least its own refusal names
        // (a_virtual_machine_s_state_pool_holds_what_it_keeps_below_its_room_watch_s_bound),
        // never a second figure here.
        if problem.starts_with("smaller") {
            assert!(
                invalid.remedy.contains("refused naming its own least")
                    && !invalid.remedy.contains("device vault"),
                "{}",
                invalid.remedy
            );
        }
    }
}

/// What a refusal offers as examples is what the check accepts: each size the
/// expectation lists after its bounds, written as the pool's capacity, makes
/// a valid machine. An invariant between the message and the check, so that
/// moving a bound cannot leave an example behind that is itself refused.
#[test]
fn every_example_a_refusal_offers_is_a_size_the_check_accepts() {
    use atomos_config::error::Error;

    let Err(Error::Invalid(invalid)) = alone(&VM.replace("capacity: 8GiB", "capacity: 64MiB"))
    else {
        panic!("64MiB should be refused");
    };
    let (_, examples) = invalid
        .expected
        .rsplit_once(": ")
        .expect("the bounds, then the examples");
    let examples: Vec<&str> = examples.split(", ").collect();
    assert_eq!(examples.len(), 3, "{}", invalid.expected);
    for example in examples {
        alone(&VM.replace("capacity: 8GiB", &format!("capacity: {example}")))
            .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
    }
}

/// The floor under a pool's size holds what the first pool keeps (Q-287):
/// the journal's tenth of the pool and the room of journald's writes above
/// it, and the device vault's 64 MiB, beside the most headroom a medium
/// asks (Q-509), in what OpenZFS leaves of it: whole metaslabs, less its
/// slop and the pool's metadata
/// ([`atomos_config::schema::storage::reservable`]).
#[test]
fn the_smallest_pool_holds_what_the_first_pool_keeps() {
    use atomos_config::schema::storage::{KEYRING_RESERVATION, pool_room, pool_size, reservable};
    use atomos_config::schema::vm::MINIMUM_POOL;
    use atomos_hardware::headroom;
    use atomos_journal::room::{TESTED_JOURNALS, reservation};

    // A virtual machine's pool is one partition: one top-level device.
    let kept = |partition: u64| {
        KEYRING_RESERVATION
            + reservation(pool_size(partition, 1), TESTED_JOURNALS)
            + headroom::bytes(pool_room(partition, 1), headroom::MOST)
    };
    assert!(
        reservable(MINIMUM_POOL, 1) >= kept(MINIMUM_POOL),
        "{} and {}",
        reservable(MINIMUM_POOL, 1),
        kept(MINIMUM_POOL)
    );
    // ZFS's own least, 64 MiB, far under it.
    const { assert!(MINIMUM_POOL >= 64 << 20) };
}

/// The journal is sized by its pool (decision 0100: no field), so the
/// least partition a virtual machine's pool is keeps it.
#[test]
fn the_least_partition_keeps_the_journal_s_tenth() {
    alone(&VM.replace("capacity: 8GiB", "capacity: 640MiB")).expect("a tenth fits the least");
}

/// Verifies: REQ-STORAGE-102, REQ-STORAGE-119. Technique: boundary value
/// analysis. Oracle: specification.
///
/// A virtual machine's state pool is held to the least its member is
/// (`Config::least_member`): what it reserves -- the journal's room, the
/// device vault's and the services' places -- beside its headroom, below
/// its room watch's bound at its first start (Q-287, Q-296, Q-509).
/// Boundary-value analysis: the least accepted, a mebibyte under it
/// refused, and the refusal names the least as the field writes it.
#[test]
fn a_virtual_machine_s_state_pool_holds_what_it_keeps_below_its_room_watch_s_bound() {
    use atomos_config::error::Error;
    use atomos_config::schema::vm::MINIMUM_POOL;

    const MIB: u64 = 1 << 20;
    let vaulted = |capacity: &str| {
        format!(
            "{}vault:\n  unlock: hypervisor\n",
            VM.replace("disks: 1", "disks: 1\n    encrypted: true")
                .replace("capacity: 8GiB", &format!("capacity: {capacity}"))
        )
    };
    let least = alone(&vaulted("8GiB"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .least_member("data");
    // A device vault beside the journal takes the least past the floor of
    // every pool: the bound below is this rule's, not the floor's.
    assert!(least > MINIMUM_POOL, "{least}");
    assert!(least.is_multiple_of(MIB));
    let written = format!("{}MiB", least / MIB);
    alone(&vaulted(&written)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let under = vaulted(&format!("{}MiB", least / MIB - 1));
    let Err(Error::Contradiction(refused)) = alone(&under) else {
        panic!("should be refused:\n{under}");
    };
    assert_eq!(refused.primary.field, "pools.capacity");
    assert!(
        refused
            .problem
            .contains("smaller than what the machine keeps on it"),
        "{}",
        refused.problem
    );
    assert!(
        refused.remedy.contains(&format!("`capacity: {written}`")),
        "{}",
        refused.remedy
    );
}
