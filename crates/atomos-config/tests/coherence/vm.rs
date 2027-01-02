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

/// A pool is as large as what its datasets reserve with room left: what
/// they promise of a pool just made stays below the share `atomos status`
/// warns from (REQ-STORAGE-317). An encrypted pool whose vault the
/// hypervisor unlocks keeps the device vault's 64 MiB beside the
/// journal's tenth, which 640 MiB holds only at 80 % and more: its least
/// is 677 MiB. Boundary-value analysis: the least accepted, a mebibyte
/// below it refused at the capacity's own line, with the least to write;
/// and the pool that writes no capacity, which a virtual machine's pool
/// needs: refused, told that it needs one and the least to write.
#[test]
fn a_pool_too_small_for_its_own_reservations_with_room_left_is_refused() {
    use atomos_config::error::Error;

    let encrypted = |capacity: &str| {
        format!(
            "{}vault:\n  unlock: hypervisor\n",
            VM.replace("disks: 1", "disks: 1\n    encrypted: true")
                .replace("capacity: 8GiB", &format!("capacity: {capacity}"))
        )
    };
    alone(&encrypted("677MiB")).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Err(Error::Contradiction(refused)) = alone(&encrypted("676MiB")) else {
        panic!("676MiB keeps its reservations at 80 % and more");
    };
    assert_eq!(refused.primary.field, "pools.capacity");
    assert_eq!(
        (refused.path.as_str(), refused.primary.location.line),
        (crate::common::projects::FILE, 4)
    );
    assert!(
        refused
            .problem
            .starts_with("the pool \"data\" is too small for what it keeps"),
        "{}",
        refused.problem
    );
    assert!(
        refused.problem.contains("held below 80 %"),
        "{}",
        refused.problem
    );
    assert!(
        refused
            .remedy
            .starts_with("write `capacity: 677MiB` at least"),
        "{}",
        refused.remedy
    );
    // The least written is one the check accepts, and the pool without a
    // vault keeps less: 640 MiB, the least of every pool, holds it.
    alone(&VM.replace("capacity: 8GiB", "capacity: 640MiB")).expect("a pool with no vault");
    // Written with no capacity, which a virtual machine's pool needs:
    // refused at its own entry, told so and the least it keeps its
    // reservations in with room left, above the least a pool is.
    let Err(Error::Contradiction(laid)) =
        alone(&encrypted("8GiB").replace("    capacity: 8GiB\n", ""))
    else {
        panic!("a virtual machine's pool with no capacity is refused");
    };
    assert_eq!(
        (laid.primary.field.as_str(), laid.primary.location.line),
        ("pools.name", 3)
    );
    assert_eq!(
        laid.primary.note,
        "written with no capacity, which a virtual machine's pool needs; the least it keeps \
         its reservations in with room left is 677MiB"
    );
    assert!(
        laid.remedy.starts_with("write `capacity: 677MiB` at least"),
        "{}",
        laid.remedy
    );
}

/// The journal is sized by its pool (decision 0100: no field), so the
/// least partition a virtual machine's pool is keeps it.
#[test]
fn the_least_partition_keeps_the_journal_s_tenth() {
    alone(&VM.replace("capacity: 8GiB", "capacity: 640MiB")).expect("a tenth fits the least");
}
