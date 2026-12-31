// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-ENV-10, REQ-ENV-30. Technique: fuzz. Oracle: invariant.
//! The judgement of a map by the map service (`atomos_idmap::judgement`),
//! which is equivalent to root if it errs: whatever extents any person's
//! process asks, as the service's call reads them. The input is the kind of
//! ids, its first byte, and then the extents, twelve bytes each -- the
//! first id inside, the first outside and the count, big-endian -- asked of
//! a caller, user and group 1000, whose range is recorded in both files.
//! Every map is judged or refused, never a panic; a map judged is the map
//! asked, one-to-one inside and outside, each extent the caller's own id
//! alone or within the range, never the machine's root, of no more extents
//! than the kernel takes, and its text within the kernel's one write; a
//! refusal of an extent names one of the map's.
//!
//! Checksums: none.

use atomos_idmap::judgement::{Caller, Map, Recorded, Texts};
use atomos_idmap_interface::refusal::{LONGEST_MAP, Refusal};
use atomos_syscall_process::thread::{Extent, Ids, MOST_EXTENTS, map_text};

/// The caller's range's first id, and how many it holds.
const FIRST: u64 = 1_879_048_192;
const COUNT: u64 = 65_536;

/// Whether `a` and `b` share an id, `count_a` and `count_b` of them.
fn overlap(a: u32, count_a: u32, b: u32, count_b: u32) -> bool {
    let (a, b) = (u64::from(a), u64::from(b));
    a < b + u64::from(count_b) && b < a + u64::from(count_a)
}

/// One run: the input's extents judged as the caller's map of its kind.
fn exercise(data: &[u8]) {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    let ids = if kind & 1 == 0 { Ids::Users } else { Ids::Groups };
    let extents: Vec<Extent> = rest
        .chunks_exact(12)
        .map(|chunk| {
            let number = |at: usize| {
                u32::from_be_bytes([chunk[at], chunk[at + 1], chunk[at + 2], chunk[at + 3]])
            };
            Extent {
                inside: number(0),
                outside: number(4),
                count: number(8),
            }
        })
        .collect();
    let ranges = format!("ada:{FIRST}:{COUNT}\n");
    let caller = Caller::new(1000, 1000);
    let Ok(recorded) = Recorded::read(
        caller,
        Texts {
            nsswitch: "",
            passwd: "ada:x:1000:1000::/home/ada:/bin/sh\n",
            subuid: &ranges,
            subgid: &ranges,
        },
    ) else {
        panic!("the caller's range is recorded");
    };
    match Map::judged(caller, &recorded, ids, extents.clone()) {
        Ok(map) => {
            let written = map.extents();
            assert_eq!(written, &extents[..], "the map judged is the map asked");
            assert!(!written.is_empty() && written.len() <= MOST_EXTENTS);
            assert!(map_text(written).len() <= LONGEST_MAP);
            for (index, one) in written.iter().enumerate() {
                assert!(one.outside != 0, "never the machine's root");
                let last = u64::from(one.outside) + u64::from(one.count) - 1;
                let own = one.count == 1 && one.outside == 1000;
                let ranged = u64::from(one.outside) >= FIRST && last < FIRST + COUNT;
                assert!(own || ranged, "the caller's own id or their range");
                for other in &written[..index] {
                    assert!(!overlap(one.inside, one.count, other.inside, other.count));
                    assert!(!overlap(one.outside, one.count, other.outside, other.count));
                }
            }
        }
        Err(Refusal::Extent { index, .. }) => {
            assert!(index < extents.len(), "a refused extent is the map's");
        }
        Err(Refusal::Map(_)) => {}
        Err(other) => panic!("a judgement refuses an extent or the map, not {other:?}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
