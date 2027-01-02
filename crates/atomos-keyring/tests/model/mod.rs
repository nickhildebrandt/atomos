// SPDX-License-Identifier: Apache-2.0

//! The device vault's model (Q-335): generated sequences of keeps, faults
//! and power cuts, after each of which the vault holds exactly what a map
//! holds; and its breaker, a cut that leaves the file half written.

use std::path::Path;

use atomos_keyring::device_vault::{self, Place};
use atomos_secret::Buffer;
use atomos_vault::Vault;

use super::{Fault, a_vault, directory};
use crate::cut::{cut_off, torn};
use crate::holding::holds_exactly;
use crate::made::{anchor_at, opened_or_made};

/// What befalls a keep among a model's steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Befalls {
    /// Nothing: it is kept.
    Nothing,
    /// A fault fails its write.
    Fault(Fault),
    /// The machine's power is cut once the keep began writing, and it
    /// starts again: the file as a cut at any step of its replacement
    /// leaves it (REQ-FILE-1) -- the old one, where the cut came before the
    /// new one had its name, a staging file of the new beside it where the
    /// file system has no unnamed files (`replacement::STAGING_PREFIX`),
    /// or the new one -- and what the keyring held gone with its memory.
    Cut {
        /// Whether the new file had its name.
        named: bool,
        /// Whether a staging file is left beside the old one.
        staged: bool,
    },
}

/// A step of the device vault's model: the entries a keep hands over, each
/// a name's index and its bytes, and what befalls it.
type Stepped = (Vec<(usize, Vec<u8>)>, Befalls);

/// Verifies: REQ-VAULT-57, REQ-TEST-271. Technique: state-transition, property, fault-injection. Oracle: invariant.
///
/// The invariant: the device vault holds what its model, a map, holds,
/// after every step. A sequence that fails is kept beside this file, and
/// tried first by every later run.
#[test]
fn what_is_held_is_always_what_was_last_written() {
    // Its own count of cases, as CASES says why.
    let kept = atomos_testkit::properties::with_cases_beside(CASES, file!());
    held_through(cut_off, kept).expect("every run holds exactly what was last written");
}

/// Verifies: REQ-TEST-271. Technique: fault-injection, property. Oracle: invariant.
///
/// The model's breaker: a cut that leaves the device vault's file half
/// written -- a write in place, as no replacement leaves it -- fails the
/// model's invariant, in a run of generated sequences and in the fewest
/// steps a run draws: one keep, cut. The fewest is asked of the model
/// directly, not of proptest's shrinking, which deletes a sequence's steps
/// in one pass and so finds a local least, never surely the least (proptest
/// 1.12's `VecValueTree::simplify`). The sequence the run finds is not
/// kept: it is the breaker's, not the product's.
#[test]
fn a_cut_that_leaves_the_vault_half_written_fails_the_model_in_one_step() {
    // Its own count of cases, as CASES says why; the failing sequence as
    // drawn, unshrunk.
    let mut unshrunk = atomos_testkit::properties::with_cases_unkept(CASES);
    unshrunk.max_shrink_iters = 0;
    let failed = held_through(torn, unshrunk).expect_err("a half-written vault fails the model");
    let proptest::test_runner::TestError::Fail(why, steps) = failed else {
        panic!("not a failing sequence: {failed:?}");
    };
    assert!(
        steps
            .iter()
            .any(|(_, befalls)| matches!(befalls, Befalls::Cut { .. })),
        "{steps:?}: {why}"
    );
    let one_keep_cut = vec![(
        vec![(0, b"a host key".to_vec())],
        Befalls::Cut {
            named: false,
            staged: false,
        },
    )];
    assert!(stepped_through(&a_vault(), torn, one_keep_cut).is_err());
}

/// The cases a run of the model takes, its own count rather than its
/// tier's (§5d rule 34).
// Each step writes the device vault and flushes it twice, and opens it
// again: 64 runs of up to 11 steps hold the property within the bound.
const CASES: u32 = 64;

/// The device vault's model run over generated sequences of steps, each
/// cut by `cut` where a power cut befalls it, by `configuration`.
fn held_through(
    cut: fn(&Path, &[u8], bool, bool),
    configuration: proptest::test_runner::Config,
) -> Result<(), proptest::test_runner::TestError<Vec<Stepped>>> {
    // Property over generated runs of keeps -- each of one entry or of
    // several at once, of new names and of names held, some of them failing
    // to be written at generated steps, both ways a write fails (a full
    // pool among them, as a write refused: its ENOSPC is tests/full.rs's),
    // and some cut by a power cut after a whole keep, the file left in each
    // of REQ-FILE-1's three outcomes -- the old content, the new under its
    // name, or the old beside the new staged -- and started again (the
    // writer's own steps are not cut here: they are the replacement's own
    // tests'): the model is a map, changed only by a keep that succeeds or
    // whose new file had its name when the power went, and after every
    // step the device vault held and the file on the pool, opened again,
    // both hold exactly the model (decision 0033; Q-335; Q-643, never
    // exempt); the start after a cut opens it whatever the cut left beside
    // it, and keeps on from it.
    use proptest::prelude::{Just, any, prop_oneof};
    use proptest::strategy::Strategy as _;
    use proptest::test_runner::TestRunner;

    let vault = a_vault();
    let step = (
        proptest::collection::vec(
            (
                0..NAMES.len(),
                proptest::collection::vec(proptest::num::u8::ANY, 1..48),
            ),
            1..4,
        ),
        prop_oneof![
            3 => Just(Befalls::Nothing),
            2 => Just(Befalls::Fault(Fault::Unwritable)),
            2 => (any::<bool>(), any::<bool>())
                .prop_map(|(named, staged)| Befalls::Cut { named, staged }),
        ],
    );
    let mut runner = TestRunner::new(configuration);
    runner.run(&proptest::collection::vec(step, 1..12), |steps| {
        stepped_through(&vault, cut, steps)
    })
}

/// The names the device vault's model keeps entries under.
const NAMES: [&str; 3] = ["ssh_host_ed25519_key", "peer_certificate", "peer_key"];

/// The device vault's model run over `steps`, each cut by `cut` where a
/// power cut befalls it: an error where the vault, or the file opened
/// again, does not hold exactly what the model does after a step.
fn stepped_through(
    vault: &Vault,
    cut: fn(&Path, &[u8], bool, bool),
    steps: Vec<Stepped>,
) -> Result<(), proptest::test_runner::TestCaseError> {
    use std::collections::BTreeMap;

    use proptest::test_runner::TestCaseError;

    let temporary = directory("runs");
    let file = temporary.path().join(device_vault::FILE);
    let open = || {
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            vault,
            None,
        )
        .map(|(kept, _)| kept)
    };
    let mut kept = open().expect("made");
    let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (entries, befalls) in steps {
        let secrets: Vec<(&str, Buffer)> = entries
            .iter()
            .map(|(at, bytes)| (NAMES[*at], Buffer::from(bytes.as_slice())))
            .collect();
        let handed: Vec<(&str, &Buffer)> = secrets
            .iter()
            .map(|(name, secret)| (*name, secret))
            .collect();
        if let Befalls::Fault(fault) = befalls {
            fault.injected(&file);
        }
        let before = std::fs::read(&file).expect("the device vault's file");
        let anchor = anchor_at(&file);
        let anchored_before = std::fs::read(&anchor).expect("its anchor");
        let outcome = kept.keep(&handed);
        let kept_now = match (befalls, outcome) {
            (Befalls::Fault(fault), outcome) => {
                fault.lifted(&file);
                proptest::prop_assert!(
                    outcome.is_err(),
                    "{:?} was kept through {:?}",
                    entries,
                    fault
                );
                false
            }
            (Befalls::Nothing, Ok(())) => true,
            (Befalls::Cut { named, staged }, Ok(())) => {
                cut(&file, &before, named, staged);
                // A cut before the new file had its name came before its
                // raise, too: the anchor as it was.
                if !named {
                    std::fs::write(&anchor, &anchored_before).expect("its anchor as it was");
                }
                kept = open().map_err(|failure| {
                    TestCaseError::fail(format!(
                        "the start after a cut ({befalls:?}): {}",
                        atomos_error::said(&failure)
                    ))
                })?;
                named
            }
            (_, Err(failure)) => {
                return Err(TestCaseError::fail(atomos_error::said(&failure)));
            }
        };
        if kept_now {
            // In order: a name given twice holds the later.
            for (at, bytes) in entries {
                model.insert(NAMES[at].to_owned(), bytes);
            }
        }
        let reopened =
            open().map_err(|failure| TestCaseError::fail(atomos_error::said(&failure)))?;
        if !holds_exactly(&kept, &model) || !holds_exactly(&reopened, &model) {
            return Err(TestCaseError::fail(format!(
                "held {kept:?}, written {reopened:?}, the model {:?}",
                model.keys().collect::<Vec<_>>()
            )));
        }
    }
    Ok(())
}
