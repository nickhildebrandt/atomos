// SPDX-License-Identifier: Apache-2.0

//! The copy cut at every step it takes, on a model of a file system's
//! durability (`common::model`): by the process dying there, the page
//! cache surviving; by a power loss there, only what was synced
//! surviving; and by the session's end there, the work stopping in
//! order. After each, the service's start reads the journal and goes on,
//! as recovery does. The oracle is the requirement itself: at the cut, no
//! source's name in the destination holds anything but nothing or the
//! whole of what it names -- the source, or what it replaces -- and once
//! the work went on to its end, every source's copy is whole under its
//! name and nothing of the staging is left.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_operations::copying::{self, Control, End, Settings, Task};
use atomos_operations::journal::{self, Boot, Outcome, Owner};
use atomos_operations::recovery;
use atomos_operations::work::{Conflict, Work};
use proptest::prelude::*;

use common::model::{Model, Node, Tree, beneath};

/// An item of the album: its path's names, and a file's bytes and
/// permissions, or none for a link.
type Item = (Vec<u8>, Option<(Vec<u8>, u32)>);

const BOOT: Boot = Boot([1; 16]);
const TOKEN: u64 = 0x00ab_cdef_0123_4567;

fn journals() -> PathBuf {
    PathBuf::from("/state/atomos/operations")
}

fn journal() -> PathBuf {
    journals().join(format!("{TOKEN:016x}.journal"))
}

fn destination() -> PathBuf {
    PathBuf::from("/home/ada/Pictures")
}

fn sources() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/home/ada/src/album"),
        PathBuf::from("/home/ada/src/cover.png"),
    ]
}

/// A tree of the person's: the two sources, the album with the items
/// `items` -- each a path beneath it, and a file's bytes and permissions
/// or none for a link -- and the destination, holding an item of the
/// album's name already where `taken`.
fn tree(items: &[Item], taken: bool) -> Tree {
    let mut tree = Tree::new();
    let mut inode = 0;
    let mut next = || {
        inode += 1;
        inode
    };
    for folder in [
        "/home",
        "/home/ada",
        "/home/ada/src",
        "/home/ada/Pictures",
        "/state",
    ] {
        tree.insert(PathBuf::from(folder), Node::Folder(0o755, next()));
    }
    tree.insert(sources()[0].clone(), Node::Folder(0o750, next()));
    tree.insert(
        sources()[1].clone(),
        Node::File(b"cover".to_vec(), 0o644, next()),
    );
    for (path, item) in items {
        // Names of one letter, a folder for each but the last.
        let names: Vec<String> = path
            .iter()
            .map(|byte| char::from(b'a' + byte % 3).to_string())
            .collect();
        let mut at = sources()[0].clone();
        let mut fits = true;
        for name in &names[..names.len() - 1] {
            at.push(name);
            match tree.get(&at) {
                Some(Node::Folder(..)) => {}
                Some(_) => {
                    fits = false;
                    break;
                }
                None => {
                    tree.insert(at.clone(), Node::Folder(0o700, next()));
                }
            }
        }
        at.push(&names[names.len() - 1]);
        if fits && !tree.contains_key(&at) {
            let node = match item {
                Some((bytes, mode)) => Node::File(bytes.clone(), *mode, next()),
                None => Node::Link(PathBuf::from("../elsewhere"), next()),
            };
            tree.insert(at, node);
        }
    }
    if taken {
        tree.insert(
            destination().join("album"),
            Node::File(b"old".to_vec(), 0o600, next()),
        );
    }
    tree
}

fn work(conflict: Conflict) -> Work {
    common::works::copy(&sources(), destination(), conflict)
}

/// The work begun and run as the service starts it: none where its
/// journal was not begun.
fn started(model: &Model, work: &Work, control: &Control, settings: Settings) -> Option<End> {
    let begun = journal::Record::Begun {
        boot: BOOT,
        token: TOKEN,
        owner: Owner::App("de.ts13.atomos.Files".to_owned()),
        work: work.clone(),
    };
    model.make_folders(&journals()).ok()?;
    model
        .create(&journal(), &begun.framed().expect("a record"))
        .ok()?;
    let state = recovery::state(&[begun])?;
    Some(copying::run(
        &Task {
            storage: model,
            journal: &journal(),
            state: &state,
            boot: BOOT,
            control,
            settings,
        },
        None,
    ))
}

/// The work its journal records, gone on with to its end as the
/// service's starts do: how it ended, none where no journal is there.
fn finished(model: &Model, settings: Settings) -> Option<End> {
    for _ in 0..4 {
        let bytes = model.read(&journal()).ok()?;
        let read = journal::read(&bytes).expect("a journal that begins");
        if read.length < bytes.len() {
            model.truncate(&journal(), read.length as u64).expect("cut");
        }
        let state = recovery::state(&read.records).expect("a state");
        let control = Control::default();
        let end = copying::run(
            &Task {
                storage: model,
                journal: &journal(),
                state: &state,
                boot: BOOT,
                control: &control,
                settings,
            },
            Some(false),
        );
        if let End::Ended(_) = end {
            return Some(end);
        }
    }
    panic!("the work did not end");
}

/// What `root` of the destination may hold, in `live`: nothing, or the
/// whole of one of `wholes`.
fn whole_or_nothing(
    live: &Tree,
    root: &Path,
    wholes: &[std::collections::BTreeMap<PathBuf, Node>],
) {
    let held = beneath(live, root);
    assert!(
        held.is_empty() || wholes.contains(&held),
        "{} holds a part: {held:?}",
        root.display()
    );
}

/// The oracle at the cut: each source's name holds nothing or a whole.
fn holds_no_part(model: &Model, original: &Tree) {
    let live = model.live();
    for source in sources() {
        let name = destination().join(source.file_name().expect("a name"));
        let mut wholes = vec![beneath(original, &source)];
        if original.contains_key(&name) {
            wholes.push(beneath(original, &name));
        }
        whole_or_nothing(&live, &name, &wholes);
    }
}

/// The oracle at the end: each copy whole under its name, and no staging
/// left.
fn copied_whole(model: &Model, original: &Tree, end: &End) {
    assert_eq!(end, &End::Ended(Outcome::Finished));
    let live = model.live();
    for source in sources() {
        let name = destination().join(source.file_name().expect("a name"));
        assert_eq!(
            beneath(&live, &name),
            beneath(original, &source),
            "{}",
            name.display()
        );
    }
    let staged: Vec<&PathBuf> = live
        .keys()
        .filter(|key| {
            key.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".atomos-partial-"))
        })
        .collect();
    assert!(staged.is_empty(), "{staged:?}");
}

fn settings(streams: usize, barrier: Option<Duration>) -> Settings {
    Settings {
        streams: std::num::NonZeroUsize::new(streams).expect("streams"),
        barrier,
    }
}

/// The album's items: paths of up to three names, each a file of up to
/// seven bytes with its permissions, or a link.
fn items() -> impl Strategy<Value = Vec<Item>> {
    proptest::collection::vec(
        (
            proptest::collection::vec(any::<u8>(), 1..=3),
            proptest::option::weighted(
                0.85,
                (
                    proptest::collection::vec(any::<u8>(), 0..7),
                    prop_oneof![Just(0o644), Just(0o600), Just(0o755)],
                ),
            ),
        ),
        0..6,
    )
}

/// The cut copy in `model` gone on with as the service's starts do, to
/// its end: whole. Whether its journal was begun.
fn gone_on_whole(model: &Model, original: &Tree, settings: Settings) -> bool {
    let Some(end) = finished(model, settings) else {
        return false;
    };
    copied_whole(model, original, &end);
    true
}

/// The copy of `original`'s sources, as `conflict` says, cut at each of
/// its steps both ways, and gone on with: the oracle held at each cut and
/// at each end.
fn cut_everywhere(original: &Tree, conflict: Conflict, whole: bool) {
    let work = work(conflict);
    let uncut = Model::new(original, whole);
    let end = started(&uncut, &work, &Control::default(), settings(1, None)).expect("begun");
    copied_whole(&uncut, original, &end);
    for step in 1..=uncut.steps() {
        for power_lost in [false, true] {
            let model = Model::new(original, whole);
            model.cut_at(step);
            let _ = started(&model, &work, &Control::default(), settings(1, None));
            model.restarted(power_lost);
            holds_no_part(&model, original);
            if !gone_on_whole(&model, original, settings(1, None)) {
                // Never begun: nothing of it is anywhere but the
                // service's own folder.
                let outside = |tree: Tree| -> Tree {
                    tree.into_iter()
                        .filter(|(key, _)| !key.starts_with("/state"))
                        .collect()
                };
                assert_eq!(outside(model.live()), outside(original.clone()), "{step}");
            }
        }
    }
}

/// The copy of `original`'s sources stopped by the session's end at each
/// of its steps, the power lost after, and gone on with.
fn stopped_everywhere(original: &Tree) {
    let work = work(Conflict::Refuse);
    let uncut = Model::new(original, true);
    let _ = started(&uncut, &work, &Control::default(), settings(1, None));
    for step in 1..=uncut.steps() {
        let model = Model::new(original, true);
        let control = Arc::new(Control::default());
        model.stop_at(step, Arc::clone(&control));
        let _ = started(&model, &work, &control, settings(1, None));
        model.restarted(true);
        holds_no_part(&model, original);
        let end = finished(&model, settings(1, None)).expect("begun");
        copied_whole(&model, original, &end);
    }
}

/// An album of a folder within a folder, files empty and longer than a
/// step, permissions of every kind, and a link.
fn album() -> Vec<Item> {
    vec![
        (vec![0], Some((b"seven b".to_vec(), 0o644))),
        (vec![1, 0], Some((Vec::new(), 0o600))),
        (vec![1, 1, 2], Some((b"0123456789".to_vec(), 0o755))),
        (vec![2], None),
    ]
}

/// Verifies: REQ-OPS-8, REQ-OPS-9. Technique: exhaustive (every step,
/// both kinds of cut, each conflict, one sync for the whole and one for
/// each file). Oracle: invariant.
#[test]
fn every_step_of_a_copy_cut_by_a_crash_or_a_power_loss_leaves_no_part_and_goes_on_whole() {
    cut_everywhere(&tree(&album(), false), Conflict::Refuse, true);
    cut_everywhere(&tree(&album(), true), Conflict::Replace, false);
}

/// Verifies: REQ-OPS-8, REQ-OPS-10. Technique: exhaustive (every step).
/// Oracle: invariant.
#[test]
fn every_step_of_a_copy_stopped_by_the_session_s_end_goes_on_whole_after_a_power_loss() {
    stopped_everywhere(&tree(&album(), false));
}

/// Verifies: REQ-OPS-8, REQ-OPS-9. Technique: scenario (one sync for the
/// whole, and one for each file). Oracle: invariant.
#[test]
fn a_copy_by_several_streams_with_its_barrier_ends_whole_wherever_it_is_cut() {
    let original = tree(&album(), false);
    let work = work(Conflict::Refuse);
    let fast = settings(3, Some(Duration::from_micros(50)));
    // One sync for the whole, and one for each file.
    for whole in [true, false] {
        let uncut = Model::new(&original, whole);
        let end = started(&uncut, &work, &Control::default(), fast).expect("begun");
        copied_whole(&uncut, &original, &end);
        for cut in 1..=uncut.steps() {
            let model = Model::new(&original, whole);
            model.cut_at(cut);
            let _ = started(&model, &work, &Control::default(), fast);
            model.restarted(true);
            holds_no_part(&model, &original);
            gone_on_whole(&model, &original, fast);
        }
    }
}

/// Verifies: REQ-OPS-9. Technique: scenario (the name taken at every
/// step). Oracle: specification.
#[test]
fn a_name_taken_by_another_while_the_copy_runs_is_never_replaced_unless_asked() {
    let original = tree(&album(), false);
    let work = work(Conflict::Refuse);
    let uncut = Model::new(&original, true);
    let _ = started(&uncut, &work, &Control::default(), settings(1, None));
    let theirs = Node::File(b"theirs".to_vec(), 0o600, 999);
    let mut failed = 0;
    for step in 1..=uncut.steps() {
        let model = Model::new(&original, true);
        let taken = destination().join("album");
        model.put_at(step, taken.clone(), theirs.clone());
        let end = started(&model, &work, &Control::default(), settings(1, None));
        let live = model.live();
        match end {
            Some(End::Ended(Outcome::Failed(why))) => {
                failed += 1;
                assert_eq!(live.get(&taken), Some(&theirs), "{step}: {why}");
                assert!(
                    why.ends_with("exists already")
                        || why.ends_with("was taken while the copy was written"),
                    "{why}"
                );
                assert!(
                    !live
                        .keys()
                        .any(|key| key.to_string_lossy().contains(".atomos-partial-")),
                    "{step}"
                );
            }
            Some(end) => copied_whole(&model, &original, &end),
            None => panic!("not begun"),
        }
    }
    assert!(
        failed > 1,
        "the name was taken before and after the copy was written"
    );
}

/// Whether nothing the copy staged is left in `model`.
fn nothing_staged(model: &Model) -> bool {
    !model
        .live()
        .keys()
        .any(|key| key.to_string_lossy().contains(".atomos-partial-"))
}

/// Verifies: REQ-OPS-9. Technique: equivalence partitioning (a file
/// system whose renames refuse every flag, `EINVAL`, as NFS and 9p answer
/// `renameat2(2)`'s; the names free, a folder's and a file's taken, kept
/// or to be replaced). Oracle: specification -- nothing is named there,
/// the copy fails saying why, a taken name is kept and nothing staged is
/// left.
#[test]
fn on_a_file_system_that_refuses_rename_s_flags_nothing_is_named_and_nothing_is_left() {
    let theirs = Node::File(b"theirs".to_vec(), 0o600, 999);
    let unnameable = format!(
        "{} is on a file system that cannot give a name only where it is free, so nothing is \
         named there: copy to a folder on another one",
        destination().display()
    );
    for conflict in [Conflict::Refuse, Conflict::Replace] {
        for taken in [None, Some("album"), Some("cover.png")] {
            let mut original = tree(&album(), false);
            if let Some(taken) = taken {
                original.insert(destination().join(taken), theirs.clone());
            }
            let model = Model::new(&original, true);
            model.refuses_flags();
            let end = started(
                &model,
                &work(conflict),
                &Control::default(),
                settings(1, None),
            );
            // Refused before a byte where the name is taken and kept;
            // else written, and refused its name.
            let Some(End::Ended(Outcome::Failed(why))) = &end else {
                panic!("{conflict:?}, {taken:?}: {end:?}");
            };
            if taken.is_some() && conflict == Conflict::Refuse {
                assert!(why.ends_with("exists already"), "{why}");
            } else {
                assert_eq!(why, &unnameable, "{conflict:?}, {taken:?}");
            }
            for source in sources() {
                let name = destination().join(source.file_name().expect("a name"));
                assert_eq!(
                    model.live().get(&name),
                    original.get(&name),
                    "{conflict:?}, {taken:?}"
                );
            }
            assert!(nothing_staged(&model), "{conflict:?}, {taken:?}");
        }
    }
}

/// Whether `model`'s journal records the work's end.
fn recorded_ended(model: &Model) -> bool {
    model.read(&journal()).is_ok_and(|bytes| {
        journal::read(&bytes)
            .is_ok_and(|read| matches!(read.records.last(), Some(journal::Record::Ended(_))))
    })
}

/// The oracle once the work went on to its end after a failure: finished
/// whole, or nothing of it anywhere -- no staging, no part.
fn ended_whole_or_without_a_trace(model: &Model, original: &Tree, end: Option<&End>, call: u64) {
    if end == Some(&End::Ended(Outcome::Finished)) {
        copied_whole(model, original, &End::Ended(Outcome::Finished));
    } else {
        holds_no_part(model, original);
        assert!(
            !model
                .live()
                .keys()
                .any(|key| key.to_string_lossy().contains(".atomos-partial-")),
            "{call}: {end:?}"
        );
    }
}

/// `model`'s work gone on with as the service's starts do, until its
/// journal records its end: how it ended last.
fn gone_on(model: &Model) -> Option<End> {
    let mut end = finished(model, settings(1, None));
    for _ in 0..2 {
        if end.is_none() || recorded_ended(model) {
            break;
        }
        // Its end not recorded: the next start goes on with it.
        end = finished(model, settings(1, None));
    }
    end
}

/// Verifies: REQ-OPS-8, REQ-OPS-12, REQ-OPS-16. Technique: fault
/// injection (every call of a copy -- each step and each look -- failing
/// once by itself, in a fresh run and in a resumed one, and the person's
/// cancel at every step). Oracle: invariant -- no part under a name at
/// the failure, and once the work went on to its end, the copy whole or
/// nothing of it left.
#[test]
fn every_call_of_a_copy_failing_once_and_a_cancel_at_every_step_leave_no_part_or_trace() {
    let original = tree(&album(), false);
    let work = work(Conflict::Refuse);
    let fresh = Model::new(&original, true);
    let _ = started(&fresh, &work, &Control::default(), settings(1, None));
    for call in 1..=fresh.calls() {
        let model = Model::new(&original, true);
        model.fail_at(call);
        let _ = started(&model, &work, &Control::default(), settings(1, None));
        holds_no_part(&model, &original);
        model.restarted(false);
        let end = gone_on(&model);
        ended_whole_or_without_a_trace(&model, &original, end.as_ref(), call);
    }
    // Stopped at its middle step, then each call of the resumption
    // failing once.
    let middle = fresh.steps() / 2;
    let stopped = || {
        let model = Model::new(&original, true);
        let control = Arc::new(Control::default());
        model.stop_at(middle, Arc::clone(&control));
        let _ = started(&model, &work, &control, settings(1, None));
        model.restarted(false);
        model
    };
    let resumed = stopped();
    let before = resumed.calls();
    let _ = finished(&resumed, settings(1, None));
    for call in before + 1..=resumed.calls() {
        let model = stopped();
        model.fail_at(call);
        let _ = finished(&model, settings(1, None));
        holds_no_part(&model, &original);
        model.restarted(false);
        let end = gone_on(&model);
        ended_whole_or_without_a_trace(&model, &original, end.as_ref(), call);
    }
    // Cancelled at each step: nothing of it is left.
    for step in 1..=fresh.steps() {
        let model = Model::new(&original, true);
        let control = Arc::new(Control::default());
        model.cancel_at(step, Arc::clone(&control));
        let end = started(&model, &work, &control, settings(1, None));
        model.restarted(false);
        let end = if recorded_ended(&model) {
            end
        } else {
            gone_on(&model)
        };
        ended_whole_or_without_a_trace(&model, &original, end.as_ref(), step);
    }
}

proptest! {
    // Each case runs the copy once for every step it takes, twice: the
    // case count of the tier would take minutes for nothing more found.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    /// Verifies: REQ-OPS-8, REQ-OPS-9. Technique: property. Oracle:
    /// invariant.
    #[test]
    fn a_copy_of_any_tree_cut_at_any_step_shows_nothing_half_and_ends_whole(
        items in items(),
        replace in any::<bool>(),
        whole in any::<bool>(),
    ) {
        let conflict = if replace { Conflict::Replace } else { Conflict::Refuse };
        cut_everywhere(&tree(&items, replace), conflict, whole);
    }

    /// Verifies: REQ-OPS-8, REQ-OPS-10. Technique: property. Oracle:
    /// invariant.
    #[test]
    fn a_copy_of_any_tree_stopped_at_any_step_goes_on_whole_after_a_power_loss(
        items in items(),
    ) {
        stopped_everywhere(&tree(&items, false));
    }

    /// Verifies: REQ-OPS-8, REQ-OPS-9. Technique: property. Oracle:
    /// invariant.
    #[test]
    fn a_copy_of_any_tree_by_several_streams_cut_anywhere_ends_whole(
        items in items(),
        cut in 1_u64..200,
        power_lost in any::<bool>(),
    ) {
        let original = tree(&items, false);
        let work = work(Conflict::Refuse);
        let model = Model::new(&original, true);
        model.cut_at(cut);
        let fast = settings(3, Some(Duration::from_micros(50)));
        let _ = started(&model, &work, &Control::default(), fast);
        model.restarted(power_lost);
        holds_no_part(&model, &original);
        gone_on_whole(&model, &original, fast);
    }
}
