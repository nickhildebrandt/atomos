// SPDX-License-Identifier: Apache-2.0

//! Reads and selections (frameworks §7 rules 2 and 6, and the brief's item
//! 5): a scope runs again when, and only when, what it read changed -- a
//! value it selected, by `PartialEq`, or a source it read whole.

mod common;

use atomos_view::{Cause, Model, Node, Origin, Runtime, ViewContext, scope};

use common::kinds::{Column, Label, Text};

/// A folder with a name, a count, a flag and a listing beside it.
struct Folder {
    name: String,
    count: u32,
    detailed: bool,
    listing: Model<Vec<String>>,
    unread: Model<u32>,
}

/// A runtime over a new folder.
fn runtime() -> Runtime<Folder> {
    Runtime::new(|models| Folder {
        name: "files".to_owned(),
        count: 0,
        detailed: false,
        listing: models.add(vec!["a".to_owned()]),
        unread: models.add(0),
    })
}

/// Selects the count alone.
fn counter(view: &mut ViewContext<'_, Folder>) -> Node<Folder> {
    let count = view.select(|folder: &Folder| folder.count);
    view.node(Label).set(Text, count.to_string())
}

/// Reads the listing whole.
fn listing(view: &mut ViewContext<'_, Folder>) -> Node<Folder> {
    let listing = view.select(|folder: &Folder| folder.listing.clone());
    let entries = view.read(&listing);
    view.node(Column).keyed(
        entries
            .iter()
            .map(|entry| (entry.clone(), view.node(Label).set(Text, entry.clone()))),
    )
}

/// Selects the number of unread entries from its model.
fn unread(view: &mut ViewContext<'_, Folder>) -> Node<Folder> {
    let model = view.select(|folder: &Folder| folder.unread.clone());
    let unread = view.select_from(&model, |unread: &u32| *unread > 0);
    view.node(Label)
        .set(Text, if unread { "new" } else { "none" }.to_owned())
}

/// Reads the name only while the folder is detailed.
fn details(view: &mut ViewContext<'_, Folder>) -> Node<Folder> {
    let detailed = view.select(|folder: &Folder| folder.detailed);
    let text = if detailed {
        view.state().name.clone()
    } else {
        String::new()
    };
    view.node(Label).set(Text, text)
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_scope_runs_again_when_the_value_it_selected_changes_and_not_when_another_part_does() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), counter))
        .expect("nothing is refused");
    runtime
        .handle(|folder| folder.name.push('!'))
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert!(flushed.reruns.is_empty() && flushed.changes.is_empty());
    assert_eq!(flushed.counts.evaluated, 1);
    runtime
        .handle(|folder| folder.count += 1)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.reruns.len(), 1);
    assert!(matches!(
        flushed.reruns[0].cause,
        Cause::Selected {
            origin: Origin::State,
            ..
        }
    ));
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_whole_read_runs_the_scope_again_on_every_write_of_what_it_read() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), listing))
        .expect("nothing is refused");
    let listing = runtime.state().listing.clone();
    // A write that leaves the listing as it was still runs the scope: it
    // depends on the whole of it.
    runtime
        .handle(|folder| folder.write(&listing).push(String::new()))
        .expect("nothing is refused");
    runtime
        .handle(|folder| folder.write(&listing).pop())
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.reruns.len(), 1);
    assert!(matches!(
        flushed.reruns[0].cause,
        Cause::Read {
            origin: Origin::Model { index: 0, .. },
            ..
        }
    ));
    assert_eq!(flushed.changes, Vec::<atomos_view::Change>::new());
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_selection_from_a_model_is_computed_again_only_when_that_model_is_written() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), unread))
        .expect("nothing is refused");
    let model = runtime.state().unread.clone();
    let listing = runtime.state().listing.clone();
    runtime
        .handle(|folder| folder.write(&listing).clear())
        .expect("nothing is refused");
    assert_eq!(
        runtime
            .flush()
            .expect("nothing is refused")
            .counts
            .evaluated,
        0
    );
    runtime
        .handle(|folder| *folder.write(&model) = 3)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.evaluated, flushed.reruns.len()), (1, 1));
    // Three to four unread changes the count but not the value selected.
    runtime
        .handle(|folder| *folder.write(&model) = 4)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.evaluated, flushed.reruns.len()), (1, 0));
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_scope_that_selected_from_two_written_sources_runs_once_for_the_first_that_differs() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), unread))
        .expect("nothing is refused");
    let model = runtime.state().unread.clone();
    runtime
        .handle(|folder| {
            folder.count += 1;
            *folder.write(&model) = 1;
        })
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    // The handle selected from the state is the same; the value from the
    // model differs, and the scope runs for it.
    assert_eq!((flushed.counts.evaluated, flushed.reruns.len()), (2, 1));
    assert!(matches!(
        flushed.reruns[0].cause,
        Cause::Selected {
            origin: Origin::Model { index: 1, .. },
            ..
        }
    ));
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_value_changed_and_changed_back_within_a_turn_runs_nothing() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), counter))
        .expect("nothing is refused");
    runtime
        .handle(|folder| folder.count = 5)
        .expect("nothing is refused");
    runtime
        .handle(|folder| folder.count = 0)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert!(flushed.reruns.is_empty() && flushed.changes.is_empty());
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_handler_that_only_reads_marks_nothing_and_the_flush_after_it_does_no_work() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), counter))
        .expect("nothing is refused");
    let count = runtime
        .handle(|folder| folder.count)
        .expect("nothing is refused");
    assert_eq!(count, 0);
    assert_eq!(
        runtime.flush().expect("nothing is refused"),
        atomos_view::Flushed::default()
    );
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_scope_depends_only_on_what_its_last_run_read() {
    let mut runtime = runtime();
    runtime
        .mount(scope((), details))
        .expect("nothing is refused");
    // Not detailed: the name is not read, so its change runs nothing.
    runtime
        .handle(|folder| folder.name.push('!'))
        .expect("nothing is refused");
    assert_eq!(runtime.flush().expect("nothing is refused").reruns.len(), 0);
    runtime
        .handle(|folder| folder.detailed = true)
        .expect("nothing is refused");
    assert_eq!(runtime.flush().expect("nothing is refused").reruns.len(), 1);
    // Detailed: the state is read whole, so any change of it runs the scope.
    runtime
        .handle(|folder| folder.count += 1)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert!(matches!(
        flushed.reruns.as_slice(),
        [atomos_view::Rerun {
            cause: Cause::Read {
                origin: Origin::State,
                ..
            },
            ..
        }]
    ));
    assert_eq!(flushed.counts.evaluated, 0);
    runtime
        .handle(|folder| folder.detailed = false)
        .expect("nothing is refused");
    runtime.flush().expect("nothing is refused");
    runtime
        .handle(|folder| folder.count += 1)
        .expect("nothing is refused");
    assert_eq!(runtime.flush().expect("nothing is refused").reruns.len(), 0);
}
