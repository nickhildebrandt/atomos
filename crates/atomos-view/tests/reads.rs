// SPDX-License-Identifier: Apache-2.0

//! Reads and selections (frameworks §7 rules 2 and 6): a scope runs again
//! when, and only when, what it read changed -- a value it selected, by
//! `PartialEq`, or a source it read whole.

mod common;

use atomos_view::{Cause, Error, NodeElement, Origin, Runtime, Signal, StateContext};

use common::kinds::{Column, Label, Text};

/// A folder with a name, a count, a flag and a listing beside it.
struct Folder {
    name: String,
    count: u32,
    detailed: bool,
    listing: Signal<Vec<String>>,
    unread: Signal<u32>,
}

/// A runtime over a new folder.
fn runtime() -> Runtime<Folder> {
    Runtime::new(|signals| Folder {
        name: "files".to_owned(),
        count: 0,
        detailed: false,
        listing: signals.add(vec!["a".to_owned()]),
        unread: signals.add(0),
    })
}

/// Selects the count alone.
fn counter(view: &mut StateContext<'_, Folder>) -> NodeElement {
    let count = view.select(|folder: &Folder| folder.count);
    NodeElement::new(Label).set(Text, count.to_string())
}

/// Reads the listing whole.
fn listing(view: &mut StateContext<'_, Folder>) -> Result<NodeElement, Error> {
    let listing = view.select(|folder: &Folder| folder.listing);
    let entries = view.read(listing)?;
    Ok(NodeElement::new(Column).keyed(entries.iter().map(|entry| {
        (
            entry.clone(),
            NodeElement::new(Label).set(Text, entry.clone()),
        )
    })))
}

/// Selects whether entries are unread from their signal.
fn unread(view: &mut StateContext<'_, Folder>) -> Result<NodeElement, Error> {
    let signal = view.select(|folder: &Folder| folder.unread);
    let unread = view.select_from(signal, |unread: &u32| *unread > 0)?;
    Ok(NodeElement::new(Label).set(Text, if unread { "new" } else { "none" }.to_owned()))
}

/// Reads the name only while the folder is detailed.
fn details(view: &mut StateContext<'_, Folder>) -> NodeElement {
    let detailed = view.select(|folder: &Folder| folder.detailed);
    let text = if detailed {
        view.state().name.clone()
    } else {
        String::new()
    };
    NodeElement::new(Label).set(Text, text)
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_scope_runs_again_when_the_value_it_selected_changes_and_not_when_another_part_does() {
    let mut runtime = runtime();
    runtime.mount((), counter).expect("nothing is refused");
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
    runtime.mount((), listing).expect("nothing is refused");
    let listing = runtime.state().listing;
    // A write that leaves the listing as it was still runs the scope: it
    // depends on the whole of it.
    runtime
        .handle(|folder| {
            folder
                .write(listing)
                .map(|listing| listing.push(String::new()))
        })
        .expect("nothing is refused")
        .expect("the listing is the runtime's");
    runtime
        .handle(|folder| folder.write(listing).map(Vec::pop))
        .expect("nothing is refused")
        .expect("the listing is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.reruns.len(), 1);
    assert!(matches!(
        flushed.reruns[0].cause,
        Cause::Read {
            origin: Origin::Signal { index: 0, .. },
            ..
        }
    ));
    assert_eq!(flushed.changes, Vec::<atomos_view::Change>::new());
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_selection_from_a_signal_is_computed_again_only_when_that_signal_is_written() {
    let mut runtime = runtime();
    runtime.mount((), unread).expect("nothing is refused");
    let signal = runtime.state().unread;
    let listing = runtime.state().listing;
    runtime
        .handle(|folder| folder.write(listing).map(Vec::clear))
        .expect("nothing is refused")
        .expect("the listing is the runtime's");
    assert_eq!(
        runtime
            .flush()
            .expect("nothing is refused")
            .counts
            .evaluated,
        0
    );
    runtime
        .handle(|folder| folder.write(signal).map(|unread| *unread = 3))
        .expect("nothing is refused")
        .expect("the count is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.evaluated, flushed.reruns.len()), (1, 1));
    // Three to four unread changes the count but not the value selected.
    runtime
        .handle(|folder| folder.write(signal).map(|unread| *unread = 4))
        .expect("nothing is refused")
        .expect("the count is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!((flushed.counts.evaluated, flushed.reruns.len()), (1, 0));
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_scope_that_selected_from_two_written_sources_runs_once_for_the_first_that_differs() {
    let mut runtime = runtime();
    runtime.mount((), unread).expect("nothing is refused");
    let signal = runtime.state().unread;
    runtime
        .handle(|folder| {
            folder.count += 1;
            folder.write(signal).map(|unread| *unread = 1)
        })
        .expect("nothing is refused")
        .expect("the count is the runtime's");
    let flushed = runtime.flush().expect("nothing is refused");
    // The handle selected from the state is the same; the value from the
    // signal differs, and the scope runs for it.
    assert_eq!((flushed.counts.evaluated, flushed.reruns.len()), (2, 1));
    assert!(matches!(
        flushed.reruns[0].cause,
        Cause::Selected {
            origin: Origin::Signal { index: 1, .. },
            ..
        }
    ));
}

/// Verifies: R4.3. Technique: state-transition. Oracle: specification.
#[test]
fn a_value_changed_and_changed_back_within_a_turn_runs_nothing() {
    let mut runtime = runtime();
    runtime.mount((), counter).expect("nothing is refused");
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
    runtime.mount((), counter).expect("nothing is refused");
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
    runtime.mount((), details).expect("nothing is refused");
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
