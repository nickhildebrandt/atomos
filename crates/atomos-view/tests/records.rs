// SPDX-License-Identifier: Apache-2.0

//! Why each scope ran (frameworks §7 rule 15): every run recorded with the
//! read that caused it, by its source and its place in the code, and the
//! work of a flush counted.

mod common;

use atomos_view::{Cause, Counts, Model, Node, Origin, Rerun, Runtime, ViewContext, scope};

use common::kinds::{Column, Emphasis, Label, Text};
use common::line_of;

/// A roster with a title and a list of names in a model.
struct Roster {
    title: String,
    names: Model<Vec<String>>,
}

/// The title above the list.
fn roster(view: &mut ViewContext<'_, Roster>) -> Node<Roster> {
    let title = view.select(|roster: &Roster| roster.title.clone());
    let names = view.select(|roster: &Roster| roster.names.clone());
    view.node(Column)
        .set(Emphasis, title.is_empty())
        .child(view.node(Label).set(Text, title))
        .child(scope(names, list))
}

/// The list, read whole.
fn list(view: &mut ViewContext<'_, Roster, Model<Vec<String>>>) -> Node<Roster> {
    let names = view.read(view.props());
    view.node(Column).keyed(
        names
            .iter()
            .map(|name| (name.clone(), view.node(Label).set(Text, name.clone()))),
    )
}

/// Verifies: R4.3. Technique: scenario. Oracle: specification.
#[test]
fn each_run_is_recorded_with_the_read_that_caused_it() {
    let mut runtime = Runtime::new(|models| Roster {
        title: "names".to_owned(),
        names: models.add(Vec::new()),
    });
    let shown = runtime
        .mount(scope((), roster))
        .expect("nothing is refused");
    assert!(
        shown
            .reruns
            .iter()
            .all(|rerun| rerun.cause == Cause::Mounted)
    );
    assert!(
        shown.reruns[0].view.ends_with("records::roster")
            && shown.reruns[1].view.ends_with("records::list")
    );
    runtime
        .handle(|roster| roster.title.clear())
        .expect("nothing is refused");
    let names = runtime.state().names.clone();
    runtime
        .handle(|roster| roster.write(&names).push("ada".to_owned()))
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    let [first, second] = flushed.reruns.as_slice() else {
        panic!("two scopes ran, not {:?}", flushed.reruns);
    };
    let Cause::Selected {
        origin: Origin::State,
        at,
    } = first.cause
    else {
        panic!("the roster ran for its title, not for {}", first.cause);
    };
    assert_eq!(
        (at.file(), Some(at.line())),
        (
            file!(),
            line_of(include_str!("records.rs"), "let title = view.select")
        )
    );
    let Cause::Read {
        origin: Origin::Model {
            index: 0,
            type_path,
        },
        at,
    } = second.cause
    else {
        panic!("the list ran for its names, not for {}", second.cause);
    };
    assert_eq!(type_path, "alloc::vec::Vec<alloc::string::String>");
    assert_eq!(
        Some(at.line()),
        line_of(include_str!("records.rs"), "let names = view.read")
    );
    assert_eq!(
        flushed.counts,
        Counts {
            ran: 2,
            skipped: 0,
            evaluated: 1,
            paint: 1,
            layout: 2,
            structure: 2
        }
    );
}

/// Verifies: R4.3. Technique: partition. Oracle: specification.
#[test]
fn a_scope_run_for_new_props_is_recorded_so() {
    let mut runtime = Runtime::new(|models| Roster {
        title: "names".to_owned(),
        names: models.add(Vec::new()),
    });
    runtime
        .mount(scope((), roster))
        .expect("nothing is refused");
    let other = runtime
        .handle(|roster| roster.add(vec!["grace".to_owned()]))
        .expect("nothing is refused");
    runtime
        .handle(|roster| roster.names = other)
        .expect("nothing is refused");
    let flushed = runtime.flush().expect("nothing is refused");
    assert_eq!(flushed.reruns.len(), 2);
    assert_eq!(
        flushed.reruns[1],
        Rerun {
            view: flushed.reruns[1].view,
            cause: Cause::Props
        }
    );
    assert!(
        flushed.reruns[1]
            .to_string()
            .ends_with("list ran: the scope around it gave it other props")
    );
}
