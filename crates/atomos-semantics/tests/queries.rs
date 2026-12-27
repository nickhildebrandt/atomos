// SPDX-License-Identifier: Apache-2.0

//! The strict query: exactly one element of a role and a name, below any
//! node; none and several both fail, naming what is there.

mod common;

use atomos_semantics::{Error, Role, Semantics, State, States, find};

use common::{Node, element, layout, leaf};

/// A window of a calculator: a field, then a keypad in a node only of
/// layout, two buttons of one name in two groups, and a field named as a
/// group is.
fn calculator() -> Node {
    element(
        Semantics::new(Role::Window, "Calculator"),
        vec![
            leaf(Semantics::new(Role::TextField, "Expression")),
            layout(vec![
                element(
                    Semantics::new(Role::Group, "Basic"),
                    vec![
                        leaf(Semantics::new(Role::Button, "Equals")),
                        leaf(Semantics::new(Role::Button, "Clear")),
                    ],
                ),
                element(
                    Semantics::new(Role::Group, "Advanced"),
                    vec![
                        leaf(Semantics::new(Role::Button, "Clear")),
                        leaf(
                            Semantics::new(Role::Button, "Inverse")
                                .with_states(States::default().with(State::Disabled)),
                        ),
                        leaf(Semantics::new(Role::TextField, "Basic")),
                    ],
                ),
            ]),
        ],
    )
}

/// The node at `places` below `root`: each the index of a child, in the
/// order the fixture writes them.
fn at<'a>(root: &'a Node, places: &[usize]) -> &'a Node {
    places
        .iter()
        .fold(root, |node, &place| &node.children[place])
}

/// The node `find` found, or the test's failure with the error said whole.
fn found(found: Result<&Node, Error>) -> &Node {
    found.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (one
/// element of the role and the name, below a node only of layout).
#[test]
fn the_one_element_of_a_role_and_a_name_is_found() {
    let window = calculator();
    let equals = found(find(&window, Role::Button, "Equals"));
    assert!(std::ptr::eq(equals, at(&window, &[1, 0, 0])));
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (the root
/// of the search is one of the elements searched).
#[test]
fn the_node_a_query_starts_at_is_searched_too() {
    let window = calculator();
    let itself = found(find(&window, Role::Window, "Calculator"));
    assert!(std::ptr::eq(itself, at(&window, &[])));
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (two
/// elements of the name fail, each named by its path).
#[test]
fn two_elements_of_the_role_and_the_name_fail_and_both_are_named() {
    let window = calculator();
    let error = find(&window, Role::Button, "Clear").unwrap_err();
    assert_eq!(
        error,
        Error::Ambiguous {
            role: Role::Button,
            name: "Clear".to_owned(),
            found: vec![
                r#"window "Calculator" > group "Basic" > button "Clear""#.to_owned(),
                r#"window "Calculator" > group "Advanced" > button "Clear""#.to_owned(),
            ],
        }
    );
    assert_eq!(
        error.to_string(),
        r#"2 elements are button "Clear", where one was sought: window "Calculator" > group "Basic" > button "Clear"; window "Calculator" > group "Advanced" > button "Clear""#
    );
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (within a
/// subtree, an element its siblings share a name with is the one).
#[test]
fn a_query_within_a_subtree_finds_what_is_one_there() {
    let window = calculator();
    let advanced = found(find(&window, Role::Group, "Advanced"));
    assert!(std::ptr::eq(advanced, at(&window, &[1, 1])));
    let clear = found(find(advanced, Role::Button, "Clear"));
    assert!(std::ptr::eq(clear, at(&window, &[1, 1, 0])));
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (no
/// element of the name fails, naming every element of the role there with
/// its states, and a name that only begins another's is none).
#[test]
fn no_element_of_the_name_fails_and_the_role_s_elements_are_named() {
    let window = calculator();
    let error = find(&window, Role::Button, "Inv").unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"no button "Inv" is there; the button elements there: window "Calculator" > group "Basic" > button "Equals"; window "Calculator" > group "Basic" > button "Clear"; window "Calculator" > group "Advanced" > button "Clear"; window "Calculator" > group "Advanced" > button "Inverse" [disabled]; nothing else is named "Inv""#
    );
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (no
/// element of the role at all; the elements of the name of other roles
/// are named, the role a test may have meant).
#[test]
fn no_element_of_the_role_fails_and_names_the_name_s_elements_of_other_roles() {
    let window = calculator();
    let error = find(&window, Role::Switch, "Basic").unwrap_err();
    assert_eq!(
        error,
        Error::Missing {
            role: Role::Switch,
            name: "Basic".to_owned(),
            others: Vec::new(),
            elsewhere: vec![
                r#"window "Calculator" > group "Basic""#.to_owned(),
                r#"window "Calculator" > group "Advanced" > text-field "Basic""#.to_owned(),
            ],
        }
    );
    assert_eq!(
        error.to_string(),
        r#"no switch "Basic" is there; there is no switch at all; the elements of other roles named "Basic": window "Calculator" > group "Basic"; window "Calculator" > group "Advanced" > text-field "Basic""#
    );
}

/// Verifies: R11.5. Technique: partition. Oracle: specification (a tree
/// that is only layout holds no element).
#[test]
fn a_tree_only_of_layout_holds_no_element() {
    let empty = layout(vec![layout(Vec::new())]);
    let error = find(&empty, Role::Window, "").unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"no window "" is there; there is no window at all; nothing else is named """#
    );
}
