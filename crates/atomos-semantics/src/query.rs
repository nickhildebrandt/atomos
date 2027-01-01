// SPDX-License-Identifier: Apache-2.0

//! Strict queries: the one element of a role and a name, or an error that
//! names what is there instead.

use atomos_terminal_text::Foreign;

use crate::{Role, Source};

atomos_error::error! {
    /// Why a query found no element, or more than one.
    ///
    /// Each element named is written as its path: the lines of the elements it
    /// lies within, from the top of the tree searched down to the element
    /// itself, joined by ` > `.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No element of the role has the name.
        #[error(
            "no {role} {} is there; {}; {}",
            quoted(name),
            of_the_role(*role, others),
            of_the_name(name, elsewhere)
        )]
        Missing {
            /// The role sought.
            role: Role,
            /// The name sought.
            name: String,
            /// The paths of the elements of the role, every one named
            /// otherwise, in reading order.
            others: Vec<String>,
            /// The paths of the elements of the name, every one of another
            /// role, in reading order.
            elsewhere: Vec<String>,
        },
        /// More than one element of the role has the name.
        #[error(
            "{} elements are {role} {}, where one was sought: {}",
            found.len(),
            quoted(name),
            found.join("; ")
        )]
        Ambiguous {
            /// The role sought.
            role: Role,
            /// The name sought.
            name: String,
            /// The paths of the elements found, in reading order.
            found: Vec<String>,
        },
    }
}

/// `name` in the one quoted form of another's text, as an element's line
/// writes it.
fn quoted(name: &str) -> String {
    Foreign::from(name).quoted()
}

/// What a missing element's error says of the elements of its role that
/// are there.
fn of_the_role(role: Role, others: &[String]) -> String {
    if others.is_empty() {
        format!("there is no {role} at all")
    } else {
        format!("the {role} elements there: {}", others.join("; "))
    }
}

/// What a missing element's error says of the elements of its name that
/// are of another role: the role a test may have meant.
fn of_the_name(name: &str, elsewhere: &[String]) -> String {
    if elsewhere.is_empty() {
        format!("nothing else is named {}", quoted(name))
    } else {
        format!(
            "the elements of other roles named {}: {}",
            quoted(name),
            elsewhere.join("; ")
        )
    }
}

/// The one element below `root`, `root` itself among it, whose role is
/// `role` and whose name is exactly `name`.
///
/// # Errors
///
/// [`Error::Missing`] where no element is it, naming every element of the
/// role there and every element of the name of another role;
/// [`Error::Ambiguous`] where several are, naming each.
pub fn find<S: Source>(root: S, role: Role, name: &str) -> Result<S, Error> {
    let mut search = Search {
        role,
        name,
        path: Vec::new(),
        found: Vec::new(),
        others: Vec::new(),
        elsewhere: Vec::new(),
    };
    search.visit(root);
    let Search {
        found,
        others,
        elsewhere,
        ..
    } = search;
    match <[(S, String); 1]>::try_from(found) {
        Ok([(node, _)]) => Ok(node),
        Err(found) if found.is_empty() => Err(Error::Missing {
            role,
            name: name.to_owned(),
            others,
            elsewhere,
        }),
        Err(found) => Err(Error::Ambiguous {
            role,
            name: name.to_owned(),
            found: found.into_iter().map(|(_, path)| path).collect(),
        }),
    }
}

/// A walk of a tree for the elements of one role and name.
struct Search<'a, S> {
    /// The role sought.
    role: Role,
    /// The name sought.
    name: &'a str,
    /// The lines of the elements the walk is within.
    path: Vec<String>,
    /// The elements found, each node with its path, in reading order.
    found: Vec<(S, String)>,
    /// The paths of the elements of the role named otherwise, in reading
    /// order.
    others: Vec<String>,
    /// The paths of the elements of the name of another role, in reading
    /// order.
    elsewhere: Vec<String>,
}

impl<S: Source> Search<'_, S> {
    /// `node` and the elements below it searched.
    fn visit(&mut self, node: S) {
        let semantics = node.semantics();
        if let Some(semantics) = &semantics {
            self.path.push(semantics.to_string());
            let path = || self.path.join(" > ");
            match (semantics.role() == self.role, semantics.name() == self.name) {
                (true, true) => self.found.push((node, path())),
                (true, false) => self.others.push(path()),
                (false, true) => self.elsewhere.push(path()),
                (false, false) => {}
            }
        }
        for child in node.children() {
            self.visit(child);
        }
        if semantics.is_some() {
            self.path.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Search;
    use crate::{Role, Semantics, Source};

    /// A node of a tree kept as a list: what it is, and its children's
    /// places in the list.
    type Entry = (Option<Semantics>, Vec<usize>);

    /// A handle to a node of a tree kept as a list: the list and the
    /// node's place in it.
    #[derive(Debug, Clone, Copy)]
    struct At<'a> {
        /// The tree.
        tree: &'a [Entry],
        /// The node's place.
        place: usize,
    }

    impl Source for At<'_> {
        fn semantics(&self) -> Option<Semantics> {
            self.tree[self.place].0.clone()
        }

        fn children(&self) -> impl Iterator<Item = Self> {
            let tree = self.tree;
            tree[self.place]
                .1
                .iter()
                .map(move |&place| At { tree, place })
        }
    }

    /// Verifies: R11.5. Technique: partition. Oracle: specification (with
    /// one element of the role and name inside another, each found node is
    /// kept with its own path, in reading order).
    #[test]
    fn each_element_found_is_kept_with_its_own_path() {
        let group = || Some(Semantics::new(Role::Group, "X"));
        let tree: [Entry; 4] = [
            (Some(Semantics::new(Role::Window, "W")), vec![1]),
            (group(), vec![2, 3]),
            (group(), Vec::new()),
            (Some(Semantics::new(Role::Label, "X")), Vec::new()),
        ];
        let mut search = Search {
            role: Role::Group,
            name: "X",
            path: Vec::new(),
            found: Vec::new(),
            others: Vec::new(),
            elsewhere: Vec::new(),
        };
        search.visit(At {
            tree: &tree,
            place: 0,
        });
        let found: Vec<(usize, &str)> = search
            .found
            .iter()
            .map(|(node, path)| (node.place, path.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                (1, r#"window "W" > group "X""#),
                (2, r#"window "W" > group "X" > group "X""#),
            ]
        );
        assert_eq!(search.elsewhere, [r#"window "W" > group "X" > label "X""#]);
    }
}
