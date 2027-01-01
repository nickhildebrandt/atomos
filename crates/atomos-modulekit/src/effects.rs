// SPDX-License-Identifier: Apache-2.0

//! What a step reads in the image and what it writes there (Q-106).
//!
//! The order a build's steps run in is worked out from these rather than
//! written down: a step that writes what another reads comes before it, and
//! where nothing connects two steps the planner puts the expensive one first
//! ([the plan](../../../docs/build/plan.md#the-order-is-worked-out)). So a
//! declaration here is not a comment. It is checked when the step runs: a step
//! that wrote outside what it declared, or read outside it, is a build that
//! stops and names the path -- an order derived from declarations nothing
//! holds to would be an order nothing holds to.
//!
//! What a program run in the sandbox reads is the one thing declared and not
//! checked: nothing short of tracing it could see that. Such a step writes
//! [`Places::Everything`], which is what a program can do, and reads what the
//! module knows its programs depend on; the acceptance tests and the check
//! that two builds are the same bytes are what hold that to account.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A path in the image, or a directory and everything below it.
///
/// Paths as the image keys them: no leading slash, `etc/hostname`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    /// One path: a file, a link, or a directory itself rather than what is in
    /// it.
    Path(String),
    /// A directory and everything below it.
    Under(String),
}

impl Place {
    /// One path.
    #[must_use]
    pub fn path(path: impl AsRef<str>) -> Self {
        Self::Path(path.as_ref().trim_matches('/').to_owned())
    }

    /// A directory and everything below it.
    #[must_use]
    pub fn under(directory: impl AsRef<str>) -> Self {
        Self::Under(directory.as_ref().trim_matches('/').to_owned())
    }

    /// Whether a path in the image is this place, or inside it.
    #[must_use]
    pub fn holds(&self, path: &str) -> bool {
        match self {
            Self::Path(own) => own == path,
            Self::Under(directory) => within(directory, path),
        }
    }

    /// Whether the other place is inside this one and not this one: this is a
    /// directory, and writing the other writes into it.
    #[must_use]
    pub fn encloses(&self, other: &Self) -> bool {
        let (Self::Path(directory) | Self::Under(directory)) = self;
        let (Self::Path(inner) | Self::Under(inner)) = other;
        inner != directory && within(directory, inner)
    }

    /// Whether two places have a path in common.
    #[must_use]
    pub fn meets(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Path(one), Self::Path(two)) => one == two,
            (Self::Path(path), Self::Under(directory))
            | (Self::Under(directory), Self::Path(path)) => within(directory, path),
            (Self::Under(one), Self::Under(two)) => within(one, two) || within(two, one),
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path) => write!(f, "/{path}"),
            Self::Under(directory) => write!(f, "/{directory}/…"),
        }
    }
}

/// Whether `path` is `directory` or below it. The empty directory is the
/// root, which holds everything.
fn within(directory: &str, path: &str) -> bool {
    directory.is_empty()
        || path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The names a path is made of, from the root down: none for the root,
/// the empty path. One path is within another exactly where the other's
/// names begin its own ([`within`]), which is what [`PlaceTrie`] walks.
fn names(path: &str) -> impl Iterator<Item = &str> {
    (!path.is_empty())
        .then(|| path.split('/'))
        .into_iter()
        .flatten()
}

/// Places, each entered with a value, found by the place they meet, hold
/// or enclose: a trie (a prefix tree) of the names their paths are made
/// of, so that a question walks the asking place's own path rather than
/// asking every place entered. What it finds is what asking each place by
/// [`Place::meets`], [`Place::holds`] and [`Place::encloses`] finds, a
/// value as many times as its places answer. Chosen over the places sorted
/// by path and searched by halves, which counted 14 % more instructions in
/// the order of the reference's plans (roadmap M3.407).
#[derive(Debug)]
pub struct PlaceTrie<'a, T> {
    /// The root, the empty path.
    root: Vertex<'a, T>,
}

/// A path of a [`PlaceTrie`], with the places entered at it.
#[derive(Debug)]
struct Vertex<'a, T> {
    /// The paths one name further down, by that name.
    below: BTreeMap<&'a str, Self>,
    /// The values of the [`Place::Path`]s of this path.
    paths: Vec<T>,
    /// The values of the [`Place::Under`]s of this directory.
    unders: Vec<T>,
}

impl<T> Default for Vertex<'_, T> {
    fn default() -> Self {
        Self {
            below: BTreeMap::new(),
            paths: Vec::new(),
            unders: Vec::new(),
        }
    }
}

impl<T> Default for PlaceTrie<'_, T> {
    fn default() -> Self {
        Self {
            root: Vertex::default(),
        }
    }
}

impl<'a, T: Copy> PlaceTrie<'a, T> {
    /// Enter a place, with its value.
    pub fn insert(&mut self, place: &'a Place, value: T) {
        let (Place::Path(path) | Place::Under(path)) = place;
        let vertex = names(path).fold(&mut self.root, |vertex, name| {
            vertex.below.entry(name).or_default()
        });
        match place {
            Place::Path(_) => vertex.paths.push(value),
            Place::Under(_) => vertex.unders.push(value),
        }
    }

    /// The vertex of `path`, where any place was entered at it or below
    /// it, having handed `above` every vertex on the way down to it, the
    /// root first -- those whose paths enclose it.
    fn walked<'s>(
        &'s self,
        path: &str,
        mut above: impl FnMut(&'s Vertex<'a, T>),
    ) -> Option<&'s Vertex<'a, T>> {
        let mut vertex = &self.root;
        for name in names(path) {
            above(vertex);
            vertex = vertex.below.get(name)?;
        }
        Some(vertex)
    }

    /// Add to `found` the values of the places that hold `path`
    /// ([`Place::holds`]): a path the same, and a directory it is or is
    /// below.
    pub fn holding(&self, path: &str, found: &mut Vec<T>) {
        if let Some(vertex) = self.walked(path, |above| found.extend(&above.unders)) {
            found.extend(&vertex.unders);
            found.extend(&vertex.paths);
        }
    }

    /// Add to `found` the values of the places that meet `place`
    /// ([`Place::meets`]): for a path, those that hold it; for a directory,
    /// the directories above it, and every place it is or that is below it.
    pub fn meeting(&self, place: &Place, found: &mut Vec<T>) {
        match place {
            Place::Path(path) => self.holding(path, found),
            Place::Under(directory) => {
                let Some(vertex) = self.walked(directory, |above| found.extend(&above.unders))
                else {
                    return;
                };
                let mut asking = vec![vertex];
                while let Some(vertex) = asking.pop() {
                    found.extend(&vertex.unders);
                    found.extend(&vertex.paths);
                    asking.extend(vertex.below.values());
                }
            }
        }
    }

    /// Add to `found` the values of the places that enclose `place`
    /// ([`Place::encloses`]): every place whose path is a directory above
    /// its own.
    pub fn enclosing(&self, place: &Place, found: &mut Vec<T>) {
        let (Place::Path(inner) | Place::Under(inner)) = place;
        self.walked(inner, |above| {
            found.extend(&above.unders);
            found.extend(&above.paths);
        });
    }
}

/// The places a step reads, or writes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Places {
    /// Anywhere: what a program run in the sandbox can write, and what a step
    /// that declared nothing is taken to touch.
    #[default]
    Everything,
    /// These, and nothing else.
    These(BTreeSet<Place>),
}

impl Places {
    /// None at all.
    #[must_use]
    pub fn nothing() -> Self {
        Self::These(BTreeSet::new())
    }

    /// With one more place. Everything stays everything.
    #[must_use]
    pub fn and(self, place: Place) -> Self {
        match self {
            Self::Everything => Self::Everything,
            Self::These(mut places) => {
                places.insert(place);
                Self::These(places)
            }
        }
    }

    /// Whether a path is among these.
    #[must_use]
    pub fn holds(&self, path: &str) -> bool {
        match self {
            Self::Everything => true,
            Self::These(places) => places.iter().any(|place| place.holds(path)),
        }
    }

    /// Whether a path is among these, or a directory on the way to one of
    /// them -- which writing one may make.
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        match self {
            Self::Everything => true,
            Self::These(places) => places.iter().any(|place| {
                place.holds(path) || {
                    let (Place::Path(below) | Place::Under(below)) = place;
                    !path.is_empty() && within(path, below) && below != path
                }
            }),
        }
    }

    /// Whether these and those have a path in common.
    #[must_use]
    pub fn meets(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::These(places), _) if places.is_empty() => false,
            (_, Self::These(places)) if places.is_empty() => false,
            (Self::Everything, _) | (_, Self::Everything) => true,
            (Self::These(one), Self::These(two)) => one
                .iter()
                .any(|place| two.iter().any(|other| place.meets(other))),
        }
    }

    /// The first place of these that a place of those is inside: a directory
    /// these write, which writing those writes into. Never for everything,
    /// which is not a directory but anywhere.
    #[must_use]
    pub fn enclosing(&self, other: &Self) -> Option<&Place> {
        match (self, other) {
            (Self::These(one), Self::These(two)) => one
                .iter()
                .find(|place| two.iter().any(|inner| place.encloses(inner))),
            _ => None,
        }
    }

    /// The first place of these that meets one of those, for a message that
    /// says where two steps meet.
    #[must_use]
    pub fn where_it_meets(&self, other: &Self) -> String {
        match (self, other) {
            (Self::These(one), Self::These(two)) => one
                .iter()
                .find(|place| two.iter().any(|other| place.meets(other)))
                .map_or_else(String::new, ToString::to_string),
            (Self::These(one), Self::Everything) => one
                .iter()
                .next()
                .map_or_else(String::new, ToString::to_string),
            (Self::Everything, Self::These(two)) => two
                .iter()
                .next()
                .map_or_else(String::new, ToString::to_string),
            (Self::Everything, Self::Everything) => "anywhere".to_owned(),
        }
    }
}
