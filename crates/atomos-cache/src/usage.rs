// SPDX-License-Identifier: Apache-2.0

//! What a build used of a cache: every entry it read or kept, by the place
//! it is in and its name there -- the set a build registers as its root
//! ([`crate::roots`]) and what keeps those entries from being collected
//! ([`crate::collection`]).
//!
//! Noted as the entries are used, never worked out afterwards from what a
//! build was asked: an entry a build read is one it needs, whatever kind of
//! entry it is, and a kind added tomorrow is noted by the store it is kept
//! in, with nothing here to extend.
//!
//! ## What a result used in turn
//!
//! A step served from the cache does not run, and what it used when it ran
//! -- a recipe's result, a container image's blob, Debian's packages -- is
//! not read again. Left at that, a build whose every step is a hit would
//! leave those entries unreached, and the next build whose step runs again
//! would build from nothing what the cache was there to keep. So what is
//! used while a result is made is noted in a [`Scope`] of its own, kept
//! beside the result, and noted again whenever the result is served: the
//! references of a store path in Nix, which keep its closure alive.
//!
//! A scope is bound to the work it is the scope of: what notes into it is
//! the handle [`Scope::usage`] gives, handed to that work and to nothing
//! else. Two results made at once each hold what their own work used and
//! nothing of the other's, however the two are timed; what a scope's work
//! opens a scope for in turn -- a recipe a step asks for -- notes into both.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// One entry of a cache: the place it is in, as a path below the cache's
/// root -- `steps`, `packages/pool` -- and its name there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reference {
    /// The place, as a path below the cache's root.
    pub place: String,
    /// Its name in that place.
    pub name: String,
}

impl Reference {
    /// The entry `name` of `place`.
    #[must_use]
    pub fn new(place: &str, name: &str) -> Self {
        Self {
            place: place.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl std::fmt::Display for Reference {
    /// As a line of a root says it: the place, a space, the name.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.place, self.name)
    }
}

atomos_error::error! {
    /// Why a list of references does not read.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// Which line, from one.
        pub line: usize,
        /// What is wrong with it.
        pub why: &'static str,
    }
}

/// The references `text` lists, one a line, as [`written`] writes them: the
/// place, one space, the name, in ascending order, each once, every line
/// ended.
///
/// A place is lower-case words of letters, digits and dashes joined by
/// slashes; a name is letters, digits, dots, dashes, pluses and underscores,
/// never starting with a dot. Neither is ever made into a path to remove --
/// a collection compares them with what it finds -- but a list that says
/// anything else is not one atomos wrote, and is read as nothing.
///
/// # Errors
///
/// [`Malformed`], naming the first line that is not one.
pub fn read(text: &str) -> Result<BTreeSet<Reference>, Malformed> {
    let mut references = BTreeSet::new();
    let mut last: Option<Reference> = None;
    let mut lines = text.split_inclusive('\n').enumerate();
    for (index, line) in lines.by_ref() {
        let refuse = |why| Malformed {
            line: index + 1,
            why,
        };
        let line = line
            .strip_suffix('\n')
            .ok_or_else(|| refuse("the last line is not ended"))?;
        let reference = reference(line, index + 1)?;
        if last.as_ref().is_some_and(|last| *last >= reference) {
            return Err(refuse("out of order, or said twice"));
        }
        last = Some(reference.clone());
        references.insert(reference);
    }
    Ok(references)
}

/// One line of a list, read: the `number`th.
fn reference(line: &str, number: usize) -> Result<Reference, Malformed> {
    let refuse = |why| Malformed { line: number, why };
    let (place, name) = line
        .split_once(' ')
        .ok_or_else(|| refuse("not a place and a name apart by a space"))?;
    if !a_place(place) {
        return Err(refuse("not a place: lower-case words joined by slashes"));
    }
    if !a_name(name) {
        return Err(refuse("not a name of an entry"));
    }
    Ok(Reference::new(place, name))
}

/// Whether `place` can be the place of a reference: words of lower-case
/// letters, digits and dashes, joined by slashes, none of them empty.
pub(crate) fn a_place(place: &str) -> bool {
    place.split('/').all(|word| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// Whether `name` can be an entry's name: letters, digits, dots, dashes,
/// pluses and underscores, not starting with a dot -- which is a file still
/// being written, by the convention every place keeps.
pub(crate) fn a_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

/// `references`, one a line, as [`read`] reads them.
#[must_use]
pub fn written<'a>(references: impl IntoIterator<Item = &'a Reference>) -> String {
    use std::fmt::Write as _;
    let sorted: BTreeSet<&Reference> = references.into_iter().collect();
    sorted
        .into_iter()
        .fold(String::new(), |mut text, reference| {
            let _ = writeln!(text, "{reference}");
            text
        })
}

/// What a build used, noted as it goes: shared between the clones a build
/// hands its stores and the code that keeps its packages -- and, for the
/// handle a [`Scope`] gives, what one piece of work used besides.
#[derive(Debug, Clone, Default)]
pub struct Usage {
    shared: Arc<Mutex<Noted>>,
    /// The scopes this handle notes into besides the whole build's, by
    /// their numbers: none for the build's own handle; for a scope's, its
    /// own and those of the scopes it was opened within.
    within: Arc<[u64]>,
}

/// What a [`Usage`]'s clones share.
#[derive(Debug, Default)]
struct Noted {
    /// Every entry noted.
    used: BTreeSet<Reference>,
    /// What each open scope has noted, by its number.
    scopes: BTreeMap<u64, BTreeSet<Reference>>,
    /// The number the next scope takes.
    next: u64,
}

impl Usage {
    /// Nothing used yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The entry `name` of `place` was used: read, or kept.
    pub fn note(&self, place: &str, name: &str) {
        self.note_all([Reference::new(place, name)]);
    }

    /// Each of `references` was used: what a result served from the cache
    /// used when it was made, among them. Noted for the whole build and in
    /// the scopes this handle is bound to; a scope that has ended takes
    /// nothing more.
    pub fn note_all(&self, references: impl IntoIterator<Item = Reference>) {
        let mut noted = self.noted();
        let Noted { used, scopes, .. } = &mut *noted;
        for reference in references {
            for number in self.within.iter() {
                if let Some(scope) = scopes.get_mut(number) {
                    scope.insert(reference.clone());
                }
            }
            used.insert(reference);
        }
    }

    /// Every entry used so far.
    #[must_use]
    pub fn used(&self) -> BTreeSet<Reference> {
        self.noted().used.clone()
    }

    /// A scope of its own for one piece of work: what is noted through its
    /// handle ([`Scope::usage`]) until it ends, which is what one result was
    /// made of. Opened through a scope's handle, it is within that scope:
    /// what it notes, the scope around it notes too.
    #[must_use]
    pub fn scope(&self) -> Scope {
        let mut noted = self.noted();
        let number = noted.next;
        noted.next += 1;
        noted.scopes.insert(number, BTreeSet::new());
        Scope {
            usage: Self {
                shared: Arc::clone(&self.shared),
                within: self.within.iter().copied().chain([number]).collect(),
            },
            number,
        }
    }

    fn noted(&self) -> MutexGuard<'_, Noted> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one piece of work used while it is open ([`Usage::scope`]): noted
/// through its own handle ([`Scope::usage`]), ended by [`Scope::ended`], or
/// forgotten where it is dropped before.
#[derive(Debug)]
pub struct Scope {
    /// The handle bound to it.
    usage: Usage,
    number: u64,
}

impl Scope {
    /// The handle that notes into this scope, for the work it is the scope
    /// of and for nothing else: what is noted through it is noted for the
    /// whole build too.
    #[must_use]
    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    /// What its work used while it was open.
    #[must_use]
    pub fn ended(self) -> BTreeSet<Reference> {
        self.usage
            .noted()
            .scopes
            .remove(&self.number)
            .unwrap_or_default()
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        self.usage.noted().scopes.remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use super::{Malformed, Reference, Usage, read, written};

    #[test]
    fn a_list_written_reads_back_as_itself() {
        let references = [
            Reference::new("steps", "0a1b"),
            Reference::new("packages/pool", "ab12.deb"),
            Reference::new("tests", "ab-cd.efi"),
        ];
        let text = written(&references);
        assert_eq!(
            text, "packages/pool ab12.deb\nsteps 0a1b\ntests ab-cd.efi\n",
            "sorted, one a line"
        );
        assert_eq!(read(&text).expect("read"), references.into_iter().collect());
        assert_eq!(
            read("").expect("nothing"),
            std::collections::BTreeSet::new()
        );
    }

    #[test]
    fn a_list_atomos_did_not_write_is_refused_at_its_line() {
        for (text, line, why) in [
            ("steps 0a1b", 1, "the last line is not ended"),
            ("steps\n", 1, "not a place and a name apart by a space"),
            (
                "Steps 0a\n",
                1,
                "not a place: lower-case words joined by slashes",
            ),
            (
                "packages//pool a\n",
                1,
                "not a place: lower-case words joined by slashes",
            ),
            (
                "/steps a\n",
                1,
                "not a place: lower-case words joined by slashes",
            ),
            ("steps ../x\n", 1, "not a name of an entry"),
            ("steps .partial\n", 1, "not a name of an entry"),
            ("steps a b\n", 1, "not a name of an entry"),
            ("steps \n", 1, "not a name of an entry"),
            ("steps b\nsteps a\n", 2, "out of order, or said twice"),
            ("steps a\nsteps a\n", 2, "out of order, or said twice"),
        ] {
            assert_eq!(read(text), Err(Malformed { line, why }), "{text:?}");
        }
    }

    /// Verifies: REQ-BUILD-743. Technique: state-transition. Oracle: specification.
    ///
    /// Nested scopes opened, noted into and ended: a scope holds what is noted
    /// through its own handle or a handle within it, the usage everything.
    #[test]
    fn a_scope_notes_what_its_own_handle_notes_and_the_usage_all_of_it() {
        let usage = Usage::new();
        usage.note("steps", "aa");
        let outer = usage.scope();
        outer.usage().note("recipes", "bb");
        let inner = outer.usage().scope();
        inner.usage().note_all([Reference::new("blobs", "cc")]);
        usage.note("steps", "ff");
        assert_eq!(
            inner.ended(),
            [Reference::new("blobs", "cc")].into_iter().collect()
        );
        outer.usage().note("packages/pool", "dd.deb");
        assert_eq!(
            outer
                .ended()
                .into_iter()
                .map(|reference| reference.to_string())
                .collect::<Vec<_>>(),
            ["blobs cc", "packages/pool dd.deb", "recipes bb"],
            "what the inner scope's work used, its own, and nothing noted outside both"
        );
        let dropped = usage.scope();
        let kept = dropped.usage().clone();
        drop(dropped);
        kept.note("steps", "ee");
        assert_eq!(usage.used().len(), 6, "every entry, once");
        assert!(usage.noted().scopes.is_empty(), "no scope left open");
    }

    /// Verifies: REQ-BUILD-743. Technique: scenario. Oracle: invariant.
    ///
    /// Two pieces of work on threads of their own, each noting many times:
    /// each result's references its own work's, however the two are timed
    /// (archreview-r79 P-4).
    #[test]
    fn two_scopes_open_at_once_each_hold_only_what_their_own_work_used() {
        let usage = Usage::new();
        let (first, second) = (usage.scope(), usage.scope());
        std::thread::scope(|threads| {
            for (scope, place) in [(&first, "steps"), (&second, "recipes")] {
                let noting = scope.usage().clone();
                threads.spawn(move || {
                    for name in 0..200 {
                        noting.note(place, &format!("n{name}"));
                    }
                });
            }
        });
        let (first, second) = (first.ended(), second.ended());
        assert_eq!(first.len(), 200, "{first:?}");
        assert!(first.iter().all(|reference| reference.place == "steps"));
        assert_eq!(second.len(), 200, "{second:?}");
        assert!(second.iter().all(|reference| reference.place == "recipes"));
        assert_eq!(usage.used().len(), 400, "the build used both");
    }
}
