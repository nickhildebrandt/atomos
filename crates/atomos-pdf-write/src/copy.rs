// SPDX-License-Identifier: Apache-2.0

//! Objects copied from one document into another numbering: every object
//! a copied one refers to, at any depth, copied once, under a number the
//! destination hands out, its references renumbered -- the one way a clean
//! copy renumbers a document, and pages are taken from another.
//!
//! A copy stops at its boundary: an object of the source named there is
//! given the destination's object named for it, or the null object, and
//! is never followed -- so that copying a page whose link points at
//! another page does not copy that page, and with it, through its
//! `/Parent`, the source's whole page tree.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use crate::object::{Indirect, Object, Reference};
use crate::overlay::Exhausted;

/// What a source object becomes in the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Becomes {
    /// The destination's object of this reference.
    Object(Reference),
    /// The null object: the reference is dropped (an array's item becomes
    /// null; a dictionary's entry goes).
    Nothing,
}

/// A copy from a source document into a destination's numbering.
pub struct Copier<'a> {
    /// The source's objects, as it holds them now.
    source: &'a dyn Fn(Reference) -> Option<Arc<Indirect>>,
    /// The numbers the destination hands out.
    allocate: &'a mut dyn FnMut() -> Result<Reference, Exhausted>,
    /// What each source object reached so far, or named at the boundary,
    /// becomes.
    becomes: BTreeMap<Reference, Becomes>,
    /// The source objects given a number and not yet copied, with the
    /// number.
    pending: VecDeque<(Arc<Indirect>, Reference)>,
    /// The copies made, by their destination reference.
    copied: Vec<(Reference, Indirect)>,
}

impl std::fmt::Debug for Copier<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Copier")
            .field("becomes", &self.becomes)
            .field("copied", &self.copied.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Copier<'a> {
    /// A copy from `source` numbered by `allocate`.
    pub fn new(
        source: &'a dyn Fn(Reference) -> Option<Arc<Indirect>>,
        allocate: &'a mut dyn FnMut() -> Result<Reference, Exhausted>,
    ) -> Self {
        Self {
            source,
            allocate,
            becomes: BTreeMap::new(),
            pending: VecDeque::new(),
            copied: Vec::new(),
        }
    }

    /// Source object `reference` becomes what `becomes` says, and is never
    /// followed.
    pub fn bound(&mut self, reference: Reference, becomes: Becomes) {
        self.becomes.insert(reference, becomes);
    }

    /// What source object `reference` becomes: its copy's reference, a
    /// number handed out for it the first time it is reached.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the destination has no number left.
    pub fn reference(&mut self, reference: Reference) -> Result<Becomes, Exhausted> {
        if let Some(becomes) = self.becomes.get(&reference) {
            return Ok(*becomes);
        }
        let becomes = match (self.source)(reference) {
            Some(object) => {
                let copy = (self.allocate)()?;
                self.pending.push_back((object, copy));
                Becomes::Object(copy)
            }
            None => Becomes::Nothing,
        };
        self.becomes.insert(reference, becomes);
        Ok(becomes)
    }

    /// `indirect`, an object of the source's or one made from it, with its
    /// references renumbered, every object it reaches to be copied.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the destination has no number left.
    pub fn renumbered(&mut self, mut indirect: Indirect) -> Result<Indirect, Exhausted> {
        let mut refused = None;
        indirect.map_references(&mut |reference| match self.reference(reference) {
            Ok(Becomes::Object(copy)) => Object::Reference(copy),
            Ok(Becomes::Nothing) => Object::Null,
            Err(exhausted) => {
                refused = Some(exhausted);
                Object::Null
            }
        });
        refused.map_or(Ok(indirect), Err)
    }

    /// Every object reached copied, each once; the copies, in the order
    /// they were reached.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the destination has no number left.
    pub fn finish(mut self) -> Result<Vec<(Reference, Indirect)>, Exhausted> {
        while let Some((object, copy)) = self.pending.pop_front() {
            let renumbered = self.renumbered(object.as_ref().clone())?;
            self.copied.push((copy, renumbered));
        }
        Ok(self.copied)
    }
}
