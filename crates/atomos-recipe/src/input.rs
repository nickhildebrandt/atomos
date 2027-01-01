// SPDX-License-Identifier: Apache-2.0

//! What a recipe is built from besides its release and its environment:
//! the artefacts of other recipes of the line, each declared with how its
//! build uses it and where the release's own build asks for it.
//!
//! A recipe's build uses another's artefact in one of two ways, and the
//! way decides what of the artefact its key holds ([`crate::key`]) and how
//! the sandbox lays it:
//!
//! - **`link`**: it compiles against the artefact's headers and links
//!   against its libraries, and runs nothing of it -- so the key holds the
//!   artefact's interface ([`crate::artefact::Artefact::interface`]), and
//!   the sandbox lays it, and in turn each `link` input of its own, in the
//!   build's one root ([`crate::key::Keyed::closure`]), where nothing of it
//!   can be run or loaded. A change to the input's code that
//!   keeps its interface rebuilds nothing that only links against it: what
//!   a linker reads of a shared library is its interface, and a program
//!   linked against either build of it is the same bytes.
//! - **`run`**: it runs a program of the artefact -- a tool, a code
//!   generator -- or a program it has just built that loads the artefact's
//!   libraries, as a test or a generator of its own does. The key holds the
//!   artefact's output digest ([`crate::artefact::Artefact::output`]), and
//!   the sandbox lays it executable at a place of its own
//!   ([`crate::key::Keyed::places`]), nothing it reads in turn with it.
//!
//! A run-check of a configuration that loads a `link` input cannot map it
//! and would answer "no" as quietly as a check that ran and said no; the
//! hold step refuses such a check by its loader's refusal
//! ([`crate::checks`]), and the input is then declared `run`.

use serde::Deserialize;

use super::value::{Citations, Name};

/// How a recipe's build uses an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Use {
    /// Compiled and linked against, never run: its interface is what the
    /// build reads.
    Link,
    /// Run, or loaded by a program the build runs: all of it is what the
    /// build reads.
    Run,
}

impl Use {
    /// Its word, as a recipe writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Run => "run",
        }
    }
}

/// One input of a recipe.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawInput")]
pub struct Input {
    /// The recipe of the line whose artefact it is.
    pub recipe: Name,
    /// How the build uses it.
    pub used: Use,
    /// Where the release's own build asks for it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInput {
    #[serde(default)]
    link: Option<Name>,
    #[serde(default)]
    run: Option<Name>,
    verified_in: Citations,
}

atomos_error::error! {
    /// Why an input or a recipe's inputs as written are not.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Undeclared {
        /// None, or both, of the ways an input is used.
        #[error("an input is one of link or run -- exactly one")]
        NotOneUse,
        /// One recipe named twice.
        #[error("{0} is an input twice: an input is named once, with the one way its build uses it")]
        Twice(String),
    }
}

impl TryFrom<RawInput> for Input {
    type Error = Undeclared;

    fn try_from(raw: RawInput) -> Result<Self, Undeclared> {
        let (recipe, used) = match (raw.link, raw.run) {
            (Some(recipe), None) => (recipe, Use::Link),
            (None, Some(recipe)) => (recipe, Use::Run),
            _ => return Err(Undeclared::NotOneUse),
        };
        Ok(Self {
            recipe,
            used,
            verified_in: raw.verified_in,
        })
    }
}

/// A recipe's inputs, in the order written, each recipe once: none where
/// it builds from its release and its environment alone.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(try_from = "Vec<Input>")]
pub struct Inputs(Vec<Input>);

impl Inputs {
    /// Each input, in the order written.
    pub fn iter(&self) -> std::slice::Iter<'_, Input> {
        self.into_iter()
    }

    /// The input of the recipe `name`, where it is one.
    #[must_use]
    pub fn of(&self, name: &str) -> Option<&Input> {
        self.0.iter().find(|input| input.recipe.as_str() == name)
    }
}

impl<'a> IntoIterator for &'a Inputs {
    type Item = &'a Input;
    type IntoIter = std::slice::Iter<'a, Input>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl TryFrom<Vec<Input>> for Inputs {
    type Error = Undeclared;

    fn try_from(inputs: Vec<Input>) -> Result<Self, Undeclared> {
        let mut seen = std::collections::BTreeSet::new();
        for input in &inputs {
            if !seen.insert(input.recipe.as_str()) {
                return Err(Undeclared::Twice(input.recipe.to_string()));
            }
        }
        Ok(Self(inputs))
    }
}
