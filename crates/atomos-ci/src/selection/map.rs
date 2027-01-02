// SPDX-License-Identifier: Apache-2.0

//! The per-test function map: for one tree, every function with a body its
//! Rust files hold, whether the map's build compiled it, and for every test
//! measured, the functions it ran, how long it took alone, and whether
//! what it ran is all it ran ([`super::measure`] makes it).
//!
//! It is kept as JSON, read and written by the workspace's one reader of
//! JSON (`atomos_json`): a map of a whole workspace is some tens of
//! megabytes, a measurement's artefact, never a file of the repository.

use std::collections::BTreeMap;

use atomos_conformance::lists::identity::TestIdentity;
use serde::{Deserialize, Serialize};

/// A tree's per-test function map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Map {
    /// The tree it was measured on, by Git's name for it -- its working
    /// tree as the build compiled it, each file Git does not ignore -- as a
    /// run's evidence names the tree it gates (decision 0424, point 1), and
    /// as the commit of that tree names it.
    pub tree: String,
    /// Every function with a body of the tree's Rust files.
    pub functions: Vec<Function>,
    /// Every test measured.
    pub tests: Vec<Test>,
    /// Every program whose tests could not be listed -- one whose listing
    /// is not libtest's -- by its crate and target, `<crate>/<kind>/<name>`:
    /// what its tests ran the map cannot say, and it runs whole wherever
    /// its crate does.
    pub unlisted: Vec<String>,
}

/// A function with a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// Its file, from the repository's root.
    pub path: String,
    /// Its name within the file (`atomos_conformance::bodies`).
    pub name: String,
    /// Whether the map's build compiled it: a function of code a `cfg`
    /// left out, or a feature, or that no test program links, was not --
    /// what tests run it, the map cannot say.
    pub compiled: bool,
}

/// A test, as it ran alone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Test {
    /// Its identity, as the lists of `ci/` write it.
    pub identity: String,
    /// The seconds its run took, alone and counted.
    pub seconds: f64,
    /// Whether what it ran is all it ran: its run passed within its bound,
    /// and every function its processes ran is one of the map's programs.
    /// A test without a whole run runs whenever its crate does.
    pub whole: bool,
    /// Whether it is a property test, whose inputs each run draws anew.
    pub property: bool,
    /// The functions it ran, by their index in [`Map::functions`], in
    /// order.
    pub ran: Vec<u32>,
}

impl Test {
    /// The crate it is a test of, as its identity names it.
    #[must_use]
    pub fn crate_name(&self) -> String {
        TestIdentity::of(&self.identity).map_or_else(String::new, |identity| identity.crate_name)
    }

    /// The program it is a test of: its crate and its target, as its
    /// identity names them.
    #[must_use]
    pub fn program(&self) -> String {
        TestIdentity::of(&self.identity).map_or_else(String::new, |identity| {
            format!("{}/{}", identity.crate_name, identity.target)
        })
    }
}

/// The functions of a map by their file and name.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// Each file's functions, by their name: every index of a function of
    /// that name, in order.
    named: BTreeMap<(String, String), Vec<usize>>,
}

impl Index {
    /// The functions of `path` named `name`, by their index: none where
    /// the map holds no such function.
    #[must_use]
    pub fn named(&self, path: &str, name: &str) -> &[usize] {
        self.named
            .get(&(path.to_owned(), name.to_owned()))
            .map_or(&[], Vec::as_slice)
    }
}

impl Map {
    /// Its functions by their file and name.
    #[must_use]
    pub fn index(&self) -> Index {
        let mut named: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for (at, function) in self.functions.iter().enumerate() {
            named
                .entry((function.path.clone(), function.name.clone()))
                .or_default()
                .push(at);
        }
        Index { named }
    }

    /// The map `bytes` hold.
    ///
    /// # Errors
    ///
    /// They are no map's JSON, a test's identity is out of the lists'
    /// form -- of no crate, it would run with none -- or a test names a
    /// function the map does not hold.
    pub fn read(bytes: &[u8]) -> Result<Self, Unread> {
        let map: Self = atomos_json::from_slice(bytes).map_err(Unread::from)?;
        if let Some(test) = map
            .tests
            .iter()
            .find(|test| TestIdentity::of(&test.identity).is_none())
        {
            return Err(Unread::Identity {
                test: test.identity.clone(),
            });
        }
        let functions = map.functions.len();
        if let Some(test) = map.tests.iter().find(|test| {
            test.ran
                .iter()
                .any(|&function| function as usize >= functions)
        }) {
            return Err(Unread::Function {
                test: test.identity.clone(),
            });
        }
        Ok(map)
    }

    /// The map as JSON.
    ///
    /// # Errors
    ///
    /// Where JSON's writer refuses it, as it refuses no map today.
    pub fn written(&self) -> Result<Vec<u8>, Unread> {
        atomos_json::to_vec(self).map_err(Unread::from)
    }
}

atomos_error::error! {
    /// Why a map could not be read or written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// Not a map's JSON: the kind of the fault, never the text.
        #[error("no per-test function map: {fault}")]
        Json {
            /// What kind of fault, as `atomos_json::Error::fault` says it.
            fault: &'static str,
        },
        /// A test's identity is out of the lists' form.
        #[error("the test {test:?} is named out of the lists' form")]
        Identity {
            /// The test, as the map names it.
            test: String,
        },
        /// A test names a function the map does not hold.
        #[error("the test {test} ran a function the map does not hold")]
        Function {
            /// The test.
            test: String,
        },
    }
}

impl From<atomos_json::Error> for Unread {
    /// The fault `error` is of, never its text.
    fn from(error: atomos_json::Error) -> Self {
        Self::Json {
            fault: error.fault(),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Verifies: M0.614 (the map read back as it was written, and refused
    //! where it is no map or a test names a function it does not hold).

    use super::{Function, Map, Test, Unread};

    /// A map of one function and one test that ran `ran`.
    fn map(ran: Vec<u32>) -> Map {
        Map {
            tree: "0".repeat(40),
            functions: vec![Function {
                path: "crates/atomos-a/src/lib.rs".to_owned(),
                name: "first".to_owned(),
                compiled: true,
            }],
            tests: vec![Test {
                identity: "atomos-a/lib/atomos_a/tests::one".to_owned(),
                seconds: 0.5,
                whole: true,
                property: false,
                ran,
            }],
            unlisted: vec!["atomos-a/test/whole".to_owned()],
        }
    }

    // Technique: round trip, and error guessing over what is no map;
    // oracle: the map as it was written.
    #[test]
    fn a_map_reads_back_as_written_and_one_naming_a_function_it_lacks_is_refused() {
        let written = map(vec![0]).written().expect("written");
        assert_eq!(Map::read(&written).expect("read"), map(vec![0]));
        let beyond = map(vec![1]).written().expect("written");
        assert!(matches!(
            Map::read(&beyond),
            Err(Unread::Function { test }) if test == "atomos-a/lib/atomos_a/tests::one"
        ));
        assert!(matches!(Map::read(b"{"), Err(Unread::Json { .. })));
        // A test of no crate's identity is refused: it would run with none.
        let mut unnamed_map = map(vec![0]);
        unnamed_map.tests[0].identity = "no identity".to_owned();
        let unnamed_written = unnamed_map.written().expect("written");
        assert!(matches!(
            Map::read(&unnamed_written),
            Err(Unread::Identity { test }) if test == "no identity"
        ));
        // A map without its unlisted programs is no map: read as none, they
        // would never run.
        let json = String::from_utf8(written).expect("JSON");
        let without = json.replace(",\"unlisted\":[\"atomos-a/test/whole\"]", "");
        assert_ne!(without, json);
        assert!(matches!(
            Map::read(without.as_bytes()),
            Err(Unread::Json { .. })
        ));
        let test = &map(vec![0]).tests[0];
        assert_eq!(test.crate_name(), "atomos-a");
        assert_eq!(test.program(), "atomos-a/lib/atomos_a");
        let unnamed = Test {
            identity: "no identity".to_owned(),
            ..test.clone()
        };
        assert_eq!(unnamed.crate_name(), "");
        assert_eq!(unnamed.program(), "");
    }
}
