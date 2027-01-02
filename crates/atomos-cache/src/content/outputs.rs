// SPDX-License-Identifier: Apache-2.0

//! The output index: for every action's key, the digest of what it made
//! -- recorded **once**, and recorded whether its bytes are kept or not,
//! since the digest is what lets everything after it be keyed without
//! its bytes.
//!
//! ## Written once
//!
//! A key covers everything an action is made from, so an action run again
//! under it makes the same bytes. One that does not is irreproducible, and
//! that is a finding: [`Recorded::Irreproducible`] names both digests, and
//! the index keeps the first -- never the second in its place, which would
//! make the index say whatever the last builder made (roadmap M15.45: each
//! key written once). The entry is put in place by a link that makes no
//! name already taken ([`crate::Store::put_once`]), so of two builders at
//! once one records and the other is compared with it.
//!
//! ## Early cutoff
//!
//! What follows an action is keyed by the **digests of its inputs'
//! outputs** ([`key`]), never by their keys. An input made again that makes
//! the same bytes as before leaves every key after it as it was, and
//! nothing after it runs: Shake's and Bazel's early cutoff, compared with
//! the same input's previous output and never with every output there is.
//!
//! ## Shallow lookups
//!
//! The same index answers what a build would do without restoring
//! anything: [`Outputs::shallow`] walks a plan's actions in order, each
//! key from the recorded outputs of the actions before it. Where every
//! action of an image, its UKI and its tests is recorded, nothing moves.
//!
//! ## Namespaces, and whom a reader trusts
//!
//! Bytes are content-addressed and held to their digests on every read,
//! so they are shared by everyone. The mapping from a key to an output is
//! not: it is what a builder says, and it is kept per [`Namespace`].
//! `release` is written only by the release job on the release machine
//! (the origin's write access protects it), and every reader holds each of
//! its entries to the landing's base line index ([`BaseLine`]) before it
//! takes one; a pull request's own namespace is read only by its own later
//! stages and never promoted; a person's builds are `local`, read by
//! nobody else.

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_cryptography::digest::framed;

use super::Digest;
use crate::{Error, Store};

/// What every recorded output starts with: its format's name, and no
/// number of a form (Q-535).
const MAGIC: &[u8; 21] = b"atomos-cache-outputs\n";

/// An action's key: the framed SHA-256 of everything it is made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(pub [u8; 32]);

/// Whose word an output is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Namespace {
    /// The release job's, on the release machine: what every landing's
    /// base line index names, read by everybody against it.
    Release,
    /// A pull request's builds on the gate VMs, by its number: read by its
    /// own later stages, never promoted.
    PullRequest(u64),
    /// A person's own builds: never uploaded, read by nobody else.
    Local,
}

impl Namespace {
    /// Its name, as an entry is named under it.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Release => "release".to_owned(),
            Self::PullRequest(number) => format!("ci/{number}"),
            Self::Local => "local".to_owned(),
        }
    }

    /// The namespaces a build of this one reads, in the order it asks
    /// them: the release's first, then its own. Never another pull
    /// request's, nor a person's: a word nobody vouches for is read only
    /// by whoever wrote it.
    #[must_use]
    pub fn reads(self) -> Vec<Self> {
        match self {
            Self::Release => vec![Self::Release],
            own => vec![Self::Release, own],
        }
    }
}

/// What an action made, as the index records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Output {
    /// The digest of what it made: an artefact's manifest's, a file's
    /// content's.
    pub digest: Digest,
    /// How long making it took: what the executor weighs against how long
    /// restoring it takes, to keep its bytes or make them again
    /// (primitivesplan §4.4); its digest is recorded either way.
    pub took: Duration,
}

/// What became of an output offered to the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// It is the first under its key, and recorded.
    First,
    /// The same digest is recorded under its key already: the action is
    /// reproducible, and everything keyed by its output stays as it was.
    Repeated,
    /// Another digest is recorded under its key: the action made other
    /// bytes from the same inputs. A finding, to be said; the index keeps
    /// what it had.
    Irreproducible {
        /// What the index has, and keeps.
        recorded: Output,
        /// What was offered.
        offered: Output,
    },
}

/// What a lookup found under a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// An output, and the namespace whose word it is.
    Recorded(Output, Namespace),
    /// Nothing any namespace read records: the action runs.
    Unrecorded,
    /// An entry of the release's that the base line index does not name
    /// with that digest -- or a release read with no base line index to
    /// hold it to: refused, and the action runs. Said, since an entry
    /// nobody vouches for in the release's place is a store somebody
    /// wrote into.
    Unvouched(Output),
}

/// The outputs a landing's base line index names for the release, by key
/// -- as its reader made them of the index once its signature held
/// (roadmap M24.7). Every entry of the release's namespace is held to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BaseLine {
    outputs: BTreeMap<Key, Digest>,
}

impl BaseLine {
    /// The base line naming `outputs`.
    #[must_use]
    pub fn new(outputs: BTreeMap<Key, Digest>) -> Self {
        Self { outputs }
    }

    /// Whether it names `digest` as the output of `key`.
    #[must_use]
    pub fn vouches(&self, key: &Key, digest: &Digest) -> bool {
        self.outputs.get(key) == Some(digest)
    }
}

/// The output index of a cache: its entries in a store of their own.
#[derive(Debug, Clone)]
pub struct Outputs {
    store: Store,
}

impl Outputs {
    /// The index kept in `store`.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    /// `output` offered as what the action of `key` made, in `namespace`:
    /// recorded where nothing is, compared where something is.
    ///
    /// # Errors
    ///
    /// [`Error`] where the store cannot be written or read.
    pub fn record(
        &self,
        namespace: Namespace,
        key: &Key,
        output: &Output,
    ) -> Result<Recorded, Error> {
        let name = entry_name(namespace, key);
        let Some(earlier) = self
            .store
            .put_once(&name, &encode(namespace, key, output))?
        else {
            return Ok(Recorded::First);
        };
        match decode(&earlier).filter(|(named, keyed, _)| *named == namespace && keyed == key) {
            Some((_, _, recorded)) if recorded.digest == output.digest => Ok(Recorded::Repeated),
            Some((_, _, recorded)) => Ok(Recorded::Irreproducible {
                recorded,
                offered: *output,
            }),
            // An entry under the name that is no record of this key: not
            // one the index wrote. It is left where it is, and said.
            None => Err(Error::Unusable {
                path: self.store.path().join(&name).display().to_string(),
                source: std::io::Error::other(
                    "holds no record of the key it is named by, and the index writes each once",
                ),
            }),
        }
    }

    /// What the action of `key` made, as a build of `namespace` reads it:
    /// each namespace it reads in turn, the release's held to `base_line`.
    /// Each entry is read unmarked, and only the one taken is marked used
    /// and noted: a release's entry the base line refuses -- one planted in
    /// a pull-through copy -- is kept alive by no build that refuses it.
    ///
    /// # Errors
    ///
    /// [`Error`] where an entry cannot be marked used.
    pub fn found(
        &self,
        namespace: Namespace,
        key: &Key,
        base_line: Option<&BaseLine>,
    ) -> Result<Found, Error> {
        let mut unvouched = None;
        for reading in namespace.reads() {
            let Some(output) = self.read(reading, key)? else {
                continue;
            };
            if reading != Namespace::Release
                || base_line.is_some_and(|base_line| base_line.vouches(key, &output.digest))
            {
                self.store.mark_used(&entry_name(reading, key))?;
                return Ok(Found::Recorded(output, reading));
            }
            unvouched = Some(output);
        }
        Ok(unvouched.map_or(Found::Unrecorded, Found::Unvouched))
    }

    /// The output recorded under `key` in `namespace` alone, where an
    /// entry of this form records it.
    fn read(&self, namespace: Namespace, key: &Key) -> Result<Option<Output>, Error> {
        Ok(self
            .store
            .get_unmarked(&entry_name(namespace, key))?
            .and_then(|bytes| decode(&bytes))
            .filter(|(named, keyed, _)| *named == namespace && keyed == key)
            .map(|(_, _, output)| output))
    }

    /// What a build of `namespace` would do for `plan`, without restoring
    /// anything: each action keyed by its own inputs and the outputs
    /// recorded for the actions it reads, in the plan's order.
    ///
    /// # Errors
    ///
    /// [`Error`] where an entry cannot be marked used.
    pub fn shallow(
        &self,
        namespace: Namespace,
        base_line: Option<&BaseLine>,
        plan: &Plan,
    ) -> Result<Vec<Standing>, Error> {
        let mut standings: Vec<Standing> = Vec::with_capacity(plan.actions.len());
        for action in &plan.actions {
            let inputs = action
                .inputs
                .iter()
                .map(|input| match standings.get(*input) {
                    Some(Standing::Recorded { output, .. }) => Some(output.digest),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>();
            let standing = match inputs {
                None => Standing::Waits,
                Some(inputs) => {
                    let key = key(&action.own, &inputs);
                    match self.found(namespace, &key, base_line)? {
                        Found::Recorded(output, _) => Standing::Recorded { key, output },
                        Found::Unrecorded => Standing::Runs { key },
                        Found::Unvouched(output) => Standing::Unvouched { key, output },
                    }
                }
            };
            standings.push(standing);
        }
        Ok(standings)
    }
}

/// A plan's actions, each after every action it reads: what a shallow
/// lookup walks, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    actions: Vec<Action>,
}

atomos_error::error! {
    /// An action that reads one that does not come before it.
    #[error("the action at {action} reads the action at {input}, which does not come before it")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unordered {
        /// Where the action is in the plan.
        pub action: usize,
        /// Where the action it reads is.
        pub input: usize,
    }
}

impl Plan {
    /// The plan of `actions`, where each reads only actions before it.
    ///
    /// # Errors
    ///
    /// [`Unordered`], naming the first action that reads one that does not
    /// come before it -- itself, or one after it.
    pub fn new(actions: Vec<Action>) -> Result<Self, Unordered> {
        for (action, read) in actions.iter().enumerate() {
            if let Some(input) = read.inputs.iter().find(|input| **input >= action) {
                return Err(Unordered {
                    action,
                    input: *input,
                });
            }
        }
        Ok(Self { actions })
    }

    /// Its actions, in order.
    #[must_use]
    pub fn actions(&self) -> &[Action] {
        &self.actions
    }
}

/// One action of a plan, as a shallow lookup walks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// The digest of everything it is made from but its inputs' outputs:
    /// its realiser's epoch, its parameters, its pinned downloads.
    pub own: [u8; 32],
    /// The actions before it whose outputs it reads, by their place in
    /// the plan.
    pub inputs: Vec<usize>,
}

/// Where an action of a plan stands, as a shallow lookup finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Its output is recorded: it does not run, and what reads it is keyed
    /// by it.
    Recorded {
        /// Its key.
        key: Key,
        /// What it made.
        output: Output,
    },
    /// Its key is known and nothing is recorded under it: it runs.
    Runs {
        /// Its key.
        key: Key,
    },
    /// Only an entry of the release's that the base line index does not
    /// vouch for is recorded under its key: it runs, and the entry is a
    /// finding to say ([`Found::Unvouched`]).
    Unvouched {
        /// Its key.
        key: Key,
        /// What the entry says it made.
        output: Output,
    },
    /// An action it reads runs first: its key is known only then.
    Waits,
}

/// The key of an action made from `own` and the outputs of the actions it
/// reads, `inputs`, in the order it reads them: the outputs, never their
/// keys, so that an input made again into the same bytes changes nothing
/// after it.
#[must_use]
pub fn key(own: &[u8; 32], inputs: &[Digest]) -> Key {
    let mut fields: Vec<&[u8]> = vec![own];
    fields.extend(inputs.iter().map(|input| &input.0[..]));
    Key(framed("atomos action", &fields))
}

/// The name an output of `key` is recorded under in `namespace`.
fn entry_name(namespace: Namespace, key: &Key) -> String {
    atomos_hexadecimal::encode(framed(
        "atomos output",
        &[namespace.name().as_bytes(), &key.0],
    ))
}

/// The record of `output` for `key` in `namespace`, as the index keeps it:
/// its form's name, the namespace's name, the key, the output's digest and
/// how long it took in nanoseconds -- each number little-endian, the name
/// its length first.
#[must_use]
pub fn encode(namespace: Namespace, key: &Key, output: &Output) -> Vec<u8> {
    let name = namespace.name();
    let mut out = MAGIC.to_vec();
    out.extend(u32::try_from(name.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend(name.as_bytes());
    out.extend(key.0);
    out.extend(output.digest.0);
    out.extend(
        u64::try_from(output.took.as_nanos())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    out
}

/// The record written as `bytes`, where they are one of this form and
/// nothing else.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<(Namespace, Key, Output)> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (length, rest) = rest.split_first_chunk::<4>()?;
    let (name, rest) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*length)).ok()?)?;
    let namespace = namespace_named(std::str::from_utf8(name).ok()?)?;
    let (key, rest) = rest.split_first_chunk::<32>()?;
    let (digest, rest) = rest.split_first_chunk::<32>()?;
    let (took, rest) = rest.split_first_chunk::<8>()?;
    rest.is_empty().then(|| {
        (
            namespace,
            Key(*key),
            Output {
                digest: Digest(*digest),
                took: Duration::from_nanos(u64::from_le_bytes(*took)),
            },
        )
    })
}

/// The namespace named `name`, in the one way [`Namespace::name`] writes
/// it.
fn namespace_named(name: &str) -> Option<Namespace> {
    match name {
        "release" => Some(Namespace::Release),
        "local" => Some(Namespace::Local),
        _ => {
            let number = name.strip_prefix("ci/")?;
            // The one way: digits, no sign, no leading zero.
            (number == "0" || !number.starts_with('0'))
                .then(|| number.parse().ok())
                .flatten()
                .filter(|_| number.bytes().all(|byte| byte.is_ascii_digit()))
                .map(Namespace::PullRequest)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Namespace, namespace_named};

    /// Verifies: REQ-BUILD-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_namespace_is_read_back_from_its_one_name_alone() {
        // Technique: equivalence partitions of a name. Oracle: the one way
        // `Namespace::name` writes each.
        for namespace in [
            Namespace::Release,
            Namespace::Local,
            Namespace::PullRequest(0),
            Namespace::PullRequest(4711),
            Namespace::PullRequest(u64::MAX),
        ] {
            assert_eq!(namespace_named(&namespace.name()), Some(namespace));
        }
        for other in [
            "", "Release", "ci/", "ci/01", "ci/+1", "ci/-1", "ci/1a", "pr/1",
        ] {
            assert_eq!(namespace_named(other), None, "{other}");
        }
    }
}
