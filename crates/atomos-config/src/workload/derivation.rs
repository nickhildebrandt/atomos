// SPDX-License-Identifier: Apache-2.0

//! What a reference and an entry derive, each a typed value with a form a
//! person reads (research `platform-services.md` §3.2): the six questions
//! every reference answers, and the four every entry does.
//!
//! A derivation that does not apply says so, with its reason
//! ([`Answer::NotApplicable`]), so that a deliberate absence is told from an
//! omission. Every value prints ([`fmt::Display`]), so that what is derived
//! is said (decision 0100); the objects a later row renders from these --
//! a `NetworkPolicy` edge, a binding directory, a certificate -- are typed
//! here and rendered there.

use std::fmt;

/// A derivation's answer: the value, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    /// What it derives.
    Derived(T),
    /// Why it does not apply here.
    NotApplicable(Reason),
}

impl<T> Answer<T> {
    /// What it derives, where it applies.
    #[must_use]
    pub fn derived(&self) -> Option<&T> {
        match self {
            Self::Derived(value) => Some(value),
            Self::NotApplicable(_) => None,
        }
    }
}

impl<T: fmt::Display> fmt::Display for Answer<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Derived(value) => write!(formatter, "{value}"),
            Self::NotApplicable(reason) => write!(formatter, "not applicable: {reason}"),
        }
    }
}

/// Why a derivation does not apply: a sentence, never empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reason(pub &'static str);

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// Which written entry a reference names, and the objects each reference
/// needs that have no alternative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// The entry, as a person names it: `the database shop of the cluster
    /// shop-db`.
    pub entry: String,
    /// The objects made for this reference alone.
    pub objects: Vec<Object>,
}

impl fmt::Display for Instance {
    /// Nothing for an instance of no entry: what says nothing prints
    /// nothing, and the registry's contract refuses it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.entry.is_empty() {
            return Ok(());
        }
        formatter.write_str(&self.entry)?;
        if !self.objects.is_empty() {
            let objects: Vec<String> = self.objects.iter().map(ToString::to_string).collect();
            write!(formatter, "; {}", objects.join(", "))?;
        }
        Ok(())
    }
}

/// An object made for one reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Object {
    /// A PostgreSQL role (DAS-100).
    Role(String),
    /// A Valkey ACL user, named by the workload's SPIFFE ID.
    AclUser(String),
    /// The workload's access key to its buckets.
    AccessKey(String),
    /// The workload's mount of a volume at a path in its image's tree.
    Mount(String),
}

impl fmt::Display for Object {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Role(name) => write!(formatter, "role {name}"),
            Self::AclUser(name) => write!(formatter, "ACL user {name}"),
            Self::AccessKey(name) => write!(formatter, "access key {name}"),
            Self::Mount(path) => write!(formatter, "mounted at {path}"),
        }
    }
}

/// How a workload proves who it is to what it refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// A client certificate per role from atomos CA, which the node's
    /// pooler holds and presents (DAS-205): never in the workload's
    /// container.
    ClientCertificates {
        /// The roles that log in.
        roles: Vec<String>,
    },
    /// The workload's SPIFFE ID (an X.509 SVID), presented for it by the
    /// node's proxy of the protocol's family.
    Identity {
        /// The SPIFFE ID.
        id: String,
    },
    /// An access key, in a credentials file the workload reads.
    AccessKey {
        /// The file.
        file: String,
    },
}

impl fmt::Display for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // No role, no certificate: nothing said.
            Self::ClientCertificates { roles } if roles.is_empty() => Ok(()),
            Self::ClientCertificates { roles } => write!(
                formatter,
                "a client certificate from atomos CA for each of {}, held by the node's pooler",
                roles.join(", ")
            ),
            Self::Identity { id } => write!(
                formatter,
                "the workload's identity {id}, presented by the node's proxy"
            ),
            Self::AccessKey { file } => write!(formatter, "an access key in {file}"),
        }
    }
}

/// The one network path a reference opens, and to whom alone (rules.md,
/// "Reachability": a reference opens the referent to the referrer alone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// The workload whose pods it opens from.
    pub from: String,
    /// What they reach: a service of the entry, or the other workload.
    pub to: String,
    /// The port, where the reference fixes it.
    pub port: Option<u16>,
    /// What carries it from the pod: the node's pooler or proxy, where one
    /// does.
    pub through: Option<&'static str>,
}

impl fmt::Display for Reach {
    /// Nothing for a path with no end.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.from.is_empty() || self.to.is_empty() {
            return Ok(());
        }
        write!(formatter, "{} to {}", self.from, self.to)?;
        if let Some(port) = self.port {
            write!(formatter, " on {port}")?;
        }
        if let Some(through) = self.through {
            write!(formatter, ", through {through}")?;
        }
        Ok(())
    }
}

/// What appears in the workload's container, and how the image finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Projection {
    /// A binding directory by the Service Binding specification, with its
    /// `type`, and the address on the pod's loopback it names.
    Binding {
        /// The directory: `/bindings/<name>`.
        directory: String,
        /// The binding's `type`.
        kind: &'static str,
        /// The loopback address and port.
        address: String,
    },
    /// The volume, at the path the image expects.
    Mounted {
        /// The path.
        path: String,
    },
}

impl fmt::Display for Projection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Binding {
                directory,
                kind,
                address,
            } => write!(formatter, "{directory} of type {kind}, at {address}"),
            Self::Mounted { path } => write!(formatter, "mounted at {path}"),
        }
    }
}

/// What is measured, shown and alerted of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// What is measured.
    pub measured: Vec<&'static str>,
}

impl fmt::Display for Observation {
    /// Nothing where nothing is measured.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.measured.is_empty() {
            return Ok(());
        }
        write!(formatter, "measured: {}", self.measured.join(", "))
    }
}

/// What is backed up, how, and what can be restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// The cluster's write-ahead log archived continuously, restorable to
    /// any instant: a database.
    Archived,
    /// In its pool's snapshots, copied off the machine with the project's
    /// backup: a volume, a store's append-only file.
    Snapshotted,
    /// Its shards backed up from every server (roadmap M23.15): a bucket.
    Sharded,
    /// Never backed up, and why.
    Never(&'static str),
    /// Restored together with the workload it uses, to one instant.
    RestoredWith(String),
    /// Restored apart from the workload it uses.
    RestoredApart(String),
}

impl fmt::Display for Protection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archived => formatter.write_str("its write-ahead log archived continuously"),
            Self::Snapshotted => {
                formatter.write_str("in its pool's snapshots, copied off the machine")
            }
            Self::Sharded => formatter.write_str("its shards backed up from every server"),
            Self::Never(why) => write!(formatter, "never backed up: {why}"),
            Self::RestoredWith(other) => write!(formatter, "restored together with {other}"),
            Self::RestoredApart(other) => write!(formatter, "restored apart from {other}"),
        }
    }
}

/// How an entry's engine and its data move to a newer version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upgrade {
    /// The newest stable major atomos releases, reaching the entry only
    /// with a release that tested it; minor versions automatic (the owner,
    /// 2026-12-22 21:39 and 21:40).
    ReleasedMajor {
        /// The engine.
        engine: &'static str,
    },
    /// The maker's image, pinned by digest in the lock list and raised by
    /// the daily check (Q-401, roadmap M5.35).
    PinnedImage {
        /// The image's repository.
        image: &'static str,
    },
    /// The engine is atomos's own, upgraded with atomos.
    WithAtomos {
        /// What it is.
        engine: &'static str,
    },
}

impl fmt::Display for Upgrade {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReleasedMajor { engine } => write!(
                formatter,
                "{engine}'s newest stable major, with the atomos release that tested it; \
                 minor versions as they come"
            ),
            Self::PinnedImage { image } => write!(
                formatter,
                "{image}, pinned by digest in the lock list and raised by the daily check"
            ),
            Self::WithAtomos { engine } => write!(formatter, "{engine}, with atomos"),
        }
    }
}
