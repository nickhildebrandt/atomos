// SPDX-License-Identifier: Apache-2.0

//! The layer normalised (the study's §5.4, decision 0326 points 14 and 17):
//! what the overlay copied up and the action did not change is no change,
//! and what no image keeps -- logs, caches, a machine's identity,
//! bytecode stamped with a time, what a booted machine mounts over -- is
//! dropped by one rule for every program action, counted by its class and
//! said in the action's summary.
//!
//! The overlay the sandbox lays is mounted with `metacopy`, `redirect_dir`
//! and `index` off and with `userxattr` (`sandbox::mounts`), so its upper
//! layer holds whole copies and its whiteouts and opaque directories in
//! the `user.overlay.` namespace alone; the sandbox's reader
//! (`sandbox::tree::read_upper`) has read them already, and leaves out the
//! overlay's own attributes.

use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sandbox::Cache;

use super::places::within;

/// Whether `entry`, at `key` in the layer, is what the tree held there
/// before the action: the same content -- a file's bytes, a link's target,
/// a directory --, mode, owner and extended attributes. A copy-up that
/// changed nothing, as the overlay makes of every directory above a path
/// written and of a file opened for writing and left as it was.
#[must_use]
pub fn unchanged(key: &str, entry: &Entry, below: &Rootfs) -> bool {
    below.entries().get(key).is_some_and(|before| {
        named(before, below) == named(entry, below)
            && before.mode == entry.mode
            && before.owner == entry.owner
            && before.xattrs == entry.xattrs
    })
}

/// What an entry holds, a further name of a file below read as the file
/// it names: the overlay copies such a name up as a file of its own.
fn named<'t>(entry: &'t Entry, below: &'t Rootfs) -> Option<&'t Content> {
    match &entry.content {
        Content::HardLink(first) => below.entries().get(first).map(|first| &first.content),
        content => Some(content),
    }
}

/// What no image keeps of what an action left, by its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dropped {
    /// A log: a booted machine's journal is where logs go.
    Log,
    /// A cache, which a program makes again -- the image's own caches the
    /// build makes last, over the finished tree (`atomos_modulekit::sandbox::Cache`).
    Cache,
    /// A machine's identity, which every machine makes for itself.
    Identity,
    /// Python's bytecode in a `__pycache__` stamped with its source's time,
    /// which differs from build to build; the forms based on its source's
    /// hash are kept, and so is bytecode beside the sources (decision 0326
    /// point 17).
    Bytecode,
    /// What a booted machine mounts over or empties at every start --
    /// `/run`, `/tmp`, `/dev`, `/proc`, `/sys` --, which no machine would
    /// ever see.
    Runtime,
}

impl Dropped {
    /// Every class, in the order a summary says them.
    pub const ALL: [Self; 5] = [
        Self::Log,
        Self::Cache,
        Self::Identity,
        Self::Bytecode,
        Self::Runtime,
    ];

    /// How a summary names one of the class, and more than one.
    #[must_use]
    pub const fn nouns(self) -> (&'static str, &'static str) {
        match self {
            Self::Log => ("log", "logs"),
            Self::Cache => ("cache", "caches"),
            Self::Identity => ("machine identity", "machine identities"),
            Self::Bytecode => ("time-stamped bytecode file", "time-stamped bytecode files"),
            Self::Runtime => ("runtime file", "runtime files"),
        }
    }

    /// The class `entry` at `key` is dropped by, if any.
    #[must_use]
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "Python writes and imports its bytecode as `.pyc` alone (PEP 3147): a `.PYC` is none of it"
    )]
    pub fn of(key: &str, entry: &Entry) -> Option<Self> {
        if within(key, "var/log") {
            Some(Self::Log)
        } else if within(key, "var/cache") || Cache::ALL.into_iter().any(|cache| cache.writes(key))
        {
            Some(Self::Cache)
        } else if key == "etc/machine-id" || key == "var/lib/dbus/machine-id" {
            Some(Self::Identity)
        } else if key.contains("/__pycache__/") && key.ends_with(".pyc") && time_stamped(entry) {
            Some(Self::Bytecode)
        } else if ["run", "tmp", "dev", "proc", "sys"]
            .into_iter()
            .any(|place| within(key, place))
        {
            Some(Self::Runtime)
        } else {
            None
        }
    }
}

/// Whether a file of Python's bytecode is stamped with its source's time:
/// its header's flags, the little-endian word after the magic number, all
/// clear (PEP 552) -- where a hash-based one, checked or not, is the same
/// for the same source. Only a cache's file is dropped: in `__pycache__`
/// (PEP 3147), made again from its source; a file of bytecode beside the
/// sources may be the only form of a program's code.
fn time_stamped(entry: &Entry) -> bool {
    matches!(&entry.content, Content::File(bytes) if bytes.get(4..8) == Some(&[0, 0, 0, 0][..]))
}
