// SPDX-License-Identifier: Apache-2.0

//! What a call into ZFS answers when it fails: libzfs's error, by its name
//! in `zfs_error_t` and the description libzfs gives it; or the kernel's,
//! by its errno or its name in `zfs_errno_t` -- never a text to match.

use atomos_zfs_model::answer::Unread;
use atomos_zfs_model::delegation::Unlisted;
use atomos_zfs_model::names::Refused;
use atomos_zfs_model::nvlist::{Malformed, Unencodable};
use atomos_zfs_model::resume::{self, OutOfScope};
use atomos_zfs_model::state::{Incomplete, Scan, Scanned};

use crate::codes;
use crate::raw::ffi;

/// Why a call into ZFS failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// ZFS is not there to be called: its module is not loaded, or
    /// `/dev/zfs` cannot be opened.
    #[error("ZFS cannot be reached: {0}")]
    Unreachable(String),
    /// The library or the kernel module is not of the release atomos pins:
    /// a machine changed by hand, never one atomos built.
    #[error(
        "the {what} is of OpenZFS {said:?}, not of {} that atomos built it with: the machine was changed outside atomos",
        atomos_zfs_model::pin::VERSION
    )]
    Release {
        /// The library or the kernel module.
        what: &'static str,
        /// What it says it is.
        said: String,
    },
    /// libzfs refused: what was done, its error and what it said.
    #[error("{doing}: {description} ({code})")]
    Library {
        /// What was done.
        doing: String,
        /// Its error.
        code: LibraryCode,
        /// What libzfs said of it.
        description: String,
    },
    /// The kernel refused a call of `libzfs_core`: what was done and its
    /// error.
    #[error("{doing}: {code}")]
    Kernel {
        /// What was done.
        doing: String,
        /// Its error.
        code: KernelCode,
    },
    /// libnvpair could not pack a list the library answered: what was done
    /// and its errno.
    #[error(
        "{doing}: libnvpair could not pack the list it answered ({})",
        atomos_error::said(&std::io::Error::from_raw_os_error(*errno))
    )]
    Packing {
        /// What was done.
        doing: String,
        /// libnvpair's errno.
        errno: i32,
    },
    /// The search for a pool on its devices failed (libzutil's
    /// `zpool_search_import()`): what was done, its error and what libzutil
    /// said of it -- its reason, the kernel's where it has one.
    #[error("{doing}: {description} ({code})")]
    Search {
        /// What was done.
        doing: String,
        /// Its error.
        code: SearchCode,
        /// What libzutil said of it.
        description: String,
    },
    /// The feature sets a pool's `compatibility` names could not be read
    /// whole (`zpool_load_compat()`): which, and what libzfs reported --
    /// a file not found, too large or no text, or a feature it does not
    /// know in `/etc/zfs/compatibility.d` -- as `zpool create` refuses it.
    #[error("the feature sets {sets:?} are not read: {report}")]
    Compatibility {
        /// The property's value.
        sets: String,
        /// What libzfs reported.
        report: String,
    },
    /// A pool no longer imported -- exported meanwhile --: what was done.
    #[error("{doing}: the pool is no longer imported")]
    Gone {
        /// What was done.
        doing: String,
    },
    /// A scrub waited for that ended without finishing -- its pool's
    /// export cut it, or a person cancelled or paused it --: what was done,
    /// and the pool's scan as it is after.
    #[error("{doing}: it ended unfinished, the pool's scan {}", unfinished(scan))]
    Unfinished {
        /// What was done.
        doing: String,
        /// The pool's scan after the wait.
        scan: Scan,
    },
    /// A pool that stayed busy (`EZFS_BUSY`) while it was asked again for
    /// as long as its caller allowed: libzfs's last refusal, the time
    /// waited, and the other processes this one can see with ZFS's control
    /// device or a volume open, which may hold it.
    #[error(
        "the pool stayed busy through {waited:?} of asking again, {}",
        held(holders)
    )]
    Busy {
        /// libzfs's last refusal.
        #[source]
        refused: Box<Error>,
        /// The time waited between the asks.
        waited: std::time::Duration,
        /// Each other process seen with one open, `<pid> <command>
        /// (<device>, ...)`.
        holders: Vec<String>,
    },
    /// A pool found on its devices that another host holds, as `zpool
    /// import` without `-f` refuses it: never imported.
    #[error("the pool {pool} is another host's: {claim}")]
    Claimed {
        /// The pool.
        pool: String,
        /// Why it is another host's.
        claim: atomos_zfs_model::state::Claim,
    },
    /// A raw key that is not [`crate::WRAPPING_KEY`] bytes, its length:
    /// refused before the kernel sees it.
    #[error("a raw key is {0} bytes, not {expected}", expected = crate::WRAPPING_KEY)]
    KeyLength(usize),
    /// A name or a value holds a NUL, which C reads as its end.
    #[error("{0:?} holds a NUL and cannot be handed to ZFS")]
    Nul(String),
    /// A list could not be packed for the library.
    #[error("a list for ZFS could not be packed")]
    Unencodable(#[from] Unencodable),
    /// libnvpair refused a list the model packed: the error number it
    /// answered.
    #[error("libnvpair refused a list the binding packed (error {0})")]
    Unpackable(i32),
    /// A list the library answered could not be read.
    #[error("a list ZFS answered could not be read")]
    Malformed(#[from] Malformed),
    /// A pool's configuration lacks what a pool's holds.
    #[error("a pool's configuration could not be read")]
    Incomplete(#[from] Incomplete),
    /// The pool refused a destroy or a property for its room: what was
    /// done, and what the kernel or libzfs said. While a pool is emptied
    /// the room it frees is held for two transaction groups, which
    /// [`crate::Zfs::settled`] waits out.
    #[error("{doing}: the pool has not the room for it ({said})")]
    Room {
        /// What was done.
        doing: String,
        /// What the kernel or libzfs said of it.
        said: String,
    },
    /// Snapshots of more than one pool asked to be taken at one moment,
    /// which no transaction group holds: the first of another pool.
    #[error("{snapshot} is of another pool than the snapshots taken with it at one moment")]
    Pools {
        /// The snapshot of another pool.
        snapshot: String,
    },
    /// A name ZFS does not take, made of one atomos was given, or answered
    /// by ZFS.
    #[error("a name for ZFS was refused")]
    Name(#[from] Refused),
    /// An answer of ZFS's not of the form it answers in.
    #[error("an answer of ZFS's could not be read")]
    Answer(#[from] Unread),
    /// The delegation ZFS answered could not be read.
    #[error("the permissions ZFS answered could not be read")]
    Delegation(#[from] Unlisted),
    /// A grant set on a dataset that is not what ZFS answers back for it.
    #[error("the permissions {permissions} granted on {dataset} are not what ZFS holds for them")]
    Granted {
        /// The dataset.
        dataset: String,
        /// What was granted.
        permissions: String,
    },
    /// A grant taken away from a dataset of which ZFS still holds a
    /// permission.
    #[error("the permissions {permissions} taken away on {dataset} are still held there")]
    Ungranted {
        /// The dataset.
        dataset: String,
        /// What was taken away.
        permissions: String,
    },
    /// The machine's own resume token refused before libzfs read it.
    #[error("a resume token was refused")]
    Token(#[from] resume::Malformed),
    /// The machine's own resume token, which libzfs did not read: corrupt,
    /// its checksum wrong, or its list not one.
    #[error("libzfs did not read the resume token: {0}")]
    Unresumable(String),
    /// The machine's own resume token, which asks no remainder: of a send
    /// atomos does not resume, or its fields out of their form.
    #[error("no send is resumed by the resume token")]
    Remainder(#[from] resume::Unaskable),
    /// A remainder of a send this sender does not serve.
    #[error("a resumed send was refused for the dataset served")]
    Scope(#[from] OutOfScope),
    /// A device to be attached to a pool that is in use, which nothing was
    /// written to: a pool holds it, as its labels say, or it holds a file
    /// system or another format, as its signature says.
    #[error("{device} is not attached: it is {holds}; nothing was written to it")]
    InUse {
        /// The device.
        device: String,
        /// What holds it, or what it holds.
        holds: String,
    },
    /// A device to be attached to a pool that could not be read, which
    /// nothing was written to.
    #[error("{device} is not attached: it could not be read")]
    Unreadable {
        /// The device.
        device: String,
        /// What reading it said.
        #[source]
        said: std::io::Error,
    },
    /// An incremental's start that the dataset served holds no bookmark
    /// of: a resume starts from a bookmark alone.
    #[error("{dataset} holds no bookmark of the GUID {guid} a resumed send starts from")]
    Unmarked {
        /// The dataset served.
        dataset: String,
        /// The GUID the remainder starts from.
        guid: u64,
    },
}

impl Error {
    /// Whether the pool refused a property's value for its room -- a
    /// [`Error::Room`], what [`crate::dataset::Dataset::set`] says of a
    /// reservation the pool has not the room for, or libzfs's
    /// `EZFS_PROPSPACE` -- and for nothing else.
    #[must_use]
    pub fn is_roomless(&self) -> bool {
        match self {
            Self::Room { .. } => true,
            Self::Library { code, .. } => code.0 == ffi::EZFS_PROPSPACE,
            _ => false,
        }
    }

    /// Whether the kernel answered `EPIPE`: what [`crate::Zfs::send`]
    /// answers where the reading end of what it writes into was closed --
    /// its reader gone, no fault of the pool's -- and nothing else.
    #[must_use]
    pub fn is_broken_pipe(&self) -> bool {
        matches!(self, Self::Kernel { code, .. }
            if std::io::Error::from_raw_os_error(code.0).kind() == std::io::ErrorKind::BrokenPipe)
    }

    /// Whether the kernel answered `EINTR`: what [`crate::Zfs::send`]
    /// answers where a signal came while it wrote -- the `SIGPIPE` the
    /// kernel raises at a pipe whose reading end was closed among them,
    /// which the send meets before its `EPIPE` -- and nothing else.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        matches!(self, Self::Kernel { code, .. }
            if std::io::Error::from_raw_os_error(code.0).kind() == std::io::ErrorKind::Interrupted)
    }

    /// Whether libzfs refused as the pool busy (`EZFS_BUSY`): another
    /// reference to it open, and for nothing else.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Library { code, .. } if code.0 == ffi::EZFS_BUSY)
    }
}

/// The other processes seen with `/dev/zfs` or a volume open while a pool
/// stayed busy, said.
fn held(holders: &[String]) -> String {
    if holders.is_empty() {
        return "no other process this one can see has /dev/zfs or a volume open".to_owned();
    }
    format!("/dev/zfs or a volume open in {}", holders.join(", "))
}

/// What the pool's scan `scan` says of a scrub that was waited for.
fn unfinished(scan: &Scan) -> &'static str {
    match scan {
        Scan::None => "says none ran",
        Scan::Running {
            what: Scanned::Scrub,
            ..
        } => "says it runs still, paused or cut",
        Scan::Running { .. } => "says another scan runs",
        Scan::Cancelled { .. } => "says it was cancelled",
        Scan::Finished {
            what: Scanned::Scrub,
            ..
        } => "says it finished",
        Scan::Finished { .. } => "says another scan finished",
    }
}

/// An error of libzfs, `zfs_error_t` (`<libzfs.h>`, OpenZFS 2.4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibraryCode(pub(crate) ffi::zfs_error_t);

impl LibraryCode {
    /// Its name, `EZFS_NOENT`; none for a number 2.4.5 does not have.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        named(&codes::LIBRARY, self.0)
    }

    /// Its number.
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for LibraryCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.word() {
            Some(word) => write!(formatter, "{word}"),
            None => write!(
                formatter,
                "libzfs's error {}, which OpenZFS 2.4.5 does not have",
                self.0
            ),
        }
    }
}

/// An error of libzutil's search for a pool on its devices, as its handle
/// carries it (`lpc_error`, an `int`): one of `lpc_error_t`
/// (`<libzutil.h>`, OpenZFS 2.4.5), or a number it does not have, carried
/// as libzutil set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchCode(pub(crate) i32);

impl SearchCode {
    /// Its name, `LPC_BADPATH`; none for a number 2.4.5 does not have.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        u32::try_from(self.0)
            .ok()
            .and_then(|number| named(&codes::SEARCH, number))
    }

    /// Its number, as libzutil set it.
    #[must_use]
    pub fn number(self) -> i32 {
        self.0
    }
}

impl std::fmt::Display for SearchCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.word() {
            Some(word) => write!(formatter, "{word}"),
            None => write!(
                formatter,
                "libzutil's error {}, which OpenZFS 2.4.5 does not have",
                self.0
            ),
        }
    }
}

/// An error of the kernel's, as `libzfs_core` answers it: an errno, or one
/// of `zfs_errno_t` (`<sys/fs/zfs.h>`, OpenZFS 2.4.5), which begin at
/// 1024.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCode(pub(crate) i32);

impl KernelCode {
    /// Its name, `ZFS_ERR_WRONG_PARENT`, where it is one of
    /// `zfs_errno_t`.
    #[must_use]
    pub fn word(self) -> Option<&'static str> {
        u32::try_from(self.0)
            .ok()
            .and_then(|number| named(&codes::KERNEL, number))
    }

    /// Its number.
    #[must_use]
    pub fn number(self) -> i32 {
        self.0
    }
}

impl std::fmt::Display for KernelCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.word() {
            Some(word) => write!(formatter, "{word}"),
            None if self.0 < 1024 => write!(
                formatter,
                "{}",
                atomos_error::said(&std::io::Error::from_raw_os_error(self.0))
            ),
            None => write!(
                formatter,
                "the kernel's error {}, which OpenZFS 2.4.5 does not have",
                self.0
            ),
        }
    }
}

/// The name of `number` in `table`.
pub(crate) fn named<const N: usize>(
    table: &[(u32, &'static str); N],
    number: u32,
) -> Option<&'static str> {
    table
        .iter()
        .find(|(value, _)| *value == number)
        .map(|(_, word)| *word)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_zfs_model::state::{Scan, Scanned};

    use super::{Error, KernelCode, LibraryCode, SearchCode};
    use crate::codes;

    /// Verifies: REQ-ZFS-8. Technique: equivalence partitioning of the
    /// scan a scrub that ended unfinished leaves. Oracle: specification
    /// (`pool_scan_stat_t`'s functions and phases).
    #[test]
    fn a_scrub_ended_unfinished_is_said_by_the_scan_it_left() {
        let said = |scan| {
            Error::Unfinished {
                doing: "waiting for the pool data's scrub".to_owned(),
                scan,
            }
            .to_string()
        };
        let scrub = Scanned::Scrub;
        for (scan, says) in [
            (Scan::None, "says none ran"),
            (
                Scan::Running {
                    what: scrub,
                    examined: 0,
                    to_examine: 1,
                },
                "says it runs still, paused or cut",
            ),
            (
                Scan::Running {
                    what: Scanned::Resilver,
                    examined: 0,
                    to_examine: 1,
                },
                "says another scan runs",
            ),
            (Scan::Cancelled { what: scrub }, "says it was cancelled"),
            (
                Scan::Finished {
                    what: scrub,
                    errors: 0,
                },
                "says it finished",
            ),
            (
                Scan::Finished {
                    what: Scanned::Resilver,
                    errors: 0,
                },
                "says another scan finished",
            ),
        ] {
            assert_eq!(
                said(scan),
                format!(
                    "waiting for the pool data's scrub: it ended unfinished, the pool's scan {says}"
                )
            );
        }
    }

    /// The names of the constants of `prefix`, of the type `kind`, the
    /// generated binding declares.
    fn generated(prefix: &str, kind: &str) -> BTreeSet<String> {
        include_str!("raw/ffi.rs")
            .lines()
            .filter_map(|line| line.strip_prefix("pub const "))
            .filter_map(|rest| rest.split_once(": "))
            .filter(|(name, rest)| {
                name.starts_with(prefix) && rest.starts_with(&format!("{kind} ="))
            })
            .map(|(name, _)| name.to_owned())
            .collect()
    }

    /// Verifies: REQ-ZFS-6. Technique: exhaustive over the four
    /// enumerations. Oracle: the generated binding (OpenZFS 2.4.5's
    /// headers): every constant is a row, and every row a constant.
    #[test]
    fn every_value_of_the_four_enumerations_is_mapped_by_its_name() {
        for (table, prefix, kind) in [
            (codes::LIBRARY.to_vec(), "EZFS_", "zfs_error"),
            (codes::KERNEL.to_vec(), "ZFS_ERR_", "zfs_errno_t"),
            (codes::STATUS.to_vec(), "ZPOOL_STATUS_", "zpool_status_t"),
            (codes::SEARCH.to_vec(), "LPC_", "lpc_error"),
        ] {
            let rows: BTreeSet<String> = table.iter().map(|(_, word)| (*word).to_owned()).collect();
            assert_eq!(rows, generated(prefix, kind), "{prefix}");
            let numbers: BTreeSet<u32> = table.iter().map(|(number, _)| *number).collect();
            assert_eq!(numbers.len(), table.len(), "{prefix}: a number twice");
        }
    }

    /// Verifies: REQ-ZFS-6. Technique: equivalence partitioning, a named
    /// error, an unnamed one, an errno. Oracle: specification.
    #[test]
    fn an_error_is_said_by_its_name_or_its_number() {
        assert_eq!(LibraryCode(2009).to_string(), "EZFS_NOENT");
        assert_eq!(LibraryCode(2009).number(), 2009);
        assert_eq!(
            LibraryCode(1).to_string(),
            "libzfs's error 1, which OpenZFS 2.4.5 does not have"
        );
        assert_eq!(KernelCode(1024).to_string(), "ZFS_ERR_CHECKPOINT_EXISTS");
        assert_eq!(KernelCode(1024).number(), 1024);
        assert_eq!(KernelCode(2).word(), None);
        assert!(
            KernelCode(2)
                .to_string()
                .contains("No such file or directory")
        );
        assert_eq!(
            KernelCode(5000).to_string(),
            "the kernel's error 5000, which OpenZFS 2.4.5 does not have"
        );
        assert_eq!(KernelCode(-1).word(), None);
        assert_eq!(SearchCode(2001).to_string(), "LPC_BADPATH");
        assert_eq!(SearchCode(2001).number(), 2001);
        assert_eq!(
            SearchCode(7).to_string(),
            "libzutil's error 7, which OpenZFS 2.4.5 does not have"
        );
        // Refused for want of the pool's room, and for anything else.
        let refused = |code| Error::Library {
            doing: "setting reservation of data/j to 9".to_owned(),
            code: LibraryCode(code),
            description: String::new(),
        };
        assert!(refused(crate::raw::ffi::EZFS_PROPSPACE).is_roomless());
        assert!(!refused(crate::raw::ffi::EZFS_POOLREADONLY).is_roomless());
        assert!(!Error::KeyLength(31).is_roomless());
        let room = Error::Room {
            doing: "setting reservation of data/j to 9".to_owned(),
            said: "size is greater than available space, EZFS_PROPSPACE".to_owned(),
        };
        assert!(room.is_roomless());
        // Refused as busy, and for anything else; one that lasted said
        // with its holders or with none seen, its refusal the cause.
        assert!(refused(crate::raw::ffi::EZFS_BUSY).is_busy());
        assert!(!refused(crate::raw::ffi::EZFS_PROPSPACE).is_busy());
        assert!(!Error::KeyLength(31).is_busy());
        // A send whose reader went, told from a send the pool failed.
        let sending = |code| Error::Kernel {
            doing: "sending data/j@a raw, whole".to_owned(),
            code: KernelCode(code),
        };
        assert!(sending(32).is_broken_pipe());
        assert!(!sending(5).is_broken_pipe());
        assert!(!refused(32).is_broken_pipe());
        assert!(sending(4).is_interrupted());
        assert!(!sending(32).is_interrupted() && !refused(4).is_interrupted());
        let lasted = |holders: &[&str]| Error::Busy {
            refused: Box::new(Error::Library {
                doing: "letting go of the pool data".to_owned(),
                code: LibraryCode(crate::raw::ffi::EZFS_BUSY),
                description: "pool is busy".to_owned(),
            }),
            waited: crate::pool::BUSY_WHOLE,
            holders: holders.iter().map(|one| (*one).to_owned()).collect(),
        };
        assert_eq!(
            atomos_error::said(&lasted(&["549 zed (/dev/zfs)", "7 qemu (/dev/zd0)"])),
            "the pool stayed busy through 5s of asking again, /dev/zfs or a volume open in \
             549 zed (/dev/zfs), 7 qemu (/dev/zd0): letting go of the pool data: pool is busy \
             (EZFS_BUSY)"
        );
        assert!(
            lasted(&[])
                .to_string()
                .ends_with("no other process this one can see has /dev/zfs or a volume open")
        );
        // libnvpair's errno packing an answer, said as libnvpair's.
        assert_eq!(
            Error::Packing {
                doing: "looking for the pool 0 on its devices".to_owned(),
                errno: 12,
            }
            .to_string(),
            format!(
                "looking for the pool 0 on its devices: libnvpair could not pack the list it \
                 answered ({})",
                atomos_error::said(&std::io::Error::from_raw_os_error(12))
            )
        );
        // Carried as libzutil set it, a number below nought among them:
        // never read as another error.
        assert_eq!(SearchCode(-2003).word(), None);
        assert_eq!(SearchCode(-2003).number(), -2003);
        assert_eq!(
            SearchCode(-2003).to_string(),
            "libzutil's error -2003, which OpenZFS 2.4.5 does not have"
        );
    }
}
