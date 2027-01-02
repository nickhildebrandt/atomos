// SPDX-License-Identifier: Apache-2.0

//! What the check decides of one dataset, from what it read of ZFS and of
//! the snapshot: how the machine knows the snapshot as its own, why it
//! refuses one, what its moment marker says, and the lines it says and
//! marks -- with no ZFS, so that every decision is a test's.

use std::fmt;

use atomos_backup_endpoint_interface::Signature;
use atomos_backup_moment::SNAPSHOT_PREFIX;
use atomos_backup_moment::keeping::{MARKED_MOMENT, NAMESPACE, READ_WHOLE};
use atomos_error::said;
use atomos_zfs_model::bookmarks::Marked;

use crate::read::Ended;

/// How many bytes of a moment marker are read: a marker is one line of a
/// few dozen, and what is longer is no marker.
pub(crate) const MARKER_READ: usize = 512;

/// The armour of an SSHSIG signature, around its base64 (`PROTOCOL.sshsig`).
const ARMOUR: (&str, &str) = (
    "-----BEGIN SSH SIGNATURE-----",
    "-----END SSH SIGNATURE-----",
);

/// How long a line of the armour is, as `ssh-keygen` writes it.
const ARMOUR_LINE: usize = 70;

/// A moment as the check's lines say it: the snapshot's name without the
/// backup's prefix.
pub(crate) fn said_moment(moment: &str) -> &str {
    moment.strip_prefix(SNAPSHOT_PREFIX).unwrap_or(moment)
}

/// Why no bookmark of the live dataset knows a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// The live dataset keeps no bookmark of the backup's: a pool made
    /// anew, or one that lost them.
    NoneKept,
    /// It keeps some, and none has the snapshot's GUID.
    NoneHasIt,
}

impl Unknown {
    /// Said of the live dataset `live`.
    fn of(self, live: &str) -> String {
        match self {
            Self::NoneKept => format!("{live} keeps no bookmark"),
            Self::NoneHasIt => format!("no bookmark of {live} has its GUID"),
        }
    }
}

/// How the machine knows a snapshot as one it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Known {
    /// A bookmark of the live dataset has its GUID, `behind` snapshots
    /// behind the newest.
    Bookmarked {
        /// The live dataset.
        live: String,
        /// How many of the backup's bookmarks are newer.
        behind: usize,
    },
    /// No bookmark knows it, and the machine's own signature holds its
    /// GUID.
    Signed {
        /// The live dataset.
        live: String,
        /// Why no bookmark knows it.
        unknown: Unknown,
    },
}

impl fmt::Display for Known {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bookmarked { live, behind } => write!(
                formatter,
                "a bookmark of {live} has its GUID, {behind} snapshots behind the newest"
            ),
            Self::Signed { live, unknown } => write!(
                formatter,
                "{}, and this machine's signature holds its GUID",
                unknown.of(live)
            ),
        }
    }
}

/// Whether one of `marks`, the live dataset's bookmarks, has the GUID
/// `guid`: how many of the backup's are newer where one does -- ordered by
/// the transaction group of the snapshot each was made of, the order of
/// the dataset's history --, and why none knows it otherwise.
pub(crate) fn bookmarked(guid: u64, marks: &[Marked]) -> Result<usize, Unknown> {
    let mut ours: Vec<&Marked> = marks
        .iter()
        .filter(|mark| mark.short.starts_with(SNAPSHOT_PREFIX))
        .collect();
    if ours.is_empty() {
        return Err(Unknown::NoneKept);
    }
    ours.sort_by_key(|mark| mark.createtxg);
    let at = ours.iter().position(|mark| mark.guid == guid);
    at.map(|at| ours.len() - 1 - at).ok_or(Unknown::NoneHasIt)
}

/// Why the check refuses a dataset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Nothing of it was fetched as of the moment.
    NotFetched {
        /// The live dataset.
        live: String,
        /// The moment.
        moment: String,
    },
    /// What was fetched is of another kind than a filesystem: a volume,
    /// whose blocks the kernel reads as a disk's.
    NotFilesystem {
        /// What was fetched.
        fetched: String,
        /// Its kind, as ZFS says it.
        kind: String,
    },
    /// What was fetched is not encrypted under a raw key of its own, or
    /// holds a property it was received with.
    NotSealed {
        /// What was fetched.
        fetched: String,
    },
    /// No bookmark knows the snapshot, and the hub sent it unsigned.
    Unsigned {
        /// The live dataset.
        live: String,
        /// The moment.
        moment: String,
        /// Why no bookmark knows it.
        unknown: Unknown,
    },
    /// No bookmark knows the snapshot, and its signature is not the
    /// machine's over it.
    UnderNoSignature {
        /// The live dataset.
        live: String,
        /// The moment.
        moment: String,
        /// Why no bookmark knows it.
        unknown: Unknown,
        /// Why the signature holds nothing.
        why: String,
    },
    /// Its moment marker names another moment.
    OtherMoment {
        /// The live dataset.
        live: String,
        /// The moment asked.
        moment: String,
        /// What its marker names.
        named: String,
    },
    /// It holds no moment marker.
    NoMarker {
        /// The live dataset.
        live: String,
        /// The moment asked.
        moment: String,
    },
    /// The pool's key does not open it: it was sealed under another
    /// installation's key, which this machine does not hold.
    NotItsKey {
        /// The live dataset.
        live: String,
    },
    /// A block that holds data could not be read with the pool's key: its
    /// MAC failed, or the read did.
    Unread {
        /// The live dataset.
        live: String,
        /// The moment.
        moment: String,
        /// What failed, and where.
        why: String,
    },
    /// Its tree holds more than the check's read of a dataset may hold to
    /// read it ([`crate::read::Beyond`]): refused unread, never judged
    /// whole.
    Beyond {
        /// The live dataset.
        live: String,
        /// The moment.
        moment: String,
        /// Where, and which bound.
        why: String,
    },
    /// A step of the check failed.
    Failed {
        /// The live dataset.
        live: String,
        /// What failed.
        why: String,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFetched { live, moment } => write!(
                formatter,
                "nothing of {live} was fetched as of {}",
                said_moment(moment)
            ),
            Self::NotFilesystem { fetched, kind } => write!(
                formatter,
                "{fetched} is a {kind}, and a backup of this machine's is a filesystem"
            ),
            Self::NotSealed { fetched } => write!(
                formatter,
                "{fetched} is not encrypted under a key of its own: no backup of this machine's"
            ),
            Self::Unsigned {
                live,
                moment,
                unknown,
            } => write!(
                formatter,
                "the hub sent {live} as of {} as a snapshot this machine never took: {}, and \
                 the hub sent its backup unsigned",
                said_moment(moment),
                unknown.of(live)
            ),
            Self::UnderNoSignature {
                live,
                moment,
                unknown,
                why,
            } => write!(
                formatter,
                "the hub sent {live} as of {} as a snapshot this machine never took: {}, and \
                 it is under no signature of this machine's: {why}",
                said_moment(moment),
                unknown.of(live)
            ),
            Self::OtherMoment {
                live,
                moment,
                named,
            } => write!(
                formatter,
                "the hub sent {live} as of {} as a snapshot of another moment: its moment \
                 marker names {named}",
                said_moment(moment)
            ),
            Self::NoMarker { live, moment } => write!(
                formatter,
                "the hub sent {live} as of {} without the moment marker every snapshot of it \
                 carries",
                said_moment(moment)
            ),
            Self::NotItsKey { live } => write!(
                formatter,
                "the pool's key does not open what was fetched of {live}: it was backed up under \
                 another installation's key, which this machine does not hold"
            ),
            Self::Unread { live, moment, why } => write!(
                formatter,
                "{live} as of {} is not whole: {why}",
                said_moment(moment)
            ),
            Self::Beyond { live, moment, why } => write!(
                formatter,
                "{live} as of {} is refused unread: {why}",
                said_moment(moment)
            ),
            Self::Failed { live, why } => write!(formatter, "{live} could not be checked: {why}"),
        }
    }
}

/// The refusal of `live` as of `moment` whose read ended before the tree's
/// end, `ended`: a read that failed -- not whole --, or a tree past what
/// the read of a dataset may hold -- refused unread. A read stopped is
/// neither, and none: the check leaves it for a later start.
pub(crate) fn unread(live: String, moment: &str, ended: &Ended) -> Option<Refusal> {
    let moment = moment.to_owned();
    match ended {
        Ended::Unread(unread) => Some(Refusal::Unread {
            live,
            moment,
            why: said(unread),
        }),
        Ended::Beyond(beyond) => Some(Refusal::Beyond {
            live,
            moment,
            why: said(beyond),
        }),
        Ended::Stopped { .. } => None,
    }
}

/// What a snapshot's moment marker says, held to `expected` -- the line
/// the snapshot of the moment asked wrote --: `read` is its first
/// [`MARKER_READ`] bytes; its first line counts, and only as far as it is
/// a marker.
///
/// # Errors
///
/// What another moment's marker names, or none where `read` is no marker.
pub(crate) fn marker(expected: &str, read: &[u8]) -> Result<(), Option<String>> {
    let read = &read[..read.len().min(MARKER_READ)];
    let line = read.split(|byte| *byte == b'\n').next().unwrap_or_default();
    let line = std::str::from_utf8(line).map_err(|_| None)?;
    if line == expected {
        return Ok(());
    }
    let prefix = format!("{NAMESPACE} ");
    Err(line.strip_prefix(prefix.as_str()).map(str::to_owned))
}

/// The line a snapshot's moment marker holds: `atomos-backup <machine>
/// <pool>/<dataset>@<snapshot>`, as the snapshot writes it.
pub(crate) fn marker_line(machine: &str, live: &str, moment: &str) -> String {
    format!("{NAMESPACE} {machine} {live}@{moment}")
}

/// What a snapshot's signature is over: the marker's line and its GUID,
/// as the snapshot signs it, with its newline.
pub(crate) fn signed_message(machine: &str, live: &str, moment: &str, guid: u64) -> String {
    format!("{} {guid}\n", marker_line(machine, live, moment))
}

/// `signed`, the one line of base64 a snapshot's property keeps, read by
/// the backup's one reading of it ([`Signature`], coretech-r85 E-1) and
/// armoured as `ssh-keygen` writes a signature; none where that reading
/// refuses it -- no base64 written one way, or longer than a property
/// holds.
pub(crate) fn armoured(signed: &str) -> Option<String> {
    let signed = signed.parse::<Signature>().ok()?.to_string();
    let mut armoured = format!("{}\n", ARMOUR.0);
    for line in signed.as_bytes().chunks(ARMOUR_LINE) {
        armoured.push_str(&String::from_utf8_lossy(line));
        armoured.push('\n');
    }
    armoured.push_str(ARMOUR.1);
    armoured.push('\n');
    Some(armoured)
}

/// What the check says of a dataset it found whole: the words the
/// backup's claims find ([`MARKED_MOMENT`], [`READ_WHOLE`]).
pub(crate) fn read_line(
    (name, pool, moment): (&str, &str, &str),
    (files, bytes): (u64, u64),
    known: &Known,
) -> String {
    format!(
        "the dataset {name} of {pool} restores as of {}, {MARKED_MOMENT}: {files} {READ_WHOLE}, \
         {bytes} bytes of data, every block's MAC held; {known}",
        said_moment(moment)
    )
}

/// How far the read of a dataset is: `read` bytes, of about `of` -- the
/// bytes its snapshot holds as ZFS counts them before compression, where
/// it says.
pub(crate) fn how_far(name: &str, read: u64, of: Option<u64>) -> String {
    match of {
        Some(of) if of > 0 => format!(
            "the dataset {name}: {read} bytes read of about {of}, {} %",
            (u128::from(read) * 100 / u128::from(of)).min(100)
        ),
        _ => format!("the dataset {name}: {read} bytes read"),
    }
}

/// What the check marks on the pool's own dataset for the restore order
/// `order`: `<order> <moment> <name>=<guid>...`, each dataset it found
/// whole with the GUID it read, in the order of the pool's list.
pub(crate) fn mark_line(order: &str, moment: &str, whole: &[(String, u64)]) -> String {
    whole
        .iter()
        .fold(format!("{order} {moment}"), |line, (name, guid)| {
            format!("{line} {name}={guid}")
        })
}

/// What a restore order put in place so far, as the pool's record of it
/// says (`<order> <moment> <name>...`): the moment and the datasets, where
/// the record is the order `order`'s; none where it is another order's, or
/// there is none.
pub(crate) fn placed(record: Option<&str>, order: &str) -> Option<(String, Vec<String>)> {
    let mut words = record?.split_whitespace();
    if words.next()? != order {
        return None;
    }
    let moment = words.next()?.to_owned();
    Some((moment, words.map(str::to_owned).collect()))
}

/// The longest reason the pool's record of refusals keeps of one dataset:
/// a user property holds at most 8 KiB, and a pool's list is short.
const REASON: usize = 400;

/// What the check records on the pool's own dataset of the datasets it
/// refused for the restore order `order`: `<order>`, then `<name>: <why>`
/// of each after ` | ` -- a reason cut to [`REASON`] characters, a `|` in
/// it written `/`, so that each reads back whole.
pub(crate) fn refused_line(order: &str, refused: &[(String, String)]) -> String {
    refused.iter().fold(order.to_owned(), |line, (name, why)| {
        let why: String = why
            .chars()
            .take(REASON)
            .map(|character| if character == '|' { '/' } else { character })
            .collect();
        format!("{line} | {name}: {why}")
    })
}

/// What the check says once it marked for the restore order `order` of
/// `pool`, as of `moment`: the datasets marked, put in place as the machine
/// starts again, and those it left -- each read still or refused --, which
/// follow at a later start.
pub(crate) fn ordered_line(
    (pool, order, moment): (&str, &str, &str),
    marked: &[&str],
    left: &[&str],
) -> String {
    let later = if left.is_empty() {
        String::new()
    } else {
        format!(
            "; {} follow at a later start, the order pending for them",
            left.join(", ")
        )
    };
    format!(
        "the backups of {pool} as of {} are fetched and checked for the restore {order}: {} put \
         in place as the machine starts again{later}",
        said_moment(moment),
        marked.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::bookmarks::Marked;

    use super::{
        Known, MARKER_READ, Refusal, Unknown, armoured, bookmarked, how_far, mark_line, marker,
        marker_line, ordered_line, placed, read_line, refused_line, said_moment, signed_message,
        unread,
    };
    use crate::read::{Beyond, Ended, Passed, Place, Unread};

    /// Partition: a read that failed, and a tree past its bound. Oracle:
    /// decision 0058's "each dataset judged alone" -- each refused by its
    /// name, the first as not whole, the second as unread, each with where
    /// and why.
    #[test]
    fn a_read_that_failed_is_not_whole_and_a_tree_past_its_bound_is_refused_unread() {
        let failed = Ended::Unread(Unread {
            at: Place {
                names: "./a".to_owned(),
                depth: 1,
            },
            why: "Input/output error".to_owned(),
        });
        assert_eq!(
            unread("data/srv".to_owned(), "atomos-20261229T030000Z", &failed)
                .map(|refusal| refusal.to_string()),
            Some(
                "data/srv as of 20261229T030000Z is not whole: reading \"./a\": Input/output \
                 error"
                    .to_owned()
            )
        );
        let beyond = Ended::Beyond(Beyond {
            at: Place {
                names: "b/c/d".to_owned(),
                depth: 5_000,
            },
            passed: Passed::Deeper,
            most: 1 << 20,
        });
        assert_eq!(
            unread("data/srv".to_owned(), "atomos-20261229T030000Z", &beyond)
                .map(|refusal| refusal.to_string()),
            Some(
                "data/srv as of 20261229T030000Z is refused unread: reading \"b/c/d\" (the last \
                 3 of 5000 names below the root): deeper than the check reads: its path and the \
                 directories above it would hold more than 1048576 bytes"
                    .to_owned()
            )
        );
    }

    /// Partition: a read stopped, and one that failed saying the words a
    /// stop says. Oracle: the coordinator's ruling 3 of 2026-12-30 -- a
    /// read stopped is left for a later start, never refused -- told by
    /// how the read ended, never by its words (restorewalkbound's review,
    /// finding 4): the failure is refused all the same.
    #[test]
    fn a_read_stopped_is_refused_never_and_a_failure_saying_so_is() {
        let place = Place {
            names: "./a".to_owned(),
            depth: 1,
        };
        let stopped = Ended::Stopped { at: place.clone() };
        assert_eq!(
            unread("data/srv".to_owned(), "atomos-20261229T030000Z", &stopped),
            None
        );
        let failed = Ended::Unread(Unread {
            at: place,
            why: "the read was stopped before it ended".to_owned(),
        });
        assert!(matches!(
            unread("data/srv".to_owned(), "atomos-20261229T030000Z", &failed),
            Some(Refusal::Unread { .. })
        ));
    }

    /// Partition: no record, another order's, this order's with none, one
    /// and two datasets, and one cut short. Oracle: what RESTORE writes
    /// (`atomos:restore-placed`).
    #[test]
    fn what_an_order_put_in_place_is_read_from_its_own_record_alone() {
        let moment = "atomos-20261215T020000Z";
        assert_eq!(placed(None, "o1"), None);
        assert_eq!(placed(Some(&format!("o0 {moment} srv")), "o1"), None);
        assert_eq!(
            placed(Some(&format!("o1 {moment}")), "o1"),
            Some((moment.to_owned(), Vec::new()))
        );
        assert_eq!(
            placed(Some(&format!("o1 {moment} srv notes")), "o1"),
            Some((
                moment.to_owned(),
                vec!["srv".to_owned(), "notes".to_owned()]
            ))
        );
        assert_eq!(placed(Some("o1"), "o1"), None);
        assert_eq!(placed(Some(""), "o1"), None);
    }

    /// Partition: none refused, two, a reason with a `|` and one longer
    /// than is kept. Oracle: the record's grammar, `<order>` and
    /// ` | <name>: <why>` each.
    #[test]
    fn the_refusals_are_recorded_by_name_and_reason_each_readable_back() {
        assert_eq!(refused_line("o1", &[]), "o1");
        let refused = [
            ("ledger".to_owned(), "no marker".to_owned()),
            ("notes".to_owned(), "a|b".to_owned()),
        ];
        assert_eq!(
            refused_line("o1", &refused),
            "o1 | ledger: no marker | notes: a/b"
        );
        let long = [("srv".to_owned(), "x".repeat(1000))];
        assert_eq!(
            refused_line("o1", &long),
            format!("o1 | srv: {}", "x".repeat(400))
        );
    }

    /// Partition: every dataset marked, and some left. Oracle: the words
    /// the claims and the guest tests find.
    #[test]
    fn what_was_marked_for_an_order_is_said_with_what_is_left() {
        let moment = "atomos-20261215T020000Z";
        assert_eq!(
            ordered_line(("data", "o1", moment), &["srv", "notes"], &[]),
            "the backups of data as of 20261215T020000Z are fetched and checked for the restore \
             o1: srv, notes put in place as the machine starts again"
        );
        assert_eq!(
            ordered_line(("data", "o1", moment), &["srv"], &["notes", "ledger"]),
            "the backups of data as of 20261215T020000Z are fetched and checked for the restore \
             o1: srv put in place as the machine starts again; notes, ledger follow at a later \
             start, the order pending for them"
        );
    }

    fn mark(short: &str, guid: u64, createtxg: u64) -> Marked {
        Marked {
            short: short.to_owned(),
            guid,
            createtxg,
            creation: 0,
        }
    }

    /// State: the newest bookmark, an older one, one by another's name,
    /// none of the GUID, and none of the backup's. Oracle: the dataset's
    /// history in transaction-group order, whatever order ZFS lists it in.
    #[test]
    fn a_bookmark_knows_a_snapshot_by_its_guid_and_says_how_far_behind() {
        let marks = [
            mark("atomos-20261229T030000Z", 30, 300),
            mark("atomos-20261227T030000Z", 10, 100),
            mark("hand", 20, 250),
            mark("atomos-20261228T030000Z", 20, 200),
        ];
        assert_eq!(bookmarked(30, &marks), Ok(0));
        assert_eq!(bookmarked(10, &marks), Ok(2));
        assert_eq!(bookmarked(20, &marks), Ok(1));
        assert_eq!(bookmarked(40, &marks), Err(Unknown::NoneHasIt));
        assert_eq!(
            bookmarked(20, &[mark("hand", 20, 1)]),
            Err(Unknown::NoneKept)
        );
        assert_eq!(bookmarked(20, &[]), Err(Unknown::NoneKept));
    }

    /// Partition: each way a machine knows its snapshot.
    #[test]
    fn how_a_snapshot_is_known_is_said() {
        let live = "data/srv".to_owned();
        assert_eq!(
            Known::Bookmarked {
                live: live.clone(),
                behind: 2
            }
            .to_string(),
            "a bookmark of data/srv has its GUID, 2 snapshots behind the newest"
        );
        assert_eq!(
            Known::Signed {
                live: live.clone(),
                unknown: Unknown::NoneKept
            }
            .to_string(),
            "data/srv keeps no bookmark, and this machine's signature holds its GUID"
        );
        assert_eq!(
            Known::Signed {
                live,
                unknown: Unknown::NoneHasIt
            }
            .to_string(),
            "no bookmark of data/srv has its GUID, and this machine's signature holds its GUID"
        );
    }

    /// Partition: every refusal. Oracle: the check's lines as the shell
    /// said them, which the claims and the person read.
    #[test]
    fn every_refusal_names_its_dataset_and_why() {
        let live = || "data/srv".to_owned();
        let moment = || "atomos-20261229T030000Z".to_owned();
        let cases = [
            (
                Refusal::NotFetched {
                    live: live(),
                    moment: moment(),
                },
                "nothing of data/srv was fetched as of 20261229T030000Z",
            ),
            (
                Refusal::NotFilesystem {
                    fetched: "data/atomos-restore/srv".to_owned(),
                    kind: "volume".to_owned(),
                },
                "data/atomos-restore/srv is a volume, and a backup of this machine's is a \
                 filesystem",
            ),
            (
                Refusal::NotSealed {
                    fetched: "data/atomos-restore/srv".to_owned(),
                },
                "data/atomos-restore/srv is not encrypted under a key of its own: no backup of \
                 this machine's",
            ),
            (
                Refusal::Unsigned {
                    live: live(),
                    moment: moment(),
                    unknown: Unknown::NoneKept,
                },
                "the hub sent data/srv as of 20261229T030000Z as a snapshot this machine never \
                 took: data/srv keeps no bookmark, and the hub sent its backup unsigned",
            ),
            (
                Refusal::UnderNoSignature {
                    live: live(),
                    moment: moment(),
                    unknown: Unknown::NoneHasIt,
                    why: "changed".to_owned(),
                },
                "the hub sent data/srv as of 20261229T030000Z as a snapshot this machine never \
                 took: no bookmark of data/srv has its GUID, and it is under no signature of \
                 this machine's: changed",
            ),
            (
                Refusal::OtherMoment {
                    live: live(),
                    moment: moment(),
                    named: "files data/srv@atomos-20261228T030000Z".to_owned(),
                },
                "the hub sent data/srv as of 20261229T030000Z as a snapshot of another moment: \
                 its moment marker names files data/srv@atomos-20261228T030000Z",
            ),
            (
                Refusal::NoMarker {
                    live: live(),
                    moment: moment(),
                },
                "the hub sent data/srv as of 20261229T030000Z without the moment marker every \
                 snapshot of it carries",
            ),
            (
                Refusal::NotItsKey { live: live() },
                "the pool's key does not open what was fetched of data/srv: it was backed up \
                 under another installation's key, which this machine does not hold",
            ),
            (
                Refusal::Unread {
                    live: live(),
                    moment: moment(),
                    why: "reading a: Input/output error".to_owned(),
                },
                "data/srv as of 20261229T030000Z is not whole: reading a: Input/output error",
            ),
            (
                Refusal::Beyond {
                    live: live(),
                    moment: moment(),
                    why: "reading \"a/b/c\" (the last 3 of 5000 names below the root): deeper \
                          than the check reads"
                        .to_owned(),
                },
                "data/srv as of 20261229T030000Z is refused unread: reading \"a/b/c\" (the last \
                 3 of 5000 names below the root): deeper than the check reads",
            ),
            (
                Refusal::Failed {
                    live: live(),
                    why: "mounting it: busy".to_owned(),
                },
                "data/srv could not be checked: mounting it: busy",
            ),
        ];
        for (refusal, said) in cases {
            assert_eq!(refusal.to_string(), said);
        }
    }

    /// Partition: the marker of the moment asked, of another moment, of
    /// nothing the backup writes, on several lines, longer than is read,
    /// and not text. Oracle: the marker's line as the snapshot writes it.
    #[test]
    fn a_marker_names_the_moment_asked_another_or_none() {
        let expected = marker_line("files", "data/srv", "atomos-20261229T030000Z");
        assert_eq!(
            expected,
            "atomos-backup files data/srv@atomos-20261229T030000Z"
        );
        assert_eq!(
            marker(&expected, format!("{expected}\n").as_bytes()),
            Ok(())
        );
        assert_eq!(
            marker(&expected, format!("{expected}\nmore\n").as_bytes()),
            Ok(())
        );
        assert_eq!(
            marker(
                &expected,
                b"atomos-backup files data/srv@atomos-20261228T030000Z\n"
            ),
            Err(Some("files data/srv@atomos-20261228T030000Z".to_owned()))
        );
        assert_eq!(marker(&expected, b"anything\n"), Err(None));
        assert_eq!(marker(&expected, b""), Err(None));
        assert_eq!(marker(&expected, b"\xff\xfe\n"), Err(None));
        let long = format!("{}{expected}", " ".repeat(MARKER_READ));
        assert_eq!(marker(&expected, long.as_bytes()), Err(None));
    }

    /// Oracle: the line the snapshot signs, `printf '%s\n'`'s.
    #[test]
    fn the_signed_message_is_the_marker_s_line_and_the_guid() {
        assert_eq!(
            signed_message("files", "data/srv", "atomos-20261229T030000Z", 42),
            "atomos-backup files data/srv@atomos-20261229T030000Z 42\n"
        );
    }

    /// Partition: a line of base64 longer than one armour's line, one of
    /// another alphabet, and none. Oracle: `ssh-keygen -Y sign`'s armour.
    #[test]
    fn a_kept_signature_is_armoured_as_ssh_keygen_writes_it() {
        let signed = "A".repeat(76);
        assert_eq!(
            armoured(&signed),
            Some(format!(
                "-----BEGIN SSH SIGNATURE-----\n{}\n{}\n-----END SSH SIGNATURE-----\n",
                "A".repeat(70),
                "A".repeat(6)
            ))
        );
        assert_eq!(
            armoured("abc+/w=="),
            Some(
                "-----BEGIN SSH SIGNATURE-----\nabc+/w==\n-----END SSH SIGNATURE-----\n".to_owned()
            )
        );
        assert_eq!(armoured("-"), None);
        assert_eq!(armoured(""), None);
        // Read by the one reading of the property (coretech-r85 E-1): a
        // value wrongly padded, `=` where base64 ends no group, and one
        // longer than a user property holds are refused.
        assert_eq!(armoured("abc=defg"), None);
        assert_eq!(armoured("abcde"), None);
        assert_eq!(
            armoured(&"A".repeat(atomos_backup_endpoint_interface::LONGEST_PROPERTY + 1)),
            None
        );
    }

    /// Verifies: REQ-BACKUP-125, REQ-BACKUP-187. Technique: round trip.
    /// Oracle: reference implementation -- the vault's SSHSIG writer, whose
    /// armour is `ssh-keygen -Y sign`'s: a genuine signature over a
    /// snapshot's line, kept as the snapshot program keeps it (its armour's
    /// first and last lines taken away, the rest joined), passes the one
    /// reading of the property and is armoured again byte for byte as it
    /// was written, and that armour verifies for the snapshot's line. Each
    /// of several keys, each over a GUID of its own.
    #[test]
    fn a_genuine_signature_kept_as_the_snapshot_keeps_it_reads_and_verifies_again() {
        use atomos_backup_moment::keeping::NAMESPACE;
        use atomos_vault::administrator::{PrivateKey, Signature};

        for guid in [1, 42, u64::MAX] {
            let key = PrivateKey::generate().expect("a key");
            let message = signed_message("files", "data/srv", "atomos-20261229T030000Z", guid);
            let written = Signature::made(&key, NAMESPACE, message.as_bytes())
                .expect("signed")
                .to_string();
            let lines: Vec<&str> = written.lines().collect();
            let kept = lines[1..lines.len() - 1].concat();
            let again = armoured(&kept).expect("read by the one reading");
            assert_eq!(again, format!("{written}\n"));
            Signature::read(&again)
                .expect("read")
                .verify(NAMESPACE, message.as_bytes())
                .expect("verified");
        }
    }

    /// Oracle: the claims' words (`MARKED_MOMENT`, `READ_WHOLE`).
    #[test]
    fn a_whole_dataset_is_said_with_the_words_the_claims_find() {
        let said = read_line(
            ("srv", "data", "atomos-20261229T030000Z"),
            (3, 4096),
            &Known::Bookmarked {
                live: "data/srv".to_owned(),
                behind: 0,
            },
        );
        assert_eq!(
            said,
            "the dataset srv of data restores as of 20261229T030000Z, its moment marker names \
             it: 3 files read whole, 4096 bytes of data, every block's MAC held; a bookmark of \
             data/srv has its GUID, 0 snapshots behind the newest"
        );
    }

    /// Boundary: nothing read, all of it, more than ZFS counted, and no
    /// count at all.
    #[test]
    fn how_far_a_read_is_is_said_in_bytes_and_hundredths() {
        assert_eq!(
            how_far("srv", 0, Some(200)),
            "the dataset srv: 0 bytes read of about 200, 0 %"
        );
        assert_eq!(
            how_far("srv", 100, Some(200)),
            "the dataset srv: 100 bytes read of about 200, 50 %"
        );
        assert_eq!(
            how_far("srv", 300, Some(200)),
            "the dataset srv: 300 bytes read of about 200, 100 %"
        );
        assert_eq!(how_far("srv", 7, Some(0)), "the dataset srv: 7 bytes read");
        assert_eq!(how_far("srv", 7, None), "the dataset srv: 7 bytes read");
    }

    /// Partition: none, one and two datasets marked. Oracle: what
    /// RESTORE reads of the mark.
    #[test]
    fn the_mark_names_the_order_the_moment_and_each_whole_dataset() {
        assert_eq!(mark_line("o", "atomos-m", &[]), "o atomos-m");
        assert_eq!(
            mark_line(
                "o",
                "atomos-m",
                &[("srv".to_owned(), 1), ("home".to_owned(), 22)]
            ),
            "o atomos-m srv=1 home=22"
        );
        assert_eq!(said_moment("other"), "other");
    }
}
