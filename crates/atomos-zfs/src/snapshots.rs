// SPDX-License-Identifier: Apache-2.0

//! Snapshots, bookmarks and holds (`libzfs_core`, OpenZFS 2.4.5): taken at
//! one moment, listed by their GUIDs and the transaction groups they were
//! taken in, held while they are sent or kept, destroyed one by one -- and
//! the one way a destroy or a property refused for the pool's room is
//! asked again once its deferred frees are gone ([`Zfs::settled`]).

use atomos_zfs_model::answer::{self, Failure};
use atomos_zfs_model::bookmarks::{self, Marked};
use atomos_zfs_model::holds::{self, Hold};
use atomos_zfs_model::names::{self, Bookmark, Dataset, HoldTag, Snapshot, UserProperty};
use atomos_zfs_model::nvlist::{self, NvList, Value};

use crate::raw::{self, ffi};
use crate::{Error, KernelCode, LibraryCode, Zfs, c_string, list};

/// `ENOSPC`: what the kernel answers a destroy or a reservation that would
/// leave the pool less room than its slop allows (`dsl_sync_task_sync()`,
/// `module/zfs/dsl_synctask.c`).
const NO_ROOM: i32 = 28;

/// A snapshot as a listing reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its name.
    pub snapshot: Snapshot,
    /// Its GUID, which a raw send keeps.
    pub guid: u64,
    /// The transaction group it was taken in: its place in its dataset's
    /// history.
    pub createtxg: u64,
    /// When it was taken, in seconds since the epoch.
    pub creation: u64,
    /// The bytes it refers to (`referenced`): what a whole raw stream of it
    /// carries, near enough -- the size a hub lists of a backup, by which a
    /// fetch judges the room it needs before it receives.
    pub referenced: u64,
    /// Its user properties by name, each with its value -- its
    /// `atomos:generation` among them -- set on it or inherited.
    pub properties: Vec<(String, String)>,
}

/// A hold that stands while this value lives: put with a cleanup
/// descriptor of `/dev/zfs`, which the kernel lets go of the moment it is
/// closed -- when this is dropped, or when the process ends however it
/// ends -- so that no hold of a send outlives it (`lzc_hold()`,
/// `<libzfs_core.h>`).
#[derive(Debug)]
pub struct Held {
    /// The descriptor the hold stands by.
    _cleanup: raw::Cleanup,
    /// The snapshot held.
    snapshot: Snapshot,
    /// The hold's tag.
    tag: HoldTag,
}

impl Held {
    /// The snapshot held.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// The hold's tag.
    #[must_use]
    pub fn tag(&self) -> &HoldTag {
        &self.tag
    }
}

impl Zfs {
    /// The snapshots `snapshots`, all of one pool, taken at one moment --
    /// one transaction group -- each with the user properties `properties`
    /// (`lzc_snapshot()`, `<libzfs_core.h>`): none taken where one cannot
    /// be.
    ///
    /// # Errors
    ///
    /// [`Error::Pools`] for snapshots of more than one pool, which no one
    /// moment holds; [`Error::Name`] for a value longer than ZFS takes;
    /// [`Error::Kernel`], naming the snapshot the kernel refused where it
    /// says it; [`Error::Nul`].
    #[doc(alias = "lzc_snapshot")]
    pub fn snapshot(
        &self,
        snapshots: &[Snapshot],
        properties: &[(&UserProperty, &str)],
    ) -> Result<(), Error> {
        one_pool(snapshots)?;
        let named = flags(snapshots.iter().map(Snapshot::as_str));
        let properties = user_properties(properties)?;
        let answered = self.library.snapshot(&list(&named)?, &list(&properties)?);
        let all = snapshots
            .iter()
            .map(Snapshot::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        kernel(
            answered,
            format!("taking the snapshots {all} at one moment"),
        )
    }

    /// The bookmark `short` of the snapshot `of`, in its dataset:
    /// `<dataset>#<short>`, which keeps the snapshot's place after it is
    /// destroyed (`lzc_bookmark()`, `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a short name ZFS does not take;
    /// [`Error::Kernel`]; [`Error::Nul`].
    #[doc(alias = "lzc_bookmark")]
    pub fn bookmark(&self, of: &Snapshot, short: &str) -> Result<Bookmark, Error> {
        let bookmark = of.dataset().bookmark(short)?;
        let pair = NvList::new().with(bookmark.as_str(), Value::String(of.as_str().to_owned()));
        let answered = self.library.bookmark(&list(&pair)?);
        kernel(answered, format!("bookmarking {of} as {bookmark}"))?;
        Ok(bookmark)
    }

    /// The bookmarks of `dataset`, oldest first, each with its snapshot's
    /// GUID and transaction group (`lzc_get_bookmarks()`,
    /// `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`]; an answer that cannot be read.
    #[doc(alias = "lzc_get_bookmarks")]
    pub fn bookmarks(&self, dataset: &Dataset) -> Result<Vec<Marked>, Error> {
        let doing = format!("listing the bookmarks of {dataset}");
        let (named, asked) = (c_string(dataset.as_str())?, list(&bookmarks::asked())?);
        let answered = self.library.bookmarks(&named, &asked);
        let packed = answered.map_err(|code| kernel_refusal(code, doing))?;
        Ok(bookmarks::read(&nvlist::read(&packed)?)?)
    }

    /// The snapshots of `dataset`, oldest first: by the transaction group
    /// each was taken in (`zfs_iter_snapshots_v2()`, `<libzfs.h>`;
    /// `libzfs_core` lists none).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where the dataset cannot be opened or listed;
    /// [`Error::Name`] for a name ZFS answered that atomos does not take;
    /// [`Error::Answer`] for user properties that cannot be read.
    #[doc(alias = "zfs_iter_snapshots_v2")]
    #[doc(alias = "zfs_get_user_props")]
    pub fn snapshots(&self, dataset: &Dataset) -> Result<Vec<Listed>, Error> {
        let opened = self.dataset(dataset.as_str())?;
        let doing = format!("listing the snapshots of {dataset}");
        let answered = opened.handle().snapshots();
        let listed = answered.map_err(|_| self.refused(doing))?;
        let mut listed = listed
            .iter()
            .map(listing)
            .collect::<Result<Vec<_>, Error>>()?;
        listed.sort_by(|a, b| (a.createtxg, &a.snapshot).cmp(&(b.createtxg, &b.snapshot)));
        Ok(listed)
    }

    /// The datasets right below `dataset` -- filesystems and volumes alike,
    /// as libzfs lists a dataset's children; never a snapshot or a
    /// bookmark -- each by its whole name, sorted by it
    /// (`zfs_iter_filesystems_v2()`, `<libzfs.h>`; `libzfs_core` lists
    /// none): what a hub's endpoint finds a machine's datasets and their
    /// generations by.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where the dataset cannot be opened or listed;
    /// [`Error::Name`] for a name ZFS answered that atomos does not take.
    #[doc(alias = "zfs_iter_filesystems_v2")]
    pub fn children(&self, dataset: &Dataset) -> Result<Vec<Dataset>, Error> {
        let opened = self.dataset(dataset.as_str())?;
        let doing = format!("listing the datasets below {dataset}");
        let answered = opened.handle().children();
        let named = answered.map_err(|_| self.refused(doing))?;
        let mut children = named
            .iter()
            .map(String::as_str)
            .map(Dataset::new)
            .collect::<Result<Vec<_>, _>>()?;
        children.sort();
        Ok(children)
    }

    /// The hold `tag` put on `snapshot`, standing until it is let go
    /// ([`Zfs::release`]) -- what keeps a hub's newest snapshot of each
    /// dataset from its thinning (`lzc_hold()`, `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] -- `EEXIST` for a tag the snapshot holds already,
    /// `ENOENT` for a snapshot that is not there, which the kernel names
    /// only in the call's failures (`dsl_dataset_user_hold_check()`);
    /// [`Error::Nul`].
    #[doc(alias = "lzc_hold")]
    pub fn hold(&self, snapshot: &Snapshot, tag: &HoldTag) -> Result<(), Error> {
        let pair = NvList::new().with(snapshot.as_str(), Value::String(tag.as_str().to_owned()));
        let answered = self.library.hold(&list(&pair)?, None);
        kernel(answered, format!("holding {snapshot} as {tag}"))
    }

    /// The hold `tag` put on `snapshot` while the [`Held`] answered lives:
    /// let go when it is dropped or the process ends, however -- what keeps
    /// a snapshot while it is sent (`lzc_hold()` with a cleanup
    /// descriptor, `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Unreachable`] where `/dev/zfs` does not open;
    /// [`Error::Kernel`], as [`Zfs::hold`]; [`Error::Nul`].
    #[doc(alias = "lzc_hold")]
    pub fn hold_while(&self, snapshot: &Snapshot, tag: &HoldTag) -> Result<Held, Error> {
        let cleanup = raw::Cleanup::open().map_err(|error| unopened(snapshot, &error))?;
        let pair = NvList::new().with(snapshot.as_str(), Value::String(tag.as_str().to_owned()));
        let answered = self.library.hold(&list(&pair)?, Some(&cleanup));
        kernel(
            answered,
            format!("holding {snapshot} as {tag} while it is sent"),
        )?;
        Ok(Held {
            _cleanup: cleanup,
            snapshot: snapshot.clone(),
            tag: tag.clone(),
        })
    }

    /// The hold `tag` of `snapshot` let go (`lzc_release()`,
    /// `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] -- `ENOENT` where the snapshot has no such hold or
    /// is not there, which the kernel names only in the call's failures
    /// (`dsl_dataset_user_release_check_one()`); [`Error::Nul`].
    #[doc(alias = "lzc_release")]
    pub fn release(&self, snapshot: &Snapshot, tag: &HoldTag) -> Result<(), Error> {
        let pair = NvList::new().with(
            snapshot.as_str(),
            Value::NvList(NvList::new().with(tag.as_str(), Value::Boolean)),
        );
        let answered = self.library.release(&list(&pair)?);
        kernel(answered, format!("letting go of {snapshot}'s hold {tag}"))
    }

    /// The holds of `snapshot`, by their tags (`lzc_get_holds()`,
    /// `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`]; an answer that cannot be read.
    #[doc(alias = "lzc_get_holds")]
    pub fn holds(&self, snapshot: &Snapshot) -> Result<Vec<Hold>, Error> {
        let doing = format!("reading the holds of {snapshot}");
        let answered = self.library.holds(&c_string(snapshot.as_str())?);
        let packed = answered.map_err(|code| kernel_refusal(code, doing))?;
        Ok(holds::read(&nvlist::read(&packed)?)?)
    }

    /// The snapshot `snapshot` destroyed, alone -- OpenZFS 2.4.5 keeps no
    /// batch of them atomic, so none is offered -- and never deferred: one
    /// held or cloned is refused (`lzc_destroy_snaps()`,
    /// `<libzfs_core.h>`). One that is not there is destroyed already, and
    /// no error (`dsl_destroy_snapshot_check()`).
    ///
    /// # Errors
    ///
    /// [`Error::Room`] where the pool has no room for it, which
    /// [`Zfs::settled`] asks again; [`Error::Kernel`] -- `EBUSY` for a
    /// snapshot held or cloned; [`Error::Nul`].
    #[doc(alias = "lzc_destroy_snaps")]
    pub fn destroy_snapshot(&self, snapshot: &Snapshot) -> Result<(), Error> {
        let answered = self
            .library
            .destroy_snapshots(&list(&flags([snapshot.as_str()]))?);
        kernel(answered, format!("destroying {snapshot}"))
    }

    /// The bookmark `bookmark` destroyed, alone
    /// (`lzc_destroy_bookmarks()`, `<libzfs_core.h>`); one that is not
    /// there is no error (`dsl_bookmark_destroy_check()`).
    ///
    /// # Errors
    ///
    /// [`Error::Room`] where the pool has no room for it;
    /// [`Error::Kernel`]; [`Error::Nul`].
    #[doc(alias = "lzc_destroy_bookmarks")]
    pub fn destroy_bookmark(&self, bookmark: &Bookmark) -> Result<(), Error> {
        let answered = self
            .library
            .destroy_bookmarks(&list(&flags([bookmark.as_str()]))?);
        kernel(answered, format!("destroying {bookmark}"))
    }

    /// The dataset `from` renamed `to`, in its pool -- where a copy that
    /// diverged is set aside, never rolled back (`lzc_rename()`,
    /// `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`]; [`Error::Nul`].
    #[doc(alias = "lzc_rename")]
    pub fn rename(&self, from: &Dataset, to: &Dataset) -> Result<(), Error> {
        let code = self
            .library
            .rename(&c_string(from.as_str())?, &c_string(to.as_str())?);
        kernel_done(code, format!("renaming {from} to {to}"))
    }

    /// `act` done in the pool `pool`, and, where it is refused for the
    /// pool's room ([`Error::Room`]), done once more after the pool synced
    /// past the frees deferred when it was refused: a pool being emptied
    /// holds the room it frees for `TXG_DEFER_SIZE` transaction groups
    /// (`<sys/txg.h>`), while a destroy and a reservation ask for more than
    /// three quarters of its slop beside it (`ZFS_SPACE_CHECK_EXTRA_RESERVED`,
    /// `dsl_pool_unreserved_space()`); one `lzc_sync()` (`<libzfs_core.h>`)
    /// waits for the group open then and `TXG_DEFER_SIZE` after it
    /// (`txg_wait_synced()` of nought), forced so that the groups are
    /// written. Asked twice at the most, never in a loop.
    ///
    /// # Errors
    ///
    /// `act`'s second refusal -- for room, saying that the one forced sync
    /// did not free it -- or its first of another kind;
    /// [`Error::Kernel`] where the pool did not sync; [`Error::Nul`].
    #[doc(alias = "lzc_sync")]
    pub fn settled<T>(&self, pool: &str, act: impl Fn() -> Result<T, Error>) -> Result<T, Error> {
        settle(act, || {
            let named = c_string(pool)?;
            let forced = list(&NvList::new().with("force", Value::BooleanValue(true)))?;
            kernel_done(
                self.library.sync(&named, &forced),
                format!("syncing the pool {pool}"),
            )
        })
    }
}

/// `act` done, and, where it is refused for room, done once more after
/// `sync` -- the decision of [`Zfs::settled`].
fn settle<T>(
    act: impl Fn() -> Result<T, Error>,
    sync: impl FnOnce() -> Result<(), Error>,
) -> Result<T, Error> {
    match act() {
        Err(Error::Room { .. }) => {
            sync()?;
            act().map_err(after_sync)
        }
        done => done,
    }
}

/// `error`, where it is a second refusal for room, saying so: the one
/// forced sync did not free the room -- which `txg_wait_synced()` waiting
/// out [`ffi::TXG_DEFER_SIZE`] groups rules out for deferred frees, so the
/// case is seen if it ever comes.
fn after_sync(error: Error) -> Error {
    match error {
        Error::Room { doing, said } => Error::Room {
            doing,
            said: format!(
                "{said}; refused again after one forced sync of the pool, which did not free the room"
            ),
        },
        other => other,
    }
}

/// Nothing where `snapshots` are all of one pool, which one transaction
/// group takes at one moment; the first of another pool refused else.
fn one_pool(snapshots: &[Snapshot]) -> Result<(), Error> {
    let first = snapshots.first().map(Snapshot::pool);
    let other = snapshots
        .iter()
        .find(|snapshot| first != Some(snapshot.pool()));
    other.map_or(Ok(()), |other| {
        Err(Error::Pools {
            snapshot: other.to_string(),
        })
    })
}

/// The kernel's refusal `code` of what was `doing`.
fn kernel_refusal(code: i32, doing: String) -> Error {
    Error::Kernel {
        doing,
        code: KernelCode(code),
    }
}

/// Nothing where a call of `libzfs_core` that names no failures answered
/// `code` nought; its refusal of what was `doing` else, one for room told
/// apart.
pub(crate) fn kernel_done(code: i32, doing: String) -> Result<(), Error> {
    kernel(
        raw::Answered {
            code,
            failures: None,
        },
        doing,
    )
}

/// `/dev/zfs` refused for a hold of `snapshot` while it is sent, as
/// `error` says.
fn unopened(snapshot: &Snapshot, error: &std::io::Error) -> Error {
    let said = atomos_error::said(error);
    Error::Unreachable(format!(
        "/dev/zfs did not open for a hold of {snapshot} ({said})"
    ))
}

/// A snapshot as the listing read it: its name taken as atomos takes one,
/// and its user properties read.
fn listing(one: &raw::Listed) -> Result<Listed, Error> {
    Ok(Listed {
        snapshot: Snapshot::new(&one.name)?,
        guid: one.guid,
        createtxg: one.createtxg,
        creation: one.creation,
        referenced: one.referenced,
        properties: answer::user_properties(&nvlist::read(&one.properties)?)?,
    })
}

/// The user properties `properties` as the list `lzc_snapshot()` and
/// `lzc_receive()` take them, each its text: a value longer than ZFS takes
/// refused before C sees it.
pub(crate) fn user_properties(properties: &[(&UserProperty, &str)]) -> Result<NvList, Error> {
    properties
        .iter()
        .try_fold(NvList::new(), |list, (name, value)| {
            Ok(list.with(
                name.as_str(),
                Value::String(names::value(value)?.to_owned()),
            ))
        })
}

/// A list of `names`, each a flag, as `libzfs_core`'s batch calls take one.
fn flags<'a>(names: impl IntoIterator<Item = &'a str>) -> NvList {
    names
        .into_iter()
        .fold(NvList::new(), |list, name| list.with(name, Value::Boolean))
}

/// What a batch call `answered` means for the act `doing` says: done; the
/// pool's room ([`Error::Room`]); or the kernel's error, of the name it
/// failed for where its failures say one. A failure named with the call's
/// nought -- a hold of a snapshot that is not there, a release of a hold
/// that is not -- is a refusal all the same, by the first one's error;
/// failures that cannot be read with a nought refuse it too.
fn kernel(answered: raw::Answered, doing: String) -> Result<(), Error> {
    let failed = match answered.failures {
        None => Vec::new(),
        Some(packed) => match failures(&packed) {
            Ok(failed) => failed,
            Err(unread) if answered.code == 0 => return Err(unread),
            Err(_) => Vec::new(),
        },
    };
    match (answered.code, failed.first()) {
        (0, None) => Ok(()),
        (0, Some(first)) => refusal(first.code, &failed, doing),
        (code, _) => refusal(code, &failed, doing),
    }
}

/// The failures the packed list `packed` names.
fn failures(packed: &[u8]) -> Result<Vec<Failure>, Error> {
    Ok(answer::failures(&nvlist::read(packed)?)?)
}

/// The error of a call refused with `code`, `failed` its failures by name.
fn refusal(code: i32, failed: &[Failure], doing: String) -> Result<(), Error> {
    let doing = match failed {
        [] => doing,
        failed => format!(
            "{doing} ({})",
            failed
                .iter()
                .map(|failure| format!("{}: {}", failure.name, KernelCode(failure.code)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    if code == NO_ROOM {
        return Err(Error::Room {
            doing,
            said: KernelCode(code).to_string(),
        });
    }
    Err(Error::Kernel {
        doing,
        code: KernelCode(code),
    })
}

/// Whether libzfs's error `code` refused the property `property` for the
/// pool's room: `EZFS_NOSPC`, or `EZFS_PROPSPACE` for a reservation -- for
/// a quota it says one below what is used, which is no want of room
/// (`zfs_setprop_error()`, `lib/libzfs/libzfs_util.c`).
pub(crate) fn room_refused(code: LibraryCode, property: &str) -> bool {
    code.0 == ffi::EZFS_NOSPC
        || (code.0 == ffi::EZFS_PROPSPACE && matches!(property, "reservation" | "refreservation"))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_zfs_model::answer::Failure;
    use atomos_zfs_model::names::Snapshot;
    use atomos_zfs_model::nvlist::{NvList, Value};

    use super::{
        LibraryCode, NO_ROOM, flags, kernel, kernel_done, kernel_refusal, listing, one_pool,
        refusal, room_refused, settle, unopened,
    };
    use crate::raw::{self, Answered, ffi};
    use crate::{Error, KernelCode};

    /// Verifies: REQ-ZFS-16. Technique: partition. Oracle: specification.
    ///
    /// A refusal for room told apart from every other by its error --
    /// `ENOSPC` from the kernel, `EZFS_NOSPC` and `EZFS_PROPSPACE` from
    /// libzfs -- and the failures a batch names said with it.
    #[test]
    fn a_refusal_for_room_is_told_apart_by_its_error() {
        assert_eq!(NO_ROOM, 28);
        assert!(matches!(
            refusal(NO_ROOM, &[], "destroying data@a".to_owned()),
            Err(Error::Room { doing, .. }) if doing == "destroying data@a"
        ));
        let busy = refusal(
            16,
            &[Failure {
                name: "data@a".to_owned(),
                code: 16,
            }],
            "destroying data@a".to_owned(),
        );
        assert!(
            matches!(&busy, Err(Error::Kernel { doing, code }) if code.number() == 16 && doing.starts_with("destroying data@a (data@a: "))
        );
        assert!(room_refused(LibraryCode(ffi::EZFS_NOSPC), "quota"));
        assert!(room_refused(
            LibraryCode(ffi::EZFS_PROPSPACE),
            "reservation"
        ));
        assert!(room_refused(
            LibraryCode(ffi::EZFS_PROPSPACE),
            "refreservation"
        ));
        assert!(!room_refused(LibraryCode(ffi::EZFS_PROPSPACE), "quota"));
        assert!(!room_refused(LibraryCode(ffi::EZFS_BUSY), "reservation"));
    }

    /// A refusal for room, as the kernel gives one.
    fn room() -> Error {
        Error::Room {
            doing: "reserving".to_owned(),
            said: "ENOSPC".to_owned(),
        }
    }

    /// What [`settle`] does for an act answering `answers` in turn and a
    /// sync answering `synced`: its result, how often the act was asked
    /// and whether the pool was synced.
    fn settled(answers: Vec<Result<(), Error>>, synced: Result<(), Error>) -> (bool, usize, bool) {
        let answers = RefCell::new(answers.into_iter());
        let asked = RefCell::new(0);
        let synced_at = RefCell::new(false);
        let result = settle(
            || {
                *asked.borrow_mut() += 1;
                answers.borrow_mut().next().unwrap_or(Ok(()))
            },
            || {
                *synced_at.borrow_mut() = true;
                synced
            },
        );
        (result.is_ok(), asked.into_inner(), synced_at.into_inner())
    }

    /// Verifies: REQ-ZFS-16. Technique: decision-table. Oracle: specification.
    ///
    /// The decision of [`crate::Zfs::settled`]: taken at once, asked once;
    /// refused for room, synced and asked once more -- taken, or refused
    /// again and given back, never asked a third time; refused otherwise,
    /// neither synced nor asked again; a sync that fails given back before
    /// the second ask.
    #[test]
    fn a_refusal_for_room_is_asked_once_more_after_a_sync_and_never_in_a_loop() {
        let busy = || Error::Kernel {
            doing: "reserving".to_owned(),
            code: KernelCode(16),
        };
        assert_eq!(settled(vec![Ok(())], Ok(())), (true, 1, false));
        assert_eq!(settled(vec![Err(room()), Ok(())], Ok(())), (true, 2, true));
        assert_eq!(
            settled(vec![Err(room()), Err(room()), Ok(())], Ok(())),
            (false, 2, true)
        );
        assert_eq!(settled(vec![Err(busy())], Ok(())), (false, 1, false));
        assert_eq!(
            settled(vec![Err(room()), Ok(())], Err(busy())),
            (false, 1, true)
        );
        let refused = RefCell::new(vec![Err(room()), Err(room())].into_iter());
        let again = settle(|| refused.borrow_mut().next().unwrap_or(Ok(())), || Ok(()));
        assert!(matches!(
            again,
            Err(Error::Room { doing, said }) if doing == "reserving"
                && said == "ENOSPC; refused again after one forced sync of the pool, which did not free the room"
        ));
        let other = RefCell::new(vec![Err(room()), Err(busy())].into_iter());
        let busy_again = settle(|| other.borrow_mut().next().unwrap_or(Ok(())), || Ok(()));
        assert!(matches!(busy_again, Err(Error::Kernel { code, .. }) if code.number() == 16));
    }

    /// Verifies: REQ-ZFS-13, REQ-ZFS-16. Technique: partition. Oracle:
    /// specification.
    ///
    /// What judges a call's answer apart from the call: snapshots of one
    /// pool taken at one moment, and the first of another refused; a
    /// nought done and any other code the kernel's refusal, one for room
    /// told apart; a refusal said with what was being done; a hold whose
    /// descriptor did not open said unreachable with why.
    #[test]
    fn an_answer_is_judged_apart_from_its_call() {
        let named = |name: &str| Snapshot::new(name).expect("a snapshot");
        assert!(one_pool(&[]).is_ok());
        assert!(one_pool(&[named("a/x@1"), named("a/y@1")]).is_ok());
        assert!(matches!(
            one_pool(&[named("a/x@1"), named("b/x@1"), named("c/x@1")]),
            Err(Error::Pools { snapshot }) if snapshot == "b/x@1"
        ));
        assert!(kernel_done(0, "renaming".to_owned()).is_ok());
        assert!(matches!(
            kernel_done(16, "renaming".to_owned()),
            Err(Error::Kernel { doing, code }) if doing == "renaming" && code.number() == 16
        ));
        assert!(matches!(
            kernel_done(NO_ROOM, "syncing".to_owned()),
            Err(Error::Room { .. })
        ));
        assert!(matches!(
            kernel_refusal(2, "reading".to_owned()),
            Error::Kernel { doing, code } if doing == "reading" && code.number() == 2
        ));
        let error = std::io::Error::from_raw_os_error(2);
        assert!(matches!(
            unopened(&named("a/x@1"), &error),
            Error::Unreachable(said) if said.starts_with("/dev/zfs did not open for a hold of a/x@1 (")
        ));
    }

    /// Verifies: REQ-ZFS-16. Technique: boundary. Oracle: specification.
    ///
    /// The room a pool frees is held for two transaction groups
    /// (`TXG_DEFER_SIZE`, `<sys/txg.h>`), as [`Error::Room`] says and the
    /// one forced sync of [`crate::Zfs::settled`] waits out.
    #[test]
    fn the_room_a_pool_frees_is_held_for_two_transaction_groups() {
        assert_eq!(ffi::TXG_DEFER_SIZE, 2);
    }

    /// Verifies: REQ-ZFS-13. Technique: partition. Oracle: specification.
    ///
    /// A snapshot as the listing reads it: its user properties by name with
    /// their values; none where it has none; refused where the library
    /// answered no list, or one whose value is not a string, or a name
    /// atomos does not take.
    #[test]
    fn a_listed_snapshot_carries_its_user_properties() {
        let property = |value: Value| {
            NvList::new().with(
                "atomos:generation",
                Value::NvList(
                    NvList::new()
                        .with("value", value)
                        .with("source", Value::String("data".to_owned())),
                ),
            )
        };
        let raw = |name: &str, properties: Vec<u8>| raw::Listed {
            name: name.to_owned(),
            guid: 1,
            createtxg: 2,
            creation: 3,
            referenced: 4,
            properties,
        };
        let packed = |list: NvList| list.encoded().expect("a list written");
        let read = listing(&raw(
            "data@a",
            packed(property(Value::String("0.2".to_owned()))),
        ))
        .expect("read");
        assert_eq!(read.snapshot.as_str(), "data@a");
        assert_eq!(
            (read.guid, read.createtxg, read.creation, read.referenced),
            (1, 2, 3, 4)
        );
        assert_eq!(
            read.properties,
            vec![("atomos:generation".to_owned(), "0.2".to_owned())]
        );
        let none = listing(&raw("data@a", packed(NvList::new()))).expect("read");
        assert_eq!(none.properties, Vec::<(String, String)>::new());
        assert!(matches!(
            listing(&raw("data@a", Vec::new())),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            listing(&raw("data@a", packed(property(Value::Uint64(2))))),
            Err(Error::Answer(_))
        ));
        assert!(matches!(
            listing(&raw("data", packed(NvList::new()))),
            Err(Error::Name(_))
        ));
    }

    /// Verifies: REQ-ZFS-14. Technique: decision-table. Oracle: specification.
    ///
    /// A batch call's answer: done where it answered nought and named no
    /// failure; refused by its failure where it answered nought and named
    /// one -- a hold of a snapshot that is not there
    /// (`dsl_dataset_user_hold_check()`); refused by its error otherwise;
    /// and refused where it named failures that cannot be read.
    #[test]
    fn a_failure_named_with_a_nought_is_a_refusal_all_the_same() {
        let failed = |name: &str, code: i32| {
            NvList::new()
                .with(name, Value::Int32(code))
                .encoded()
                .expect("a list written")
        };
        let doing = || "holding data@a".to_owned();
        let answered = |code, failures| Answered { code, failures };
        assert!(kernel(answered(0, None), doing()).is_ok());
        assert!(matches!(
            kernel(answered(0, Some(failed("data@a", 2))), doing()),
            Err(Error::Kernel { code, .. }) if code.number() == 2
        ));
        assert!(matches!(
            kernel(answered(17, Some(failed("data@a", 17))), doing()),
            Err(Error::Kernel { code, .. }) if code.number() == 17
        ));
        assert!(matches!(
            kernel(answered(NO_ROOM, None), doing()),
            Err(Error::Room { .. })
        ));
        assert!(kernel(answered(0, Some(vec![1, 2, 3])), doing()).is_err());
        assert!(matches!(
            kernel(answered(17, Some(vec![1, 2, 3])), doing()),
            Err(Error::Kernel { code, .. }) if code.number() == 17
        ));
    }

    /// Verifies: REQ-ZFS-16. Technique: partition. Oracle: specification.
    ///
    /// A batch call's names, each a flag, as `<libzfs_core.h>` documents
    /// its `snaps` list; one name for a destroy.
    #[test]
    fn a_batch_is_handed_its_names_each_as_a_flag() {
        assert_eq!(
            flags(["data@a"]),
            NvList::new().with("data@a", Value::Boolean)
        );
        assert_eq!(flags([]), NvList::new());
    }
}
