// SPDX-License-Identifier: Apache-2.0

//! An imported pool (`zpool_handle_t`, `<libzfs.h>`, OpenZFS 2.4.5): its
//! state, read once from the configuration libzfs answers; why it is as it
//! is; its size; its scrub and the trim of the disks ZFS can write to,
//! each waited for; its members attached, replaced, detached, brought
//! online and taken offline, never forced, as zpool-attach(8),
//! zpool-replace(8), zpool-detach(8) and zpool-offline(8) describe them;
//! its history.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::fd::AsFd;
use std::time::Duration;

use atomos_pools_model::signatures;
use atomos_zfs_model::history::{self, Record};
use atomos_zfs_model::nvlist::{self, NvList, Value};
use atomos_zfs_model::state::{self, Device, Health, PoolState, Scan, Scanned};
use atomos_zfs_model::vdev::{Top, Tree};

use crate::raw::{self, ffi};
use crate::{Error, Zfs, c_string, codes, list};

/// The first wait after a pool refused as busy; each after is twice the
/// one before ([`Pool::export_waiting`]).
pub const BUSY_FIRST: Duration = Duration::from_millis(10);

/// The waits after a pool refused as busy, in all, before it is said busy
/// ([`Pool::export_waiting`]).
pub const BUSY_WHOLE: Duration = Duration::from_secs(5);

/// `step` waited, the thread asleep: the wait between two asks of a pool
/// refused as busy, which the kernel says no event for the end of
/// ([`Pool::export_waiting`]).
pub fn napped(step: Duration) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the last reference to a pool raises no event: the pool is asked again after it"
    )]
    std::thread::sleep(step);
}

/// The other processes this one can see with ZFS's control device or one
/// of its volumes open (`/dev/zfs`, `/dev/zd*`), each `<pid> <command>
/// (<device>, ...)`: who may hold a pool refused as busy -- an ioctl of
/// theirs on it, a volume of it open -- as far as `/proc` shows it here.
/// Having one open does not itself hold a pool, and under a unit's
/// `PrivatePIDs=yes` none but the unit's own are seen.
fn holders() -> Vec<String> {
    let own = std::process::id().to_string();
    let listed = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    let mut seen: Vec<String> = listed
        .filter_map(|process| holder(&process.path(), &own))
        .collect();
    seen.sort();
    seen
}

/// The process of `/proc`'s entry `process`, said as [`holders`] says
/// one, where it is another than `own` and has `/dev/zfs` or a volume
/// open.
fn holder(process: &std::path::Path, own: &str) -> Option<String> {
    let pid = process.file_name()?.to_str()?;
    if pid == own || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut devices: Vec<String> = std::fs::read_dir(process.join("fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|one| std::fs::read_link(one.path()).ok())
        .map(|target| target.to_string_lossy().into_owned())
        .filter(|target| target == "/dev/zfs" || target.starts_with("/dev/zd"))
        .collect();
    devices.sort();
    devices.dedup();
    let command = std::fs::read_to_string(process.join("comm")).unwrap_or_default();
    (!devices.is_empty()).then(|| format!("{pid} {} ({})", command.trim(), devices.join(", ")))
}

/// A pool, imported and open.
#[derive(Debug)]
pub struct Pool<'a> {
    /// The libraries it was opened by.
    zfs: &'a Zfs,
    /// Its handle.
    handle: raw::PoolHandle<'a>,
    /// Its name.
    name: String,
}

impl Zfs {
    /// The imported pool `name` let go by its name alone, opened anew and
    /// exported as [`Pool::export_waiting`] exports it: what lets go a pool
    /// whose own look failed, no handle of it had (`zpool_open_canfail()`,
    /// then `zpool_export()`, never forced).
    ///
    /// # Errors
    ///
    /// As [`Zfs::pool`] where it is not opened -- none imported by that
    /// name among them -- and as [`Pool::export_waiting`].
    #[doc(alias = "zpool_export")]
    pub fn let_go(
        &self,
        name: &str,
        whole: Duration,
        nap: impl FnMut(Duration, &Error),
    ) -> Result<(), Error> {
        self.pool(name)?.export_waiting(whole, nap)
    }
}

/// The name of the failure mode of the number `number`, as `zpool get
/// failmode` says it: `enum zio_failure_mode` of OpenZFS 2.4.5's
/// `<sys/zio.h>` -- `ZIO_FAILURE_MODE_WAIT`, `_CONTINUE`, `_PANIC` -- which
/// the generated binding does not carry.
fn failmode(number: u64) -> Option<&'static str> {
    ["wait", "continue", "panic"]
        .get(usize::try_from(number).ok()?)
        .copied()
}

/// Why a pool is as it is (`zpool_status_t`, `<libzfs.h>`): its status
/// and the message ID of ZFS's knowledge base that explains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The status, by its number.
    code: ffi::zpool_status_t,
    /// The message ID, `ZFS-8000-2Q`, where the status has one.
    message: Option<String>,
}

impl Status {
    /// Its name, `ZPOOL_STATUS_MISSING_DEV_R`; none for a number 2.4.5
    /// does not have.
    #[must_use]
    pub fn word(&self) -> Option<&'static str> {
        crate::error::named(&codes::STATUS, self.code)
    }

    /// The message ID of ZFS's knowledge base that explains it,
    /// `ZFS-8000-2Q`, where the status has one.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Whether the pool is healthy, as `zpool status -x` counts one: its
    /// status `ZPOOL_STATUS_OK`, or one that only says a feature or a
    /// version it could have -- `ZPOOL_STATUS_VERSION_OLDER`,
    /// `ZPOOL_STATUS_FEAT_DISABLED`, `ZPOOL_STATUS_COMPATIBILITY_ERR`,
    /// `ZPOOL_STATUS_INCOMPATIBLE_FEAT` (`zpool_main.c`, OpenZFS 2.4.5).
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        HEALTHY.contains(&self.code)
    }
}

/// The statuses `zpool status -x` says a pool healthy of.
const HEALTHY: [ffi::zpool_status_t; 5] = [
    ffi::ZPOOL_STATUS_OK,
    ffi::ZPOOL_STATUS_VERSION_OLDER,
    ffi::ZPOOL_STATUS_FEAT_DISABLED,
    ffi::ZPOOL_STATUS_COMPATIBILITY_ERR,
    ffi::ZPOOL_STATUS_INCOMPATIBLE_FEAT,
];

/// What a trim did, of each leaf of the pool's state
/// ([`PoolState::leaves`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trimmed {
    /// The leaves trimmed, by their paths -- or found trimming already --
    /// each trim waited for.
    pub trimmed: Vec<String>,
    /// The leaves that take no discard (`EZFS_TRIM_NOTSUP`): nothing to
    /// do, and no failure.
    pub unsupported: Vec<String>,
    /// The leaves ZFS cannot write to, left to the health check.
    pub left: Vec<Device>,
}

/// How long a member taken offline stays so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offline {
    /// Until it is brought online ([`Pool::online`]).
    Lasting,
    /// Until it is brought online, or the pool is next imported (`zpool
    /// offline -t`).
    UntilImport,
}

/// The tree `zpool_vdev_attach()` takes for the partition `path`: a root
/// whose one child is its leaf, as `zpool attach` builds it.
fn partition(path: &str) -> NvList {
    Tree {
        top: vec![Top::Partition(path.to_owned())],
    }
    .nvroot(None)
}

/// What holds a device to be attached to the pool `pool`, as
/// `zpool_in_use()` answered `held` -- the pool that does and its state:
/// none where no pool does, or where `replacing` and it is `pool`'s own
/// spare, which takes a member's place as `zpool replace` lets it
/// (`check_in_use`, `cmd/zpool/zpool_vdev.c`).
fn pool_holding(
    held: Option<(String, ffi::pool_state_t)>,
    pool: &str,
    replacing: bool,
) -> Option<String> {
    let (name, state) = held?;
    match state {
        ffi::POOL_STATE_SPARE if replacing && name == pool => None,
        ffi::POOL_STATE_EXPORTED => Some(format!("a member of the exported pool {name}")),
        ffi::POOL_STATE_SPARE => Some(format!("a spare of the pool {name}")),
        ffi::POOL_STATE_L2CACHE => Some(format!("a cache device of the pool {name}")),
        ffi::POOL_STATE_POTENTIALLY_ACTIVE => Some(format!(
            "a member of the pool {name}, which another machine may have imported"
        )),
        _ => Some(format!("a member of the active pool {name}")),
    }
}

impl<'a> Pool<'a> {
    /// The pool `name`, open as `handle`.
    pub(crate) fn new(zfs: &'a Zfs, handle: raw::PoolHandle<'a>, name: &str) -> Self {
        Self {
            zfs,
            handle,
            name: name.to_owned(),
        }
    }

    /// Its state as it is now (`zpool_refresh_stats()`,
    /// `zpool_get_config()`, `<libzfs.h>`): its health and each device's,
    /// the scan that runs or ran, the data lost, its room.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; [`Error::Gone`] for a pool no longer imported;
    /// a configuration that cannot be read.
    #[doc(alias = "zpool_get_config")]
    #[doc(alias = "zpool_refresh_stats")]
    pub fn state(&self) -> Result<PoolState, Error> {
        let doing = format!("reading the pool {}'s state", self.name);
        let packed = configured(self.handle.config(), doing, |doing| self.zfs.refused(doing))?;
        Ok(state::read(&nvlist::read(&packed)?)?)
    }

    /// Why it is as it is (`zpool_get_status()`, `<libzfs.h>`).
    #[doc(alias = "zpool_get_status")]
    #[must_use]
    pub fn status(&self) -> Status {
        let (code, message) = self.handle.status();
        Status { code, message }
    }

    /// How large it is, in bytes (`zpool_get_prop_int()` of
    /// `ZPOOL_PROP_SIZE`, `<libzfs.h>`); none where it cannot be read,
    /// which the library answers as 0 -- a size no pool has.
    #[doc(alias = "zpool_get_prop_int")]
    #[must_use]
    pub fn size(&self) -> Option<u64> {
        Some(self.handle.property(ffi::ZPOOL_PROP_SIZE)).filter(|size| *size > 0)
    }

    /// Its user property `name` -- a pool's `atomos:begun` -- as the pool
    /// holds it now, read anew (`zpool_props_refresh()`, then
    /// `zpool_get_userprop()`, `<libzfs.h>`; pool user properties since
    /// OpenZFS 2.2): its value where it is set, none where it is not.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where the pool's properties could not be read;
    /// [`Error::Nul`].
    #[doc(alias = "zpool_get_userprop")]
    #[doc(alias = "zpool_props_refresh")]
    pub fn user_property(&self, name: &str) -> Result<Option<String>, Error> {
        let named = c_string(name)?;
        let doing = format!("reading the pool {}'s user property {name}", self.name);
        self.handle
            .user_property(&named)
            .map_err(|_| self.zfs.refused(doing))
    }

    /// What it does when a write cannot reach any copy -- `wait`,
    /// `continue` or `panic` (`zpool_get_prop_int()` of
    /// `ZPOOL_PROP_FAILUREMODE`, `<libzfs.h>`; zpoolprops(7)); none for a
    /// number OpenZFS 2.4.5 does not have.
    #[doc(alias = "zpool_get_prop_int")]
    #[must_use]
    pub fn failmode(&self) -> Option<&'static str> {
        failmode(self.handle.property(ffi::ZPOOL_PROP_FAILUREMODE))
    }

    /// It scrubbed, and the scrub waited for (`zpool_scan()` of
    /// `POOL_SCAN_SCRUB`, then `zpool_wait()` of `ZPOOL_WAIT_SCRUB`,
    /// `<libzfs.h>`) until its state says it finished: the wait also ends,
    /// unrefused, for a scrub its pool's export cut. A resilver begun in
    /// the instant between fails it too; the next scrub runs it again.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; [`Error::Unfinished`] for a scrub that ended
    /// without finishing; its state's errors.
    #[doc(alias = "zpool_scan")]
    #[doc(alias = "zpool_wait")]
    pub fn scrub(&self) -> Result<(), Error> {
        if self
            .handle
            .scan(ffi::POOL_SCAN_SCRUB, ffi::POOL_SCRUB_NORMAL)
            != 0
        {
            return Err(self
                .zfs
                .refused(format!("scrubbing the pool {}", self.name)));
        }
        let doing = format!("waiting for the pool {}'s scrub", self.name);
        let waited = self.handle.wait(ffi::ZPOOL_WAIT_SCRUB);
        let refused = (waited != 0).then(|| self.zfs.refused(doing.clone()));
        waited_for(refused, || scrubbed(doing, self.state()?.scan))
    }

    /// The leaves of it ZFS can write to trimmed, one by one, and every
    /// trim waited for (`zpool_trim()` of `POOL_TRIM_START` for each, then
    /// `zpool_wait()` of `ZPOOL_WAIT_TRIM`, `<libzfs.h>`): OpenZFS refuses
    /// the whole trim for one leaf it cannot write to, and says which leaf
    /// takes no discard only of one named alone. A leaf trimming already is
    /// waited for as well. The wait also ends, unrefused, for a trim its
    /// pool's export cut: the pool is read after it, and one no longer
    /// imported is no pool trimmed.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] but for a leaf that takes no discard;
    /// [`Error::Gone`] for a pool exported meanwhile; its state's errors; a
    /// list that cannot be handed over.
    #[doc(alias = "zpool_trim")]
    #[doc(alias = "zpool_wait")]
    pub fn trim(&self) -> Result<Trimmed, Error> {
        let state = self.state()?;
        let (writable, left) = state.leaves();
        let mut done = Trimmed {
            left: left.into_iter().cloned().collect(),
            ..Trimmed::default()
        };
        for path in writable {
            let one = list(&NvList::new().with(path, Value::Boolean))?;
            if self.handle.trim(&one) == 0 {
                done.trimmed.push(path.to_owned());
                continue;
            }
            match self
                .zfs
                .refused(format!("trimming {path} of the pool {}", self.name))
            {
                Error::Library { code, .. } if code.0 == ffi::EZFS_TRIM_NOTSUP => {
                    done.unsupported.push(path.to_owned());
                }
                Error::Library { code, .. } if code.0 == ffi::EZFS_TRIMMING => {
                    done.trimmed.push(path.to_owned());
                }
                error => return Err(error),
            }
        }
        let doing = format!("waiting for the pool {}'s trim", self.name);
        let waited = !done.trimmed.is_empty() && self.handle.wait(ffi::ZPOOL_WAIT_TRIM) != 0;
        let refused = waited.then(|| self.zfs.refused(doing));
        waited_for(refused, || self.state().map(|_| done))
    }

    /// It let go: exported, never forced (`zpool_export()`, `<libzfs.h>`),
    /// so that the next import finds it as nobody's -- what a pool created
    /// whose GUID could not be kept is (Q-370) -- a refusal as busy waited
    /// out as [`Pool::export_waiting`] waits it out, for [`BUSY_WHOLE`],
    /// the thread asleep between the asks.
    ///
    /// # Errors
    ///
    /// As [`Pool::export_waiting`].
    #[doc(alias = "zpool_export")]
    pub fn export(self) -> Result<(), Error> {
        self.export_waiting(BUSY_WHOLE, |step, _| napped(step))
    }

    /// It let go as [`Pool::export`] lets it go, a refusal as busy
    /// (`EZFS_BUSY`) asked again: first after [`BUSY_FIRST`], each wait
    /// twice the one before, until the waits come to `whole` -- each handed
    /// to `nap` with the refusal it waits out, which waits it.
    ///
    /// Why it is asked again, and is no repair by time: the export is
    /// refused busy where anything else holds a reference to the pool
    /// (`spa_export_common`, OpenZFS 2.4.5 module/zfs/spa.c 7831, its
    /// `!spa_refcount_zero`), and the kernel says no one when the last
    /// such reference goes -- so the condition itself is asked again. zed
    /// takes one for each pool it looks at after a pool's events, a
    /// creation's or an import's (`zpool_iter`, cmd/zed/agents), for the
    /// length of one ioctl: measured in the pool machine, 14 exports or
    /// destroys refused in 400 rounds of a creation and an import with zed
    /// running, none in 400 with it stopped, each let go 21 to 101 ms
    /// after (roadmap M0.358). OpenZFS's own tests ask again the same way
    /// (`log_must_busy`, tests/test-runner/include/logapi.shlib 92-150,
    /// and `destroy_pool`, tests/zfs-tests/include/libtest.shlib 1628-1632:
    /// "syseventd/udev activity can cause attempts to destroy a pool to
    /// fail with EBUSY"). [`BUSY_WHOLE`] is far over what was measured:
    /// a pool still busy at its end is held by something that stays.
    ///
    /// # Errors
    ///
    /// [`Error::Library`], with libzfs's reason, at once for any refusal
    /// but busy; [`Error::Busy`] where it was refused busy still once the
    /// waits came to `whole`, naming the other processes it can see with
    /// `/dev/zfs` or a volume open.
    pub fn export_waiting(
        self,
        whole: Duration,
        mut nap: impl FnMut(Duration, &Error),
    ) -> Result<(), Error> {
        let doing = format!("letting go of the pool {}", self.name);
        let mut waited = Duration::ZERO;
        let mut step = BUSY_FIRST;
        loop {
            if self.handle.export() == 0 {
                return Ok(());
            }
            let refused = self.zfs.refused(doing.clone());
            if !refused.is_busy() {
                return Err(refused);
            }
            if waited >= whole {
                return Err(Error::Busy {
                    refused: Box::new(refused),
                    waited,
                    holders: holders(),
                });
            }
            let this = step.min(whole.saturating_sub(waited));
            nap(this, &refused);
            waited = waited.saturating_add(this);
            step = step.saturating_mul(2);
        }
    }

    /// The partition `new` attached to its member `member`: a mirror made
    /// of a partition alone, or a mirror one member wider, resilvered from
    /// the members it has (`zpool_vdev_attach()`, `<libzfs.h>`; as
    /// `zpool attach`, zpool-attach(8)). Never forced, and a device in use
    /// is refused before libzfs is asked, which has no check of one of its
    /// own -- `zpool`'s guards it, which `-f` overrides -- while the kernel
    /// refuses only a member of a pool that is imported (`vdev_inuse()`):
    /// a pool's member, spare or cache device by its labels
    /// (`zpool_in_use()`, as `zpool`'s `check_in_use` reads them), and a
    /// file system or another format by its signature
    /// (`atomos-pools-model`'s `signatures`, which the creation asks too).
    /// Nothing is written to a device refused.
    ///
    /// # Errors
    ///
    /// [`Error::InUse`] for a device in use; [`Error::Unreadable`] for one
    /// that cannot be opened or read; [`Error::Library`] -- `EZFS_BADTARGET`
    /// for a member that cannot be mirrored, `EZFS_BADDEV` for a partition
    /// too small, and for labels that cannot be read; [`Error::Nul`]; a
    /// list that cannot be handed over.
    #[doc(alias = "zpool_vdev_attach")]
    pub fn attach(&self, member: &str, new: &str) -> Result<(), Error> {
        self.attached(member, new, &partition(new), false)
    }

    /// The member `member` replaced by the partition `new` -- a new disk's,
    /// or a spare's of the pool, which takes the failed member's place --
    /// resilvered, the member detached once it is (`zpool_vdev_attach()`
    /// replacing, `<libzfs.h>`; as `zpool replace`, zpool-replace(8)).
    /// Never forced, and a device in use is refused, as [`Pool::attach`]
    /// says -- but a spare of this pool, which a replace takes as `zpool
    /// replace` does.
    ///
    /// # Errors
    ///
    /// As [`Pool::attach`].
    #[doc(alias = "zpool_vdev_attach")]
    pub fn replace(&self, member: &str, new: &str) -> Result<(), Error> {
        self.attached(member, new, &partition(new), true)
    }

    /// `new`, the leaf of `tree`, attached to `member`, or in its place
    /// where `replacing`.
    pub(crate) fn attached(
        &self,
        member: &str,
        new: &str,
        tree: &NvList,
        replacing: bool,
    ) -> Result<(), Error> {
        let (named, newly) = (c_string(member)?, c_string(new)?);
        self.unused(new, replacing)?;
        let act = if replacing {
            "replacing"
        } else {
            "attaching to"
        };
        let doing = format!("{act} {member} of the pool {} {new}", self.name);
        let code = self.handle.attach(&named, &newly, &list(tree)?, replacing);
        self.zfs.refused_unless(code, doing)
    }

    /// Nothing, where the device `new` may be attached -- or, `replacing`,
    /// take a member's place: no pool holds it, but this one as its spare
    /// where it replaces, and no format the signatures know is on it.
    fn unused(&self, new: &str, replacing: bool) -> Result<(), Error> {
        let unread = |said| Error::Unreadable {
            device: new.to_owned(),
            said,
        };
        let mut device = File::open(new).map_err(unread)?;
        let doing = format!("reading the labels of {new}");
        let labels = self.zfs.library.in_use(device.as_fd());
        let held = labels.map_err(|_| self.zfs.refused(doing))?;
        let bytes = device.seek(SeekFrom::End(0)).map_err(unread)?;
        let format = signatures::on(&mut device, bytes).map_err(unread)?;
        match pool_holding(held, &self.name, replacing).or_else(|| format.map(str::to_owned)) {
            Some(holds) => Err(Error::InUse {
                device: new.to_owned(),
                holds,
            }),
            None => Ok(()),
        }
    }

    /// The member `member` detached from its mirror, or a spare that took
    /// over let go (`zpool_vdev_detach()`, `<libzfs.h>`; as `zpool detach`,
    /// zpool-detach(8)): refused where no other copy of its data would be
    /// left.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] -- `EZFS_NOREPLICAS` for the last copy,
    /// `EZFS_BADTARGET` for a member of no mirror; [`Error::Nul`].
    #[doc(alias = "zpool_vdev_detach")]
    pub fn detach(&self, member: &str) -> Result<(), Error> {
        let doing = format!("detaching {member} from the pool {}", self.name);
        let code = self.handle.detach(&c_string(member)?);
        self.zfs.refused_unless(code, doing)
    }

    /// The member `member` brought online, as `zpool online` brings it
    /// (zpool-offline(8)): its health after, which is degraded while it
    /// resilvers what it missed (`zpool_vdev_online()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; [`Error::Nul`].
    #[doc(alias = "zpool_vdev_online")]
    pub fn online(&self, member: &str) -> Result<Health, Error> {
        let doing = format!("bringing {member} of the pool {} online", self.name);
        let (code, state) = self.handle.online(&c_string(member)?);
        self.zfs.refused_unless(code, doing)?;
        Ok(Health::of(u64::from(state), 0))
    }

    /// The member `member` taken offline -- until it is brought online, or
    /// until the pool is next imported where [`Offline::UntilImport`] --
    /// refused where no other copy of its data would be left
    /// (`zpool_vdev_offline()`, `<libzfs.h>`; as `zpool offline`,
    /// zpool-offline(8)).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] -- `EZFS_NOREPLICAS` for the last copy;
    /// [`Error::Nul`].
    #[doc(alias = "zpool_vdev_offline")]
    pub fn offline(&self, member: &str, until: Offline) -> Result<(), Error> {
        let temporary = until == Offline::UntilImport;
        let doing = format!("taking {member} of the pool {} offline", self.name);
        let code = self.handle.offline(&c_string(member)?, temporary);
        self.zfs.refused_unless(code, doing)
    }

    /// Waited until no member of it resilvers and no replacement is
    /// pending (`zpool_wait()` of `ZPOOL_WAIT_RESILVER`, then of
    /// `ZPOOL_WAIT_REPLACE`, `<libzfs.h>`): what follows an attach or a
    /// replace.
    ///
    /// # Errors
    ///
    /// [`Error::Library`].
    #[doc(alias = "zpool_wait")]
    pub fn resilvered(&self) -> Result<(), Error> {
        for activity in [ffi::ZPOOL_WAIT_RESILVER, ffi::ZPOOL_WAIT_REPLACE] {
            let doing = format!("waiting for the pool {}'s resilver", self.name);
            self.zfs.refused_unless(self.handle.wait(activity), doing)?;
        }
        Ok(())
    }

    /// Its history, every record (`zpool_get_history()`, `<libzfs.h>`),
    /// read on until it ends.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; a record that cannot be read.
    #[doc(alias = "zpool_get_history")]
    pub fn history(&self) -> Result<Vec<Record>, Error> {
        let mut records = Vec::new();
        let mut offset = 0;
        loop {
            let (packed, next, ended) = self.handle.history(offset).map_err(|_| {
                self.zfs
                    .refused(format!("reading the pool {}'s history", self.name))
            })?;
            records.extend(history::records(&nvlist::read(&packed)?));
            if ended || next == offset {
                return Ok(records);
            }
            offset = next;
        }
    }
}

/// The configuration read `doing` (`read`), or why not: the pool gone, or
/// libzfs's refusal (`refused`).
fn configured(
    read: Result<Vec<u8>, raw::Unread>,
    doing: String,
    refused: impl FnOnce(String) -> Error,
) -> Result<Vec<u8>, Error> {
    match read {
        Ok(packed) => Ok(packed),
        Err(raw::Unread::Missing) => Err(Error::Gone { doing }),
        Err(raw::Unread::Refused(_)) => Err(refused(doing)),
    }
}

/// How a wait (`zpool_wait()`) ended: libzfs's refusal of it (`refused`),
/// or else what the pool says after it (`after`, read only then) -- the
/// wait also ends, unrefused, for an activity its pool's export cut.
fn waited_for<T>(
    refused: Option<Error>,
    after: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    refused.map_or_else(after, Err)
}

/// How the scrub waited for `doing` ended, as the pool's scan after it
/// (`scan`) says: a scrub that finished, or [`Error::Unfinished`].
fn scrubbed(doing: String, scan: Scan) -> Result<(), Error> {
    match scan {
        Scan::Finished {
            what: Scanned::Scrub,
            ..
        } => Ok(()),
        scan => Err(Error::Unfinished { doing, scan }),
    }
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::nvlist::{NvList, Value};
    use atomos_zfs_model::state::{Scan, Scanned};

    use super::{Status, configured, failmode, partition, pool_holding, scrubbed, waited_for};
    use crate::Error;
    use crate::raw::{self, ffi};

    /// Verifies: REQ-ZFS-18. Technique: decision-table. Oracle:
    /// specification (zpool's `check_in_use`).
    ///
    /// What holds a device to be attached, by the pool `zpool_in_use()`
    /// names and its state: no pool, nothing; a member of an exported, an
    /// active or a maybe active pool, a spare or a cache device, each
    /// refused by what it is; a spare of the pool itself taken only by a
    /// replace, and a spare of another pool never.
    #[test]
    fn a_device_a_pool_holds_is_refused_but_a_replace_s_own_spare() {
        let held = |name: &str, state| Some((name.to_owned(), state));
        assert_eq!(pool_holding(None, "tank", false), None);
        assert_eq!(pool_holding(None, "tank", true), None);
        assert_eq!(
            pool_holding(held("old", ffi::POOL_STATE_EXPORTED), "tank", true).as_deref(),
            Some("a member of the exported pool old")
        );
        assert_eq!(
            pool_holding(held("tank", ffi::POOL_STATE_ACTIVE), "tank", true).as_deref(),
            Some("a member of the active pool tank")
        );
        assert_eq!(
            pool_holding(
                held("far", ffi::POOL_STATE_POTENTIALLY_ACTIVE),
                "tank",
                false
            )
            .as_deref(),
            Some("a member of the pool far, which another machine may have imported")
        );
        assert_eq!(
            pool_holding(held("tank", ffi::POOL_STATE_L2CACHE), "tank", true).as_deref(),
            Some("a cache device of the pool tank")
        );
        assert_eq!(
            pool_holding(held("tank", ffi::POOL_STATE_SPARE), "tank", true),
            None
        );
        assert_eq!(
            pool_holding(held("tank", ffi::POOL_STATE_SPARE), "tank", false).as_deref(),
            Some("a spare of the pool tank")
        );
        assert_eq!(
            pool_holding(held("other", ffi::POOL_STATE_SPARE), "tank", true).as_deref(),
            Some("a spare of the pool other")
        );
    }

    /// Verifies: decision 0054 (a pool's failure mode read back as
    /// `zpool get` names it). Technique: boundary values, each number of
    /// `enum zio_failure_mode` and the first past it. Oracle: OpenZFS
    /// 2.4.5's `<sys/zio.h>` and zpoolprops(7).
    #[test]
    fn a_failure_mode_is_named_as_zpool_names_it() {
        assert_eq!(failmode(0), Some("wait"));
        assert_eq!(failmode(1), Some("continue"));
        assert_eq!(failmode(2), Some("panic"));
        assert_eq!(failmode(3), None);
        assert_eq!(failmode(u64::MAX), None);
    }

    /// Verifies: REQ-ZFS-3. Technique: equivalence partitioning of what
    /// reading a pool's configuration answers: read, the pool gone, and
    /// refused. Oracle: specification (a pool exported meanwhile is gone,
    /// never read as it was).
    #[test]
    fn a_configuration_is_read_or_said_gone_or_refused() {
        let doing = || "reading the pool data's state".to_owned();
        let refused = |doing: String| Error::Nul(doing);
        assert_eq!(
            configured(Ok(vec![1, 2]), doing(), refused).expect("read"),
            [1, 2]
        );
        let gone = configured(Err(raw::Unread::Missing), doing(), refused);
        assert!(
            matches!(&gone, Err(error @ Error::Gone { .. })
                if error.to_string() == "reading the pool data's state: the pool is no longer imported"),
            "{gone:?}"
        );
        assert!(matches!(
            configured(Err(raw::Unread::Refused(5)), doing(), refused),
            Err(Error::Nul(said)) if said == doing()
        ));
    }

    /// Verifies: REQ-ZFS-8. Technique: decision table of how a wait for a
    /// scrub or a trim ends: refused, the pool then never read; answered,
    /// and the pool read or not -- gone after an export --; and of the scan
    /// a scrub leaves: finished, none, running still, cancelled, a
    /// resilver finished. Oracle: specification (`zpool_wait()` also ends
    /// for an activity its pool's export cut; `pool_scan_stat_t`'s phases).
    #[test]
    fn a_scrub_is_done_where_its_scan_says_finished_a_trim_where_its_pool_stays() {
        let doing = || "waiting for the pool data's scrub".to_owned();
        let never = || -> Result<(), Error> { panic!("read after a refusal") };
        assert!(matches!(
            waited_for(Some(Error::Nul("refused".to_owned())), never),
            Err(Error::Nul(said)) if said == "refused"
        ));
        assert!(matches!(waited_for(None, || Ok(7)), Ok(7)));
        assert!(matches!(
            waited_for::<()>(None, || Err(Error::Gone { doing: doing() })),
            Err(Error::Gone { .. })
        ));
        let finished = Scan::Finished {
            what: Scanned::Scrub,
            errors: 1,
        };
        assert!(matches!(scrubbed(doing(), finished), Ok(())));
        for scan in [
            Scan::None,
            Scan::Running {
                what: Scanned::Scrub,
                examined: 1,
                to_examine: 2,
            },
            Scan::Cancelled {
                what: Scanned::Scrub,
            },
            Scan::Finished {
                what: Scanned::Resilver,
                errors: 0,
            },
        ] {
            let ended = scrubbed(doing(), scan);
            assert!(
                matches!(&ended, Err(Error::Unfinished { doing: said, scan: left }) if *said == doing() && *left == scan),
                "{ended:?}"
            );
        }
    }

    /// Verifies: REQ-ZFS-18. Technique: partition. Oracle: specification.
    ///
    /// The tree `zpool attach` and `zpool replace` hand
    /// `zpool_vdev_attach()` for a partition (`make_root_vdev()`,
    /// `cmd/zpool/zpool_vdev.c`, OpenZFS 2.4.5): a root whose one child is
    /// the partition's leaf, not a whole disk.
    #[test]
    fn a_member_is_attached_as_the_one_leaf_of_a_root() {
        assert_eq!(
            partition("/dev/vdc1"),
            NvList::new()
                .with("type", Value::String("root".to_owned()))
                .with(
                    "children",
                    Value::NvListArray(vec![
                        NvList::new()
                            .with("path", Value::String("/dev/vdc1".to_owned()))
                            .with("type", Value::String("disk".to_owned()))
                            .with("whole_disk", Value::Uint64(0))
                            .with("is_log", Value::Uint64(0))
                    ])
                )
        );
    }

    /// Verifies: REQ-ZFS-6, REQ-ZFS-11. Technique: equivalence
    /// partitioning of a status. Oracle: the generated binding, and
    /// `zpool status -x`'s healthy statuses (`zpool_main.c`, OpenZFS
    /// 2.4.5).
    #[test]
    fn a_status_is_said_by_its_name_and_healthy_as_zpool_status_x_counts() {
        let ok = Status {
            code: ffi::ZPOOL_STATUS_OK,
            message: None,
        };
        assert!(ok.is_healthy());
        assert_eq!(ok.word(), Some("ZPOOL_STATUS_OK"));
        for code in [
            ffi::ZPOOL_STATUS_VERSION_OLDER,
            ffi::ZPOOL_STATUS_FEAT_DISABLED,
            ffi::ZPOOL_STATUS_COMPATIBILITY_ERR,
            ffi::ZPOOL_STATUS_INCOMPATIBLE_FEAT,
        ] {
            let status = Status {
                code,
                message: Some("ZFS-8000-EY".to_owned()),
            };
            assert!(status.is_healthy(), "{:?}", status.word());
        }
        let missing = Status {
            code: ffi::ZPOOL_STATUS_MISSING_DEV_R,
            message: Some("ZFS-8000-2Q".to_owned()),
        };
        assert!(!missing.is_healthy());
        assert_eq!(missing.word(), Some("ZPOOL_STATUS_MISSING_DEV_R"));
        assert_eq!(missing.message(), Some("ZFS-8000-2Q"));
        assert_eq!(
            Status {
                code: 999,
                message: None
            }
            .word(),
            None
        );
    }
}
