// SPDX-License-Identifier: Apache-2.0

//! The media service, `atomos-hotplug media --seat <seat>` (the
//! coordinator's R31-11, D-20261223-1107: atomos's own, no udisks2): a
//! person's stick, card or disk mounted, unmounted and ejected for the
//! person at the seat, and its volumes listed with their changes, on the
//! system bus for Files.
//!
//! - [`volumes`]: the volumes of a person's drives, from sysfs and udev's
//!   records;
//! - [`decision`]: what is mounted and unmounted, and who may ask;
//! - [`hands`]: the mounts, unmounts and drives let go;
//! - [`mounter`]: the mounter, the one of the service's two processes that
//!   acts on the machine, and the service's way to it;
//! - [`bus`]: the service's name on the system bus and its answers.
//!
//! **What wakes it** is udev's announcement of a block device
//! ([`crate::kernel::Kernel::udev`]), which comes once udev's record of it
//! holds the file system's type; logind's signals, the latch and the
//! seat's presence are the USB service's own ([`crate::presence`]); and a
//! request on the bus. It runs in a unit of its own, `atomos-media`, as an
//! account of its own holding no capability, with its own runtime
//! directory for its latch; what it decides, its mounter does, a unit of
//! root's of its own that opens no socket ([`mounter`]): mounting takes
//! `CAP_SYS_ADMIN`, a mount the machine's sees takes the machine's mount
//! namespace, and decision 0327 keeps a process of root's that opens a
//! local socket out of it.
//!
//! **What it keeps** in its runtime directory, which its unit keeps until
//! the machine stops (`RuntimeDirectoryPreserve=yes`): the USB ports
//! something came to while nobody was present ([`MARKS`], attack-r27-1),
//! a file named by each port, so that a restart forgets none and a
//! machine's start begins with none. It reads there too the media
//! service's journal of acts ([`ACTS`]): a file named by a medium -- its
//! drive's serial, or its disk's kernel name -- that an act on it
//! (format, repair, resize, move, restore, erase) lays as it begins,
//! holding the act's word, and takes away only once it ended whole; a
//! file left is an act interrupted, and the medium is not mounted
//! (acts-r9, item 2).
//!
//! **How Files learns of a mount:** from the kernel's mount table, which
//! its sidebar watches already (`atomos-files-model`'s `drives`): a mount
//! below `/run/media/<person>/` is shown there as soon as it is made. The
//! service's `Changed` signal tells a client to ask for the volumes again,
//! those not mounted among them.

pub mod bus;
pub mod decision;
pub mod hands;
pub mod mounter;
pub mod volumes;

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::{EventLoop, Generic, PostAction, Readiness};
use atomos_journal::message::hotplug::{
    MEDIA_EJECT_FAILED, MEDIA_MARKS_NOT_KEPT, MEDIA_NOT_MOUNTED,
};
use atomos_journal::{Journal, Priority};

use self::decision::{Act, Media, Refusal};
use self::hands::{Failure, Hands};
use self::volumes::{Found, Port};
use crate::presence::Present;

/// Where, in the service's runtime directory, the marked USB ports are
/// kept: a file named by each port.
pub const MARKS: &str = "absent";

/// Where, in the service's runtime directory, the journal of acts is: a
/// file named by each medium in an act, or whose act was interrupted.
pub const ACTS: &str = "acts";

/// Why a person's request was not done.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The service refused it.
    #[error(transparent)]
    Refusal(#[from] Refusal),
    /// The machine did.
    #[error(transparent)]
    Failure(#[from] Failure),
}

/// One volume as the service lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The volume's name: `sdb1`.
    pub name: String,
    /// Its drive's disk: `sdb`.
    pub disk: String,
    /// Its label, empty where it has none.
    pub label: String,
    /// Its file system, as libblkid names it, empty where it has none.
    pub signature: String,
    /// `mounted`, `unmounted`, or `not-mounted` for a file system atomos
    /// does not mount.
    pub state: &'static str,
    /// Where it is mounted, or, for a file system atomos does not mount,
    /// the sentence that says so; empty otherwise.
    pub said: String,
}

/// The service's state and its hands on the machine whose sysfs is `sys`
/// and whose udev records are in `records`.
#[derive(Debug)]
pub struct Service<H> {
    media: Media,
    found: Found,
    hands: H,
    sys: PathBuf,
    records: PathBuf,
    runtime: PathBuf,
    place: PathBuf,
    /// The session each mount that failed was asked for, by its volume's
    /// name and number: the mounter may finish it after the service
    /// stopped waiting, and then it is that session's, whoever is present
    /// when it lands (the mediamounts interdiff review, finding 1).
    asked: BTreeMap<(String, (u32, u32)), String>,
}

impl<H: Hands> Service<H> {
    /// The service, knowing nothing yet but the marks kept in its runtime
    /// directory `runtime`: its first round learns what is there, and
    /// which mounts below `place` (`/run/media`) are its own.
    pub fn new(hands: H, sys: &Path, records: &Path, runtime: &Path, place: &Path) -> Self {
        let mut media = Media::default();
        media.remember(kept_marks(&runtime.join(MARKS)));
        Self {
            media,
            found: Found::default(),
            hands,
            sys: sys.to_path_buf(),
            records: records.to_path_buf(),
            runtime: runtime.to_path_buf(),
            place: place.to_path_buf(),
            asked: BTreeMap::new(),
        }
    }

    /// A round: the volumes found again, and what they and `present`, the
    /// person at the seat, and `sessions`, the sessions logind holds --
    /// unknown where logind cannot be asked, and then no session counts as
    /// ended -- ask done; `mounts`, the kernel's mount table, says
    /// which drives the system itself uses, which are no person's media.
    /// Whether anything a client lists changed.
    pub fn round(
        &mut self,
        present: Option<&Present>,
        sessions: Option<&BTreeSet<String>>,
        mounts: &[atomos_mounts::Mount],
        journal: &mut dyn Journal,
    ) -> bool {
        let mut found = volumes::found(&self.sys, &self.records);
        let systems = found.in_the_system_s_use(mounts, &self.place);
        found
            .volumes
            .retain(|_, volume| !systems.contains(&volume.disk));
        found.drives.retain(|disk, _| !systems.contains(disk));
        let before: Vec<String> = self.media.known().keys().cloned().collect();
        self.media.plugged(found.devices.clone());
        self.media
            .in_acts(journal_of_acts(&self.runtime.join(ACTS)));
        self.adopt(mounts, present);
        // The monotonic clock udev stamps a device's first handling by; a
        // clock that cannot be read counts as its start, before which no
        // device came.
        let at = atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Monotonic)
            .ok()
            .and_then(|now| {
                u64::try_from(now.tv_sec)
                    .ok()?
                    .checked_mul(1_000_000)?
                    .checked_add(u64::try_from(now.tv_nsec / 1_000).ok()?)
            })
            .unwrap_or_default();
        let acts = self.media.round(&found.volumes, present, sessions, at);
        let mut changed = acts.iter().any(|act| matches!(act, Act::Unmount { .. }));
        for volume in found.volumes.values() {
            if before.contains(&volume.name) {
                continue;
            }
            changed = true;
            // A whole disk that holds a partition table holds no file
            // system, and is no medium of a type to name.
            if let (Some(_), Err(refusal)) = (&volume.signature, decision::mountable(volume)) {
                journal.say(Priority::Notice, &MEDIA_NOT_MOUNTED, said(&refusal));
            }
        }
        changed |= before.iter().any(|name| !found.volumes.contains_key(name));
        self.found = found;
        for act in acts {
            self.act(act, journal);
        }
        self.keep_marks(journal);
        changed
    }

    /// The marks written into the runtime directory as they stand: a file
    /// for each, the file of a mark taken away removed by its name. One
    /// that cannot be kept is said: a restart would forget it.
    fn keep_marks(&self, journal: &mut dyn Journal) {
        let place = self.runtime.join(MARKS);
        let kept = kept_marks(&place);
        let marks = self.media.marks();
        let written = std::fs::create_dir_all(&place).and_then(|()| {
            for mark in marks.difference(&kept) {
                std::fs::write(place.join(mark.to_string()), b"")?;
            }
            for gone in kept.difference(marks) {
                std::fs::remove_file(place.join(gone.to_string()))?;
            }
            Ok(())
        });
        if let Err(error) = written {
            journal.say(
                Priority::Warning,
                &MEDIA_MARKS_NOT_KEPT,
                format_args!(
                    "the USB ports something came to while nobody was present cannot be kept in \
                     {}, so a restart of the media service would forget them: {}",
                    place.display(),
                    said(&error)
                ),
            );
        }
    }

    /// The mounts below the service's place (`/run/media`) that `mounts`,
    /// the kernel's table, holds of volumes the service knows and does not
    /// count mounted, taken as its own, each for the person whose
    /// directory it is in: a mount made before the service started again,
    /// or one its mounter finished after the service stopped waiting for
    /// it (its patience, 60 s: a slow card, a long journal replayed; the
    /// mediamounts review, finding 2). Asked every round, so such a volume
    /// is listed mounted, its person's next `Mount` is not refused as
    /// mounted already by the kernel alone, and their logout unmounts it:
    /// a late mount is taken for the session it was asked for, which a
    /// round then ends at once where that session is gone; any other for
    /// `present`'s session where its person is the one present, and for
    /// the session they are next present in otherwise -- a mount found at
    /// the service's start.
    fn adopt(&mut self, mounts: &[atomos_mounts::Mount], present: Option<&Present>) {
        let known = self.media.known();
        // A failed mount's session is kept while its volume is known, the
        // same medium, and not counted mounted.
        self.asked.retain(|(name, number), _| {
            known
                .get(name)
                .is_some_and(|known| known.volume.number == *number && known.mounted.is_none())
        });
        let unrecorded: Vec<(String, (u32, u32))> = known
            .iter()
            .filter(|(_, known)| known.mounted.is_none())
            .map(|(name, known)| (name.clone(), known.volume.number))
            .collect();
        for mount in mounts {
            let Ok(below) = mount.point.strip_prefix(&self.place) else {
                continue;
            };
            let Some(person) = below.components().next() else {
                continue;
            };
            let person = person.as_os_str().to_string_lossy();
            let present_s = present
                .filter(|present| present.person.name == person)
                .map(|present| present.session.clone());
            for (name, number) in &unrecorded {
                if mount.device == format!("{}:{}", number.0, number.1) {
                    let session = self.asked.remove(&(name.clone(), *number));
                    let place = mount.point.to_string_lossy();
                    self.media.mounted(
                        name,
                        &place,
                        &person,
                        session.or_else(|| present_s.clone()).as_deref(),
                    );
                }
            }
        }
    }

    /// The round's `act` done, and said.
    fn act(&mut self, act: Act, journal: &mut dyn Journal) {
        match act {
            Act::Mount {
                volume,
                file_system,
                person,
                session,
            } => match self.hands.mount(&volume, file_system, false, &person) {
                Ok(place) => {
                    crate::journal::medium_mounted(
                        journal,
                        format_args!(
                            "{} ({}) mounted at {place} for {}, as it came while they were \
                             present",
                            volume.name, file_system.kernel, person.name
                        ),
                    );
                    self.media
                        .mounted(&volume.name, &place, &person.name, Some(&session));
                }
                Err(failure) => {
                    crate::journal::medium_not_mounted(journal, said(&failure));
                    self.asked.insert((volume.name, volume.number), session);
                }
            },
            Act::Unmount { name, place, gone } => match self.hands.unmount(&place, gone) {
                Ok(()) => {
                    let why = if gone {
                        "taken out while mounted"
                    } else {
                        "the session it was mounted in ended: its person logged out"
                    };
                    crate::journal::medium_unmounted(
                        journal,
                        format_args!("{name} unmounted from {place}: {why}"),
                    );
                    self.media.unmounted(&name, &place);
                }
                Err(failure) => {
                    crate::journal::medium_not_unmounted(journal, said(&failure));
                }
            },
        }
    }

    /// The request of `present`, the person at the seat as
    /// [`Media::judged`] found the caller, to mount the volume `name`,
    /// read-only where `read_only` -- nothing of the medium written, its
    /// journal not replayed (acts-r9 item 1): where it is mounted. Their
    /// act takes away the marks at or below its port.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the volume is unknown, mounted already, its medium in
    /// an act, or of a file system atomos does not mount, or the machine
    /// refused.
    pub fn mount(
        &mut self,
        present: &Present,
        name: &str,
        read_only: bool,
        journal: &mut dyn Journal,
    ) -> Result<String, Refused> {
        let person = &present.person;
        let (volume, file_system) = self.media.to_mount(name)?;
        let volume = volume.clone();
        let place = match self.hands.mount(&volume, file_system, read_only, person) {
            Ok(place) => place,
            Err(failure) => {
                crate::journal::medium_not_mounted(journal, said(&failure));
                self.asked
                    .insert((volume.name, volume.number), present.session.clone());
                return Err(failure.into());
            }
        };
        crate::journal::medium_mounted(
            journal,
            format_args!(
                "{name} ({}) mounted{} at {place} for {}, as they asked",
                file_system.kernel,
                if read_only { " read-only" } else { "" },
                person.name
            ),
        );
        self.media
            .mounted(name, &place, &person.name, Some(&present.session));
        if self.media.released(name) {
            self.keep_marks(journal);
        }
        Ok(place)
    }

    /// The request of `present`, the person at the seat as
    /// [`Media::judged`] found the caller, to unmount the volume `name`.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the volume is not theirs or not mounted, or the kernel
    /// refused -- something uses it.
    pub fn unmount(
        &mut self,
        present: &Present,
        name: &str,
        journal: &mut dyn Journal,
    ) -> Result<(), Refused> {
        let place = self.media.to_unmount(name, &present.person)?;
        self.unmounted(name, &place, journal)
    }

    /// The mount of `name` at `place` taken down on request, and said.
    fn unmounted(
        &mut self,
        name: &str,
        place: &str,
        journal: &mut dyn Journal,
    ) -> Result<(), Refused> {
        self.hands.unmount(place, false).inspect_err(|failure| {
            crate::journal::medium_not_unmounted(journal, said(failure));
        })?;
        crate::journal::medium_unmounted(
            journal,
            format_args!("{name} unmounted from {place}, as its person asked"),
        );
        self.media.unmounted(name, place);
        Ok(())
    }

    /// The request of `present`, the person at the seat as
    /// [`Media::judged`] found the caller, to eject the drive whose disk
    /// is `disk`: each of its volumes unmounted, then the drive let go.
    ///
    /// # Errors
    ///
    /// [`Refused`]: a volume is another person's, an unmount was refused
    /// -- the drive is then not let go -- or the drive could not be let go.
    pub fn eject(
        &mut self,
        present: &Present,
        disk: &str,
        journal: &mut dyn Journal,
    ) -> Result<(), Refused> {
        for (name, place) in self.media.to_eject(disk, &present.person)? {
            self.unmounted(&name, &place, journal)?;
        }
        // Known, yet gone from the machine since the round that found it.
        let drive = self
            .found
            .alone(disk)
            .ok_or(Refusal::Unknown(disk.to_owned()))?;
        self.hands.power_off(&drive).inspect_err(|failure| {
            journal.say(Priority::Warning, &MEDIA_EJECT_FAILED, said(failure));
        })?;
        Ok(())
    }

    /// Every volume known that holds a file system, as a client lists it.
    #[must_use]
    pub fn listed(&self) -> Vec<Listed> {
        self.media
            .known()
            .values()
            // A whole disk that holds a partition table is no volume to
            // show: its partitions are.
            .filter(|known| known.volume.signature.is_some())
            .map(|known| {
                let volume = &known.volume;
                let (state, said) = match (&known.mounted, decision::mountable(volume)) {
                    (Some(mount), _) => ("mounted", mount.place.clone()),
                    (None, Ok(_)) => ("unmounted", String::new()),
                    (None, Err(refusal)) => ("not-mounted", refusal.to_string()),
                };
                Listed {
                    name: volume.name.clone(),
                    disk: volume.disk.clone(),
                    label: volume.label.clone().unwrap_or_default(),
                    signature: volume.signature.clone().unwrap_or_default(),
                    state,
                    said,
                }
            })
            .collect()
    }
}

/// The marks kept below `place`: each file named by a USB port; a name
/// that is no port's passed over, and a directory not there yet none.
fn kept_marks(place: &Path) -> BTreeSet<Port> {
    let Ok(entries) = std::fs::read_dir(place) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter_map(|entry| Port::named(&entry.file_name().to_string_lossy()))
        .collect()
}

/// The journal of acts below `place`: each medium it names, with the act
/// its file says -- one of [`decision::ACTS`], or `an act` for any other
/// word or a file that cannot be read, which holds the medium all the same.
fn journal_of_acts(place: &Path) -> BTreeMap<String, String> {
    let Ok(entries) = std::fs::read_dir(place) else {
        return BTreeMap::new();
    };
    entries
        .flatten()
        .map(|entry| {
            let said = std::fs::read(entry.path()).unwrap_or_default();
            let act = decision::ACTS
                .iter()
                .find(|act| said.trim_ascii() == act.as_bytes())
                .map_or("an act", |act| act);
            (
                entry.file_name().to_string_lossy().into_owned(),
                act.to_owned(),
            )
        })
        .collect()
}

/// Whether one of `watched` had something to read before `timeout` passed
/// -- it never passes, for `None` --, waited for by one dispatch of an
/// event loop of the wait's own (decision 0149). Each descriptor is
/// watched by a copy, so that what holds it -- udev's socket, logind's and
/// the bus's connections, each made again once lost, a connection to the
/// mounter -- stays where it is.
///
/// # Errors
///
/// Where a descriptor cannot be copied, or the loop cannot be made or
/// waited on.
pub(crate) fn waited(
    watched: &[BorrowedFd<'_>],
    timeout: Option<Duration>,
) -> Result<bool, atomos_event_loop::Error> {
    let mut event_loop = EventLoop::<bool>::new()?;
    let handle = event_loop.handle();
    for descriptor in watched {
        let copy = descriptor
            .try_clone_to_owned()
            .map_err(Box::from)
            .map_err(atomos_event_loop::Error::Source)?;
        handle.insert_source(Generic::<OwnedFd, Infallible>::new(copy), ready)?;
    }
    let mut came = false;
    event_loop.dispatch(timeout, &mut came)?;
    Ok(came)
}

/// A descriptor waited for had something to read: [`waited`]'s, or the
/// mounter client's connection.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a source's callback answers what the loop asks of every source"
)]
pub(crate) fn ready(_: Readiness, came: &mut bool) -> Result<PostAction, Infallible> {
    *came = true;
    Ok(PostAction::Continue)
}
