// SPDX-License-Identifier: Apache-2.0

//! What the media service decides, apart from the machine it decides on: a
//! round compares the volumes found now with those it knew, and says what
//! to mount and what to unmount; a person's request is judged by the same
//! state.
//!
//! - **A volume that comes while its person is present** -- udev's record
//!   of it written while the seat's active session is a person's,
//!   unlocked -- is mounted for that person, where its file system is one
//!   of the owner's list that the service mounts by itself
//!   ([`atomos_media_interface::Mounted::ByItself`]; D-20261223-0640-5,
//!   D-20261223-0624, the coordinator's R31-11).
//! - **A volume that came while nobody was present, or was there when the
//!   service started**, is listed and never mounted by itself, until
//!   decision 0310's known devices and its question after the unlock exist
//!   (attack-r13, item 2): the person mounts it in Files.
//! - **What came while nobody was present is remembered by its USB port**
//!   ([`Port`], attack-r27-1): the port a device came to while nobody was
//!   present is marked, and every port below it -- a hub's on it --
//!   with it; a volume that comes to a marked port, or whose medium
//!   changes there, is listed and never mounted by itself, whatever device
//!   comes there next, however often the kernel names it anew and across
//!   a restart of the service (its runtime directory keeps the marks until
//!   the machine stops). The person's own mount of a volume there takes
//!   the marks that cover its port away; a machine's start takes them all
//!   away. A port nothing came to while nobody was present is no port of
//!   these: a medium put in there while its person is present is mounted.
//! - **A medium in an act** -- formatted, repaired, resized, moved,
//!   restored or erased -- or whose act was interrupted, as the media
//!   service's journal of acts names it, is never mounted, by itself or on
//!   request (acts-r9, item 2).
//! - **A volume whose file system is not on the list** is listed with its
//!   type and never mounted, by itself or on request (attack-r13, item 1).
//! - **A volume taken away while mounted** is unmounted at once, detached
//!   from the tree; **a session that ended** -- its person logged out --
//!   has every volume mounted in it unmounted: a session, not a name,
//!   since the desktop logs its person in again at once, and their logins
//!   over SSH are sessions too, none at the seat.
//! - **A request** -- mount, unmount, eject -- is granted only to the
//!   person present at the seat, judged by atomos-peer's admission of the
//!   caller ([`Media::judged`]), and an unmount or an eject only of what is
//!   theirs.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;

use atomos_error::said;
use atomos_media_interface::{FileSystem, Mounted};
use atomos_peer::{Roots, Rule};

use super::volumes::{Port, Volume};
use crate::presence::{Person, Present};

/// Who may ask the media service anything: a person with a session in
/// front of the machine -- in the foreground of a seat, opened at it --,
/// judged by the kernel's word on the caller and logind's records, never
/// by a number the caller says (decision 0216; coretech-r86 E-1).
pub const MAY_ASK: [Rule<'static>; 1] = [Rule::ActiveLocalUser];

/// The acts on a medium that hold it from being mounted while they run,
/// and after they were interrupted, as the media service's journal of
/// acts names them (acts-r9, item 2).
pub const ACTS: [&str; 6] = ["format", "repair", "resize", "move", "restore", "erase"];

/// How a volume came to the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Came {
    /// It was there when the service started.
    AtStart,
    /// It came while nobody was present.
    WhileAbsent,
    /// It came while a person was present.
    WhilePresent,
}

/// A volume mounted for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Where.
    pub place: String,
    /// For whom: the person's name.
    pub person: String,
    /// The object path of the session it was mounted in, at whose end it
    /// is unmounted; none for a mount the service found at its start,
    /// until its person is next present, whose session it is then taken
    /// for.
    pub session: Option<String>,
}

/// What the service knows of a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The volume as last found.
    pub volume: Volume,
    /// How it came.
    pub came: Came,
    /// Where it is mounted, and for whom; none while it is not.
    pub mounted: Option<Mount>,
}

/// What a round asks to be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// The volume mounted for the person present.
    Mount {
        /// The volume.
        volume: Box<Volume>,
        /// Its file system, from the owner's list.
        file_system: &'static FileSystem,
        /// The person.
        person: Person,
        /// The session they are present in.
        session: String,
    },
    /// The mount at `place` taken down: detached where its volume is gone.
    Unmount {
        /// The volume's name.
        name: String,
        /// Where it is mounted.
        place: String,
        /// Whether its volume is gone: then it is detached from the tree
        /// at once, whatever still holds it open.
        gone: bool,
    },
}

/// Why a person's request is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The caller is not the person present at the seat.
    #[error("only the person present at the seat, unlocked, may ask this")]
    NotPresent,
    /// The caller is no person in front of the machine, as admission
    /// judged it.
    #[error("only the person present at the seat, unlocked, may ask this: {why}")]
    Unadmitted {
        /// Why admission refused it.
        why: String,
    },
    /// The volume's medium is in an act, or its act was interrupted.
    #[error(
        "{name} is not mounted: its medium is in an act ({act}), or one was interrupted, and is \
         mounted again only once the act ended whole"
    )]
    Held {
        /// The volume.
        name: String,
        /// The act, as the journal of acts names it.
        act: String,
    },
    /// No such volume or drive is known.
    #[error("there is no medium {0:?} of a person's")]
    Unknown(String),
    /// The volume's file system is not on the owner's list.
    #[error("{name} holds {kind}, which atomos does not mount")]
    NotMounted {
        /// The volume.
        name: String,
        /// Its file system, as libblkid names it, or what holds no file
        /// system.
        kind: String,
    },
    /// The volume is mounted already.
    #[error("{0} is mounted already")]
    Mounted(String),
    /// The volume is not mounted.
    #[error("{0} is not mounted")]
    Unmounted(String),
    /// The volume is mounted for another person.
    #[error("{0} is mounted for another person")]
    Another(String),
}

/// What the service decides by: every volume it knows, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Media {
    known: BTreeMap<String, Known>,
    started: bool,
    /// The session present, and since when -- in microseconds of
    /// `CLOCK_MONOTONIC` -- as the rounds saw it begin.
    present_since: Option<(String, u64)>,
    /// The mounts of volumes taken out whose detach failed, by place, each
    /// with its volume's name: asked again every round until it succeeds.
    left: BTreeMap<String, String>,
    /// The USB ports something came to while nobody was present: each and
    /// every port below it marked.
    marks: BTreeSet<Port>,
    /// The USB devices of the round before, by port.
    ports: BTreeSet<Port>,
    /// The USB devices found for the next round, by port, with when udev
    /// first handled each.
    devices: BTreeMap<Port, Option<u64>>,
    /// The media in an act or whose act was interrupted, by the name the
    /// journal of acts gives them -- a drive's serial or its disk's
    /// kernel name --, each with its act.
    acts: BTreeMap<String, String>,
}

impl Media {
    /// The volumes known, by name.
    #[must_use]
    pub const fn known(&self) -> &BTreeMap<String, Known> {
        &self.known
    }

    /// The USB ports marked: something came to each while nobody was
    /// present.
    #[must_use]
    pub const fn marks(&self) -> &BTreeSet<Port> {
        &self.marks
    }

    /// The marks `marks` taken up again, as a restart of the service finds
    /// them kept: added to those it holds.
    pub fn remember(&mut self, marks: impl IntoIterator<Item = Port>) {
        self.marks.extend(marks);
    }

    /// The USB devices the next round judges, by port, each with when udev
    /// first handled it.
    pub fn plugged(&mut self, devices: BTreeMap<Port, Option<u64>>) {
        self.devices = devices;
    }

    /// The media the journal of acts names, each with its act: in an act,
    /// or one was interrupted.
    pub fn in_acts(&mut self, acts: BTreeMap<String, String>) {
        self.acts = acts;
    }

    /// The act that holds `volume`'s medium, where one does: the journal
    /// names its drive's serial or its disk.
    fn held(&self, volume: &Volume) -> Option<&str> {
        volume
            .serial
            .iter()
            .chain(std::iter::once(&volume.disk))
            .find_map(|name| self.acts.get(name))
            .map(String::as_str)
    }

    /// Whether `port` is marked: at or below a port something came to
    /// while nobody was present.
    fn covered(&self, port: &Port) -> bool {
        self.marks.iter().any(|mark| port.at_or_below(mark))
    }

    /// The person's own mount of the volume `name` taken as their word on
    /// its port: every mark at or below that port taken away. A mark above
    /// it -- a hub's port that came while nobody was present -- stays for
    /// the hub's other ports: her word on one stick behind a hub is none on
    /// what comes to the hub's next port (the self-review's finding 8).
    /// Whether any was.
    pub fn released(&mut self, name: &str) -> bool {
        let Some(port) = self
            .known
            .get(name)
            .and_then(|known| known.volume.port.clone())
        else {
            return false;
        };
        let before = self.marks.len();
        self.marks.retain(|mark| !mark.at_or_below(&port));
        self.marks.len() != before
    }

    /// When `volume` came -- `own_time` where udev's time of its device is
    /// the medium's own, `present` whether a person is, `since` when their
    /// presence began -- its port marked where it came while nobody was
    /// present: for what came to it then, never for what a mark held
    /// already. A volume there at the service's first round while nobody
    /// is present marks its port too: a machine started anew, locked, with
    /// a device in, is no person's word on what that device shows once it
    /// enumerates again after the unlock (the self-review's finding 3).
    fn came(&mut self, volume: &Volume, own_time: bool, present: bool, since: Option<u64>) -> Came {
        let marked = volume.port.as_ref().is_some_and(|port| self.covered(port));
        let came = match (self.started, present) {
            (false, _) => Came::AtStart,
            (true, false) => Came::WhileAbsent,
            // Its port was marked: whatever comes there, and whatever
            // medium changes there, is no person's word.
            (true, true) if marked => Came::WhileAbsent,
            // udev handled it before the presence began -- a medium
            // changed too, its device gone and come again where no round
            // saw it while nobody was present: the device's own time
            // decides, not the round's.
            (true, true)
                if own_time
                    && volume
                        .first_handled
                        .zip(since)
                        .is_some_and(|(first_handled, since)| first_handled < since) =>
            {
                Came::WhileAbsent
            }
            // New now, or the device itself was there before and kept its
            // time: its medium changed now, while the person is present.
            (true, true) => Came::WhilePresent,
        };
        let absent = came == Came::WhileAbsent || (came == Came::AtStart && !present);
        if absent
            && !marked
            && let Some(port) = &volume.port
        {
            self.marks.insert(port.clone());
        }
        came
    }

    /// A round at `at` -- microseconds of `CLOCK_MONOTONIC` -- on the
    /// volumes found `now`, `present` the person at the seat (none where
    /// nobody is), `sessions` the sessions logind holds -- unknown where
    /// logind cannot be asked, and then no session counts as ended: what
    /// to do. The first round only learns what is there. A volume udev
    /// first handled before the person's presence began came while they
    /// were absent, however late the round that finds it. The acts are
    /// told back as they succeed ([`Media::mounted`], [`Media::unmounted`]).
    pub fn round(
        &mut self,
        now: &BTreeMap<String, Volume>,
        present: Option<&Present>,
        sessions: Option<&BTreeSet<String>>,
        at: u64,
    ) -> Vec<Act> {
        let mut acts: Vec<Act> = self
            .left
            .iter()
            .map(|(place, name)| Act::Unmount {
                name: name.clone(),
                place: place.clone(),
                gone: true,
            })
            .collect();
        self.present_since = match (present, self.present_since.take()) {
            (Some(present), Some((session, since))) if session == present.session => {
                Some((session, since))
            }
            (Some(present), _) => Some((present.session.clone(), at)),
            (None, _) => None,
        };
        let since = self.present_since.as_ref().map(|(_, since)| *since);
        self.marked(present.is_some(), since);
        let gone: Vec<String> = self
            .known
            .keys()
            .filter(|name| !now.contains_key(*name))
            .cloned()
            .collect();
        for name in gone {
            if let Some(Known {
                mounted: Some(mount),
                ..
            }) = self.known.remove(&name)
            {
                self.left.insert(mount.place.clone(), name.clone());
                acts.push(Act::Unmount {
                    name,
                    place: mount.place,
                    gone: true,
                });
            }
        }
        for (name, volume) in now {
            let mut own_time = true;
            if let Some(known) = self.known.get_mut(name) {
                if known.volume.number == volume.number
                    && known.volume.signature == volume.signature
                    && known.volume.uuid == volume.uuid
                {
                    known.volume = volume.clone();
                    continue;
                }
                // Another medium under the same name: a card put into its
                // reader, or changed for another, since the round before --
                // the old one's mount detached, the new one come now.
                if let Some(mount) = known.mounted.take() {
                    self.left.insert(mount.place.clone(), name.clone());
                    acts.push(Act::Unmount {
                        name: name.clone(),
                        place: mount.place,
                        gone: true,
                    });
                }
                // udev keeps a device's first time across a change of its
                // medium -- a reader's whole disk, an optical drive -- so the
                // time is the medium's own only where the device came anew, a
                // card swapped by its device's going and coming.
                own_time = known.volume.first_handled != volume.first_handled;
            }
            let came = self.came(volume, own_time, present.is_some(), since);
            if let (Came::WhilePresent, Some(present)) = (came, present)
                && self.held(volume).is_none()
                && let Some(file_system) = mountable(volume)
                    .ok()
                    .filter(|file_system| file_system.mounted == Mounted::ByItself)
            {
                acts.push(Act::Mount {
                    volume: Box::new(volume.clone()),
                    file_system,
                    person: present.person.clone(),
                    session: present.session.clone(),
                });
            }
            self.known.insert(
                name.clone(),
                Known {
                    volume: volume.clone(),
                    came,
                    mounted: None,
                },
            );
        }
        self.ended(present, sessions, &mut acts);
        self.started = true;
        acts
    }

    /// The USB devices [`Media::plugged`] judged: the port of each that
    /// came since the round before while nobody was present -- `present`
    /// none, or udev handled it before `since`, the presence's beginning --
    /// marked. The first round only learns what is there.
    fn marked(&mut self, present: bool, since: Option<u64>) {
        let devices = std::mem::take(&mut self.devices);
        if self.started {
            for (port, first_handled) in &devices {
                let absent = !present
                    || first_handled
                        .zip(since)
                        .is_some_and(|(first_handled, since)| first_handled < since);
                if absent && !self.ports.contains(port) {
                    self.marks.insert(port.clone());
                }
            }
        }
        self.ports = devices.into_keys().collect();
    }

    /// The unmounts of what was mounted in a session that ended, pushed on
    /// `acts`, `sessions` the sessions logind holds (unknown: none ended);
    /// a mount found at the start taken first for the session of its
    /// person `present`.
    fn ended(
        &mut self,
        present: Option<&Present>,
        sessions: Option<&BTreeSet<String>>,
        acts: &mut Vec<Act>,
    ) {
        if let Some(present) = present {
            for mount in self
                .known
                .values_mut()
                .filter_map(|known| known.mounted.as_mut())
            {
                if mount.session.is_none() && mount.person == present.person.name {
                    mount.session = Some(present.session.clone());
                }
            }
        }
        for (name, known) in &self.known {
            if let (Some(mount), Some(sessions)) = (&known.mounted, sessions)
                && mount
                    .session
                    .as_ref()
                    .is_some_and(|session| !sessions.contains(session))
            {
                acts.push(Act::Unmount {
                    name: name.clone(),
                    place: mount.place.clone(),
                    gone: false,
                });
            }
        }
    }

    /// The volume `name` mounted at `place` for `person`, in `session`
    /// (none where the service found it mounted at its start).
    pub fn mounted(&mut self, name: &str, place: &str, person: &str, session: Option<&str>) {
        if let Some(known) = self.known.get_mut(name) {
            known.mounted = Some(Mount {
                place: place.to_owned(),
                person: person.to_owned(),
                session: session.map(str::to_owned),
            });
        }
    }

    /// The volume `name` no longer mounted at `place`.
    pub fn unmounted(&mut self, name: &str, place: &str) {
        self.left.remove(place);
        if let Some(known) = self.known.get_mut(name)
            && known
                .mounted
                .as_ref()
                .is_some_and(|mount| mount.place == place)
        {
            known.mounted = None;
        }
    }

    /// Whether the caller -- the process `caller` names, a pidfd, running
    /// as `uid`, as the bus says them -- may ask, the files under `roots`
    /// read: the person `present` at the seat, for whom it is then asked.
    /// Admission judges the caller a person in front of the machine
    /// ([`MAY_ASK`]); the seat's presence says which person is this seat's,
    /// and that the seat is unlocked, which logind's records do not say --
    /// a caller admitted is served only where it is that person.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotPresent`] where nobody is present, or the caller is
    /// admitted and is not the person present here;
    /// [`Refusal::Unadmitted`] for a caller admission refuses -- another
    /// account at no seat, root, a login from afar --, or whose files do
    /// not read.
    pub fn judged<'p>(
        caller: &impl AsFd,
        uid: u32,
        roots: &Roots,
        present: Option<&'p Present>,
    ) -> Result<&'p Present, Refusal> {
        let present = present.ok_or(Refusal::NotPresent)?;
        atomos_peer::admitted_pidfd(caller, uid, roots, &MAY_ASK).map_err(|refusal| {
            Refusal::Unadmitted {
                why: said(&refusal),
            }
        })?;
        Some(present)
            .filter(|present| present.person.uid == uid)
            .ok_or(Refusal::NotPresent)
    }

    /// The person's request to mount the volume `name`: what to mount it
    /// as.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unknown`], [`Refusal::Mounted`], [`Refusal::Held`] for a
    /// medium in an act or whose act was interrupted, and
    /// [`Refusal::NotMounted`] for a file system not on the list.
    pub fn to_mount(&self, name: &str) -> Result<(&Volume, &'static FileSystem), Refusal> {
        let known = self
            .known
            .get(name)
            .ok_or_else(|| Refusal::Unknown(name.to_owned()))?;
        if known.mounted.is_some() {
            return Err(Refusal::Mounted(name.to_owned()));
        }
        if let Some(act) = self.held(&known.volume) {
            return Err(Refusal::Held {
                name: name.to_owned(),
                act: act.to_owned(),
            });
        }
        Ok((&known.volume, mountable(&known.volume)?))
    }

    /// The person `person`'s request to unmount the volume `name`: where
    /// it is mounted.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unknown`], [`Refusal::Unmounted`], and
    /// [`Refusal::Another`] for a mount of another person's.
    pub fn to_unmount(&self, name: &str, person: &Person) -> Result<String, Refusal> {
        let known = self
            .known
            .get(name)
            .ok_or_else(|| Refusal::Unknown(name.to_owned()))?;
        let mount = known
            .mounted
            .as_ref()
            .ok_or_else(|| Refusal::Unmounted(name.to_owned()))?;
        if mount.person != person.name {
            return Err(Refusal::Another(name.to_owned()));
        }
        Ok(mount.place.clone())
    }

    /// The person `person`'s request to eject the drive whose disk is
    /// `disk`: each of its volumes mounted, by name and place, to unmount
    /// first.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unknown`] for a disk of no volume known, and
    /// [`Refusal::Another`] where a volume of it is mounted for another
    /// person.
    pub fn to_eject(&self, disk: &str, person: &Person) -> Result<Vec<(String, String)>, Refusal> {
        let mut volumes = self
            .known
            .iter()
            .filter(|(_, known)| known.volume.disk == disk)
            .peekable();
        if volumes.peek().is_none() {
            return Err(Refusal::Unknown(disk.to_owned()));
        }
        volumes
            .filter_map(|(name, known)| known.mounted.as_ref().map(|mount| (name, mount)))
            .map(|(name, mount)| {
                if mount.person == person.name {
                    Ok((name.clone(), mount.place.clone()))
                } else {
                    Err(Refusal::Another(name.clone()))
                }
            })
            .collect()
    }
}

/// The file system `volume` is mounted as, from the owner's list.
///
/// # Errors
///
/// [`Refusal::NotMounted`] where its file system is not on it, or it holds
/// none.
pub fn mountable(volume: &Volume) -> Result<&'static FileSystem, Refusal> {
    let signature = volume.signature.as_deref();
    signature
        .and_then(atomos_media_interface::of)
        .ok_or_else(|| Refusal::NotMounted {
            name: volume.name.clone(),
            kind: signature.map_or_else(|| "no file system".to_owned(), str::to_owned),
        })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{ACTS, Act, Came, Media, Refusal, mountable};
    use crate::media::volumes::{Port, Volume};
    use crate::presence::{Person, Present};

    fn volume(name: &str, signature: Option<&str>) -> Volume {
        Volume {
            name: name.to_owned(),
            disk: name.trim_end_matches(char::is_numeric).to_owned(),
            number: (8, u32::from(name.as_bytes()[2])),
            signature: signature.map(str::to_owned),
            label: None,
            uuid: None,
            first_handled: None,
            port: None,
            serial: None,
        }
    }

    /// The port the kernel names `name`.
    fn port(name: &str) -> Port {
        Port::named(name).unwrap_or_else(|| panic!("{name} is a port"))
    }

    /// A stick's volume `name` of FAT, on the USB port `at`, its medium
    /// `uuid`.
    fn on_port(name: &str, at: &str, uuid: &str) -> Volume {
        Volume {
            port: Some(port(at)),
            uuid: Some(uuid.to_owned()),
            ..volume(name, Some("vfat"))
        }
    }

    /// The person `name`, present in their session ([`session`]).
    fn person(uid: u32, name: &str) -> Present {
        Present {
            person: Person {
                uid,
                gid: uid,
                name: name.to_owned(),
            },
            session: session(name),
        }
    }

    /// The object path of `name`'s session at the seat.
    fn session(name: &str) -> String {
        format!("/org/freedesktop/login1/session/{name}")
    }

    fn found(volumes: &[Volume]) -> BTreeMap<String, Volume> {
        volumes
            .iter()
            .map(|volume| (volume.name.clone(), volume.clone()))
            .collect()
    }

    /// The sessions logind holds: those of the people `names`.
    fn logged_in(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| session(name)).collect()
    }

    /// The acts a round asks, the mounts it asks for told back as done.
    fn done(media: &mut Media, acts: &[Act]) -> Vec<String> {
        acts.iter()
            .map(|act| match act {
                Act::Mount {
                    volume,
                    person,
                    file_system,
                    session,
                } => {
                    let place = format!("/run/media/{}/{}", person.name, volume.name);
                    media.mounted(&volume.name, &place, &person.name, Some(session));
                    format!("mount {} as {}", volume.name, file_system.kernel)
                }
                Act::Unmount { name, place, gone } => {
                    media.unmounted(name, place);
                    format!("unmount {name}{}", if *gone { " gone" } else { "" })
                }
            })
            .collect()
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: state-transition. Oracle: specification.
    /// A stick's life: plugged in while its person is present, mounted;
    /// unmounted on request, mounted again on request; taken away while
    /// mounted, detached; plugged in again and its person logs out,
    /// unmounted (D-20261223-0640-5; the coordinator's R31-11: "a stick or
    /// card plugged in while someone is present is mounted for that
    /// person ... unmounted and synced on request, at logout and on
    /// removal").
    #[test]
    fn a_stick_plugged_in_while_present_is_mounted_and_unmounted_at_removal_and_logout() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let mut media = Media::default();
        assert_eq!(media.round(&found(&[]), Some(&anna), Some(&people), 0), []);
        let stick = volume("sdb1", Some("vfat"));
        let acts = media.round(
            &found(std::slice::from_ref(&stick)),
            Some(&anna),
            Some(&people),
            0,
        );
        assert_eq!(done(&mut media, &acts), ["mount sdb1 as vfat"]);
        assert_eq!(media.known()["sdb1"].came, Came::WhilePresent);
        assert_eq!(
            media.to_unmount("sdb1", &anna.person),
            Ok("/run/media/anna/sdb1".to_owned())
        );
        media.unmounted("sdb1", "/run/media/anna/sdb1");
        assert_eq!(
            media.to_unmount("sdb1", &anna.person),
            Err(Refusal::Unmounted("sdb1".to_owned()))
        );
        let (volume, file_system) = media.to_mount("sdb1").expect("mountable");
        assert_eq!((volume.name.as_str(), file_system.kernel), ("sdb1", "vfat"));
        media.mounted("sdb1", "/run/media/anna/FOTOS", "anna", Some(&anna.session));
        assert_eq!(
            media.to_mount("sdb1"),
            Err(Refusal::Mounted("sdb1".to_owned()))
        );
        let acts = media.round(&found(&[]), Some(&anna), Some(&people), 0);
        assert_eq!(done(&mut media, &acts), ["unmount sdb1 gone"]);
        assert!(media.known().is_empty());
        let acts = media.round(
            &found(std::slice::from_ref(&stick)),
            Some(&anna),
            Some(&people),
            0,
        );
        assert_eq!(done(&mut media, &acts), ["mount sdb1 as vfat"]);
        let acts = media.round(&found(&[stick]), None, Some(&logged_in(&[])), 0);
        assert_eq!(done(&mut media, &acts), ["unmount sdb1"], "logged out");
        assert!(media.known()["sdb1"].mounted.is_none());
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: state-transition. Oracle: specification.
    /// A mount ends with the session it was made in, not with its person's
    /// name: anna logs out of the seat's session and the desktop logs her
    /// in again at once, a login of hers over SSH still open -- unmounted
    /// all the same. A mount the service found at its start belongs to no
    /// session until its person is next present, and then to the session
    /// they are present in, at whose end it is unmounted; while logind
    /// cannot be asked, no session counts as ended.
    #[test]
    fn a_mount_ends_with_the_session_it_was_made_in() {
        let anna = person(1000, "anna");
        let again = Present {
            session: session("anna-again"),
            ..anna.clone()
        };
        let mut media = Media::default();
        media.round(&found(&[]), Some(&anna), Some(&logged_in(&["anna"])), 0);
        let stick = volume("sdb1", Some("vfat"));
        let acts = media.round(
            &found(std::slice::from_ref(&stick)),
            Some(&anna),
            Some(&logged_in(&["anna", "anna-ssh"])),
            0,
        );
        assert_eq!(done(&mut media, &acts), ["mount sdb1 as vfat"]);
        let acts = media.round(&found(std::slice::from_ref(&stick)), Some(&again), None, 0);
        assert_eq!(
            done(&mut media, &acts),
            Vec::<String>::new(),
            "logind unknown"
        );
        let acts = media.round(
            &found(std::slice::from_ref(&stick)),
            Some(&again),
            Some(&logged_in(&["anna-again", "anna-ssh"])),
            0,
        );
        assert_eq!(
            done(&mut media, &acts),
            ["unmount sdb1"],
            "her session ended"
        );

        let mut media = Media::default();
        media.round(&found(std::slice::from_ref(&stick)), None, None, 0);
        media.mounted("sdb1", "/run/media/anna/sdb1", "anna", None);
        let acts = media.round(
            &found(std::slice::from_ref(&stick)),
            None,
            Some(&logged_in(&[])),
            0,
        );
        assert_eq!(
            done(&mut media, &acts),
            Vec::<String>::new(),
            "no session yet"
        );
        let acts = media.round(
            &found(std::slice::from_ref(&stick)),
            Some(&again),
            Some(&logged_in(&["anna-again"])),
            0,
        );
        assert_eq!(
            done(&mut media, &acts),
            Vec::<String>::new(),
            "taken for hers"
        );
        assert_eq!(
            media.known()["sdb1"]
                .mounted
                .as_ref()
                .and_then(|mount| mount.session.as_deref()),
            Some(again.session.as_str())
        );
        let acts = media.round(&found(&[stick]), None, Some(&logged_in(&[])), 0);
        assert_eq!(
            done(&mut media, &acts),
            ["unmount sdb1"],
            "that session ended"
        );
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// attack-r13's item 2, as it limits decision 0310's rule 3: plugged in
    /// while nobody is present, then a person present -- not mounted by
    /// itself; present when the service starts -- not mounted by itself;
    /// either mounted on the person's request.
    #[test]
    fn a_stick_that_came_while_nobody_was_present_or_before_the_start_is_not_mounted_by_itself() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let left_in = volume("sdc1", Some("exfat"));
        let mut media = Media::default();
        assert!(
            media
                .round(
                    &found(std::slice::from_ref(&left_in)),
                    Some(&anna),
                    Some(&people),
                    0
                )
                .is_empty(),
            "there at the start"
        );
        assert_eq!(media.known()["sdc1"].came, Came::AtStart);
        let at_the_lock = volume("sdb1", Some("vfat"));
        let both = found(&[left_in, at_the_lock]);
        assert!(
            media.round(&both, None, Some(&people), 0).is_empty(),
            "came while absent"
        );
        assert_eq!(media.known()["sdb1"].came, Came::WhileAbsent);
        assert!(
            media.round(&both, Some(&anna), Some(&people), 0).is_empty(),
            "then present"
        );
        assert!(media.to_mount("sdb1").is_ok());
        assert!(media.to_mount("sdc1").is_ok());
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: partition. Oracle: specification.
    /// Q-636 as amended (D-20261223-0532-2, D-20261227-1338-2): each
    /// signature of the owner's list plugged in while present is mounted
    /// by itself as its kernel's type, UDF alone waiting for the person's
    /// act; every other signature, and a volume with none, is listed and
    /// never mounted -- the breaker: a stranger's JFS superblock is never
    /// handed to the kernel as `jfs`.
    #[test]
    fn only_the_owner_s_file_systems_are_mounted_each_as_its_kernel_s_type() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let cases = [
            ("vfat", Some("vfat")),
            ("exfat", Some("exfat")),
            ("ext2", Some("ext4")),
            ("ext3", Some("ext4")),
            ("ext4", Some("ext4")),
            ("btrfs", Some("btrfs")),
            ("xfs", Some("xfs")),
            ("ntfs", Some("ntfs3")),
            ("iso9660", Some("iso9660")),
            ("udf", None),
            ("jfs", None),
            ("reiserfs", None),
            ("f2fs", None),
            ("ocfs2", None),
            ("hfsplus", None),
            ("crypto_LUKS", None),
            ("zfs_member", None),
        ];
        for (signature, kernel) in cases {
            let mut media = Media::default();
            media.round(&found(&[]), Some(&anna), Some(&people), 0);
            let stick = volume("sdb1", Some(signature));
            let acts = media.round(&found(&[stick]), Some(&anna), Some(&people), 0);
            let acts = acts.as_slice();
            match kernel {
                Some(kernel) => assert!(
                    matches!(acts, [Act::Mount { file_system: f, .. }] if f.kernel == kernel),
                    "{signature}: {acts:?}"
                ),
                None => assert!(acts.is_empty(), "{signature}: {acts:?}"),
            }
        }
        let media = {
            let mut media = Media::default();
            media.round(&found(&[]), Some(&anna), Some(&people), 0);
            media.round(
                &found(&[
                    volume("sdb1", Some("udf")),
                    volume("sdc1", Some("jfs")),
                    volume("sdd", None),
                ]),
                Some(&anna),
                Some(&people),
                0,
            );
            media
        };
        assert_eq!(
            media
                .to_mount("sdb1")
                .map(|(_, file_system)| file_system.kernel),
            Ok("udf"),
            "UDF by the person's act"
        );
        assert_eq!(
            media.to_mount("sdc1").err(),
            Some(Refusal::NotMounted {
                name: "sdc1".to_owned(),
                kind: "jfs".to_owned()
            })
        );
        assert_eq!(
            mountable(&volume("sdd", None)).map(|file_system| file_system.kernel),
            Err(Refusal::NotMounted {
                name: "sdd".to_owned(),
                kind: "no file system".to_owned()
            })
        );
        assert_eq!(
            Refusal::NotMounted {
                name: "sdc1".to_owned(),
                kind: "jfs".to_owned()
            }
            .to_string(),
            "sdc1 holds jfs, which atomos does not mount"
        );
    }

    /// Verifies: REQ-PERIPHERAL-138. Technique: decision-table. Oracle: specification.
    /// Who may ask, judged through atomos-peer's admission of the caller
    /// (coretech-r86 E-1; decision 0216): the person present, whose
    /// session logind's records put in front of the seat, is served;
    /// another user with no session in front, root, and anybody where
    /// nobody is present -- the seat locked, though logind's records still
    /// put her session in front -- are refused; so is another person in
    /// front of another seat, who is not this seat's. An unmount and an
    /// eject only of what is the asker's own; a medium unknown refused
    /// (the brief's breaker: a mount for a person not at the active seat
    /// refused).
    #[test]
    fn only_the_person_present_may_ask_and_only_for_what_is_theirs() {
        let anna = person(1000, "anna");
        let ben = person(1001, "ben");
        let files = tempfile::tempdir().expect("a directory");
        let written = atomos_testkit::peers::written(files.path(), (1000, 1), &[], None);
        let in_front =
            "CLASS=user\nSERVICE=atomos-desktop\nLEADER=7\nSTATE=active\nSEAT=seat0\nREMOTE=0\n";
        atomos_testkit::peers::session(&written, "c1", 1000, in_front, &[1]);
        let roots = atomos_peer::Roots {
            groups: written.groups.clone(),
            users: written.users.clone(),
            sessions: written.sessions.clone(),
        };
        let caller = atomos_syscall::process::pidfd_open(
            atomos_syscall::process::getpid().expect("ours"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("a pidfd");
        assert_eq!(Media::judged(&caller, 1000, &roots, Some(&anna)), Ok(&anna));
        for (uid, who) in [(1001, "another user"), (0, "root")] {
            assert!(
                matches!(
                    Media::judged(&caller, uid, &roots, Some(&anna)),
                    Err(Refusal::Unadmitted { .. })
                ),
                "{who}"
            );
        }
        assert_eq!(
            Media::judged(&caller, 1000, &roots, None),
            Err(Refusal::NotPresent),
            "nobody present"
        );
        let elsewhere = in_front.replace("seat0", "seat1");
        atomos_testkit::peers::session(&written, "c2", 1001, &elsewhere, &[2]);
        assert_eq!(
            Media::judged(&caller, 1001, &roots, Some(&anna)),
            Err(Refusal::NotPresent),
            "in front of another seat"
        );
        let people = logged_in(&["anna", "ben"]);
        let mut media = Media::default();
        media.round(&found(&[]), Some(&anna), Some(&people), 0);
        let acts = media.round(
            &found(&[volume("sdb1", Some("vfat")), volume("sdb2", Some("ext4"))]),
            Some(&anna),
            Some(&people),
            0,
        );
        done(&mut media, &acts);
        assert_eq!(
            media.to_unmount("sdb1", &ben.person),
            Err(Refusal::Another("sdb1".to_owned()))
        );
        assert_eq!(
            media.to_eject("sdb", &ben.person),
            Err(Refusal::Another("sdb1".to_owned()))
        );
        assert_eq!(
            media.to_eject("sdb", &anna.person),
            Ok(vec![
                ("sdb1".to_owned(), "/run/media/anna/sdb1".to_owned()),
                ("sdb2".to_owned(), "/run/media/anna/sdb2".to_owned()),
            ])
        );
        assert_eq!(
            media.to_eject("sdz", &anna.person),
            Err(Refusal::Unknown("sdz".to_owned()))
        );
        assert_eq!(
            media.to_unmount("sdz1", &anna.person),
            Err(Refusal::Unknown("sdz1".to_owned()))
        );
        assert_eq!(
            media.to_mount("sdz1").map(|_| ()),
            Err(Refusal::Unknown("sdz1".to_owned()))
        );
        media.mounted("sdz1", "/nowhere", "anna", None);
        media.unmounted("sdz1", "/nowhere");
        assert!(!media.known().contains_key("sdz1"), "nothing unknown kept");
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// Verifies: REQ-PERIPHERAL-138. Technique: state-transition. Oracle: specification.
    /// Another medium under the same name -- a card put into a reader that
    /// was there, then changed for another while mounted -- has come now:
    /// mounted while its person is present, the old card's mount detached
    /// first and, where the detach fails, asked again every round until it
    /// is told done; a card put in while nobody is present is not mounted
    /// by itself.
    #[test]
    fn another_medium_under_the_same_name_has_come_now() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let mut media = Media::default();
        let empty = volume("sdb", None);
        media.round(
            &found(std::slice::from_ref(&empty)),
            Some(&anna),
            Some(&people),
            0,
        );
        let card = Volume {
            signature: Some("vfat".to_owned()),
            uuid: Some("1A2B-3C4D".to_owned()),
            ..empty.clone()
        };
        let acts = media.round(
            &found(std::slice::from_ref(&card)),
            Some(&anna),
            Some(&people),
            1,
        );
        assert_eq!(done(&mut media, &acts), ["mount sdb as vfat"]);
        let other = Volume {
            uuid: Some("5E6F-7081".to_owned()),
            ..card.clone()
        };
        let acts = media.round(
            &found(std::slice::from_ref(&other)),
            Some(&anna),
            Some(&people),
            2,
        );
        assert_eq!(
            acts.iter()
                .map(|act| match act {
                    Act::Unmount { place, gone, .. } => format!("unmount {place} {gone}"),
                    Act::Mount { volume, .. } =>
                        format!("mount {}", volume.uuid.as_deref().unwrap_or_default()),
                })
                .collect::<Vec<_>>(),
            ["unmount /run/media/anna/sdb true", "mount 5E6F-7081"],
            "the old card's mount detached, the new one mounted"
        );
        // The detach failed: told nothing, it is asked again.
        let again = media.round(
            &found(std::slice::from_ref(&other)),
            Some(&anna),
            Some(&people),
            3,
        );
        assert!(
            matches!(&again[..], [Act::Unmount { place, gone: true, .. }] if place == "/run/media/anna/sdb"),
            "{again:?}"
        );
        media.unmounted("sdb", "/run/media/anna/sdb");
        assert_eq!(
            media.round(
                &found(std::slice::from_ref(&other)),
                Some(&anna),
                Some(&people),
                4
            ),
            []
        );

        let mut media = Media::default();
        media.round(&found(std::slice::from_ref(&empty)), None, Some(&people), 0);
        assert_eq!(media.round(&found(&[card]), None, Some(&people), 1), []);
        assert_eq!(media.known()["sdb"].came, Came::WhileAbsent);
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// A medium changed in its device while nobody was present came then,
    /// though the first round that sees the change comes after the unlock:
    /// udev's time of its first handling decides, as for a device that came.
    #[test]
    fn a_medium_changed_while_nobody_was_present_came_then_though_no_round_saw_it() {
        // A card in its reader, mounted for anna; the seat locked at 8000
        // and unlocked at 9000 with the same card there; another card put
        // in at 8500, which udev handled then and no round saw before the
        // unlock. The breaker: the change judged by the round alone takes
        // it for a medium changed while she was present and mounts it.
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let card = |uuid: &str, first_handled: u64| Volume {
            uuid: Some(uuid.to_owned()),
            first_handled: Some(first_handled),
            ..volume("mmcblk0p1", Some("vfat"))
        };
        let mut media = Media::default();
        media.round(&found(&[]), Some(&anna), Some(&people), 5_000);
        let hers = card("AAAA-0001", 6_000);
        let acts = media.round(
            &found(std::slice::from_ref(&hers)),
            Some(&anna),
            Some(&people),
            6_500,
        );
        assert_eq!(done(&mut media, &acts), ["mount mmcblk0p1 as vfat"]);
        media.round(
            &found(std::slice::from_ref(&hers)),
            None,
            Some(&people),
            8_000,
        );
        media.round(
            &found(std::slice::from_ref(&hers)),
            Some(&anna),
            Some(&people),
            9_000,
        );
        let swapped = card("BBBB-0002", 8_500);
        let acts = media.round(
            &found(std::slice::from_ref(&swapped)),
            Some(&anna),
            Some(&people),
            9_500,
        );
        assert_eq!(
            done(&mut media, &acts),
            ["unmount mmcblk0p1 gone"],
            "the other card is not mounted by itself"
        );
        assert_eq!(media.known()["mmcblk0p1"].came, Came::WhileAbsent);
        // One changed while she is present mounts by itself.
        let now = card("CCCC-0003", 9_800);
        let acts = media.round(
            &found(std::slice::from_ref(&now)),
            Some(&anna),
            Some(&people),
            10_000,
        );
        assert_eq!(done(&mut media, &acts), ["mount mmcblk0p1 as vfat"]);
        assert_eq!(media.known()["mmcblk0p1"].came, Came::WhilePresent);
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// A medium put into a drive that was there before the presence began
    /// -- a reader's whole disk, an optical drive, whose device udev handled
    /// once and which keeps that time across each change of its medium --
    /// came while its person is present, and mounts by itself.
    #[test]
    fn a_medium_put_into_a_drive_there_before_the_presence_came_while_present() {
        // A reader's whole disk, empty, handled by udev at 2000, before
        // anna's login at 5000; a card put in at 6000, udev's record keeping
        // the reader's time. The breaker: the reader's time taken for the
        // card's, judged come while nobody was present and left unmounted.
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let reader = Volume {
            first_handled: Some(2_000),
            ..volume("sdb", None)
        };
        let card = Volume {
            uuid: Some("AAAA-0001".to_owned()),
            first_handled: Some(2_000),
            ..volume("sdb", Some("vfat"))
        };
        let mut media = Media::default();
        media.round(&found(&[]), None, Some(&people), 1_000);
        media.round(
            &found(std::slice::from_ref(&reader)),
            Some(&anna),
            Some(&people),
            5_000,
        );
        let acts = media.round(
            &found(std::slice::from_ref(&card)),
            Some(&anna),
            Some(&people),
            6_000,
        );
        assert_eq!(done(&mut media, &acts), ["mount sdb as vfat"]);
        assert_eq!(media.known()["sdb"].came, Came::WhilePresent);
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// A stick left in across a restart, which udev handled before the
    /// person's session began, came while they were absent even where the
    /// round that finds it comes after their login -- the device's own
    /// time of its first handling decides, not the round's (attack-r13,
    /// item 2) --; one udev handled after the login came while they were
    /// present; and a lock and unlock begin the presence anew.
    #[test]
    fn a_volume_came_when_udev_first_handled_it() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let stamped = |name: &str, first_handled: u64| Volume {
            first_handled: Some(first_handled),
            ..volume(name, Some("vfat"))
        };
        let mut media = Media::default();
        media.round(&found(&[]), None, Some(&people), 1_000);
        media.round(&found(&[]), Some(&anna), Some(&people), 5_000);
        let late = stamped("sdb1", 2_000);
        assert_eq!(
            media.round(
                &found(std::slice::from_ref(&late)),
                Some(&anna),
                Some(&people),
                6_000
            ),
            []
        );
        assert_eq!(media.known()["sdb1"].came, Came::WhileAbsent);
        let plugged = stamped("sdc1", 7_000);
        let acts = media.round(
            &found(&[late.clone(), plugged.clone()]),
            Some(&anna),
            Some(&people),
            7_500,
        );
        assert_eq!(done(&mut media, &acts), ["mount sdc1 as vfat"]);
        // Locked at 8000, unlocked at 9000: a stick handled meanwhile came
        // while she was absent.
        media.round(
            &found(&[late.clone(), plugged.clone()]),
            None,
            Some(&people),
            8_000,
        );
        media.round(
            &found(&[late.clone(), plugged.clone()]),
            Some(&anna),
            Some(&people),
            9_000,
        );
        let meanwhile = stamped("sdd1", 8_500);
        assert_eq!(
            media.round(
                &found(&[late, plugged, meanwhile]),
                Some(&anna),
                Some(&people),
                9_500
            ),
            []
        );
    }

    /// The mounts a round asked, by volume name.
    fn mounts(acts: &[Act]) -> Vec<String> {
        acts.iter()
            .filter_map(|act| match act {
                Act::Mount { volume, .. } => Some(volume.name.clone()),
                Act::Unmount { .. } => None,
            })
            .collect()
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// attack-r27-1: a stick plugged into USB port 1-4 while the seat is
    /// locked marks the port. After the unlock, whatever comes there is
    /// listed and not mounted by itself: the stick's medium changed in it;
    /// the stick taken out and another put in, which the kernel names
    /// anew (`sdc` where it was `sdb`) -- the breaker: a rule keyed by the
    /// node, or by the device, would take it for a stick that came while
    /// she was present and mount it --; a hub put on the port and a stick
    /// behind it (1-4.2). A stick on another port, 1-5, mounts. Her own
    /// mount of a volume on 1-4 takes the mark away, and the next stick
    /// there mounts by itself; a port is never marked for what came while
    /// she was present.
    #[test]
    fn a_port_something_came_to_while_nobody_was_present_holds_what_comes_there_next() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let mut media = Media::default();
        media.round(&found(&[]), Some(&anna), Some(&people), 0);
        let locked = on_port("sdb1", "1-4", "AAAA-0001");
        assert_eq!(
            media.round(
                &found(std::slice::from_ref(&locked)),
                None,
                Some(&people),
                1
            ),
            []
        );
        assert_eq!(
            media
                .marks()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["1-4"]
        );
        let changed = on_port("sdb1", "1-4", "BBBB-0002");
        let acts = media.round(
            &found(std::slice::from_ref(&changed)),
            Some(&anna),
            Some(&people),
            2,
        );
        assert_eq!(mounts(&acts), Vec::<String>::new(), "its medium changed");
        media.round(&found(&[]), Some(&anna), Some(&people), 3);
        let anew = on_port("sdc1", "1-4", "CCCC-0003");
        let acts = media.round(
            &found(std::slice::from_ref(&anew)),
            Some(&anna),
            Some(&people),
            4,
        );
        assert_eq!(
            mounts(&acts),
            Vec::<String>::new(),
            "another stick, named anew"
        );
        assert_eq!(media.known()["sdc1"].came, Came::WhileAbsent);
        let behind = on_port("sdd1", "1-4.2", "DDDD-0004");
        let elsewhere = on_port("sde1", "1-5", "EEEE-0005");
        let acts = media.round(
            &found(&[anew.clone(), behind.clone(), elsewhere.clone()]),
            Some(&anna),
            Some(&people),
            5,
        );
        assert_eq!(
            mounts(&acts),
            ["sde1"],
            "behind a hub held, another port free"
        );
        assert!(
            !media.marks().contains(&port("1-5")),
            "came while she was present"
        );
        assert!(media.to_mount("sdc1").is_ok(), "her act");
        media.mounted("sdc1", "/run/media/anna/sdc1", "anna", Some(&anna.session));
        assert!(media.released("sdc1"));
        assert!(media.marks().is_empty(), "the marks over 1-4 taken away");
        assert!(!media.released("sdc1"), "nothing left to take");
        media.round(&found(&[]), Some(&anna), Some(&people), 6);
        let next = on_port("sdf1", "1-4", "FFFF-0006");
        let acts = media.round(&found(&[next]), Some(&anna), Some(&people), 7);
        assert_eq!(mounts(&acts), ["sdf1"], "released by her act");
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// attack-r27-1 by the USB devices themselves: a hub with nothing
    /// mountable on it, plugged in while the seat is locked -- udev handled
    /// it before her presence began, whenever the round that sees it --,
    /// marks its port, and a stick behind it after the unlock is held; one
    /// plugged in while she is present marks nothing; the first round only
    /// learns what is there; marks kept across a restart are taken up again.
    #[test]
    fn a_hub_that_came_while_nobody_was_present_holds_what_comes_behind_it() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let devices = |each: &[(&str, u64)]| {
            each.iter()
                .map(|(name, first_handled)| (port(name), Some(*first_handled)))
                .collect()
        };
        let mut media = Media::default();
        media.plugged(devices(&[("1-1", 10)]));
        media.round(&found(&[]), Some(&anna), Some(&people), 100);
        assert!(media.marks().is_empty(), "there at the start");
        // Locked at 200, the hub handled at 250, unlocked at 300; the round
        // that sees the hub comes after the unlock.
        media.plugged(devices(&[("1-1", 10)]));
        media.round(&found(&[]), None, Some(&people), 200);
        media.plugged(devices(&[("1-1", 10)]));
        media.round(&found(&[]), Some(&anna), Some(&people), 300);
        media.plugged(devices(&[("1-1", 10), ("1-4", 250), ("1-6", 320)]));
        media.round(&found(&[]), Some(&anna), Some(&people), 330);
        assert_eq!(
            media.marks().iter().cloned().collect::<Vec<_>>(),
            [port("1-4")]
        );
        media.plugged(devices(&[
            ("1-1", 10),
            ("1-4", 250),
            ("1-6", 320),
            ("1-4.3", 400),
        ]));
        let behind = on_port("sdb1", "1-4.3", "AAAA-0001");
        let beside = on_port("sdc1", "1-6", "BBBB-0002");
        let acts = media.round(&found(&[behind, beside]), Some(&anna), Some(&people), 410);
        assert_eq!(mounts(&acts), ["sdc1"]);
        let mut again = Media::default();
        again.remember(media.marks().clone());
        again.round(&found(&[]), Some(&anna), Some(&people), 500);
        let acts = again.round(
            &found(&[on_port("sdd1", "1-4", "CCCC-0003")]),
            Some(&anna),
            Some(&people),
            510,
        );
        assert_eq!(
            mounts(&acts),
            Vec::<String>::new(),
            "kept across the restart"
        );
    }

    /// Verifies: REQ-PERIPHERAL-137. Technique: state-transition. Oracle: specification.
    /// The self-review's findings 3 and 8: a stick there at the first round
    /// while nobody is present -- a machine started anew, locked, with a
    /// device in -- marks its port, so that what enumerates there again
    /// after the unlock is held; one there at the first round while she is
    /// present marks nothing. Her act on a stick behind a marked hub's port
    /// takes no mark above it: the hub's next port stays held.
    #[test]
    fn what_is_in_at_a_start_nobody_watches_and_a_hub_s_other_ports_stay_held() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        let mut media = Media::default();
        let booted = on_port("sdb1", "1-4", "AAAA-0001");
        media.round(
            &found(std::slice::from_ref(&booted)),
            None,
            Some(&people),
            0,
        );
        assert_eq!(media.known()["sdb1"].came, Came::AtStart);
        assert_eq!(
            media.marks().iter().cloned().collect::<Vec<_>>(),
            [port("1-4")]
        );
        media.round(&found(&[]), Some(&anna), Some(&people), 1);
        let again = on_port("sdc1", "1-4", "AAAA-0001");
        let acts = media.round(&found(&[again]), Some(&anna), Some(&people), 2);
        assert_eq!(mounts(&acts), Vec::<String>::new(), "enumerated anew");

        let mut watched = Media::default();
        watched.round(&found(&[booted]), Some(&anna), Some(&people), 0);
        assert!(watched.marks().is_empty(), "there at a start she watched");

        let mut hub = Media::default();
        hub.remember([port("1-4")]);
        hub.round(&found(&[]), Some(&anna), Some(&people), 0);
        let first = on_port("sdd1", "1-4.1", "DDDD-0004");
        hub.round(
            &found(std::slice::from_ref(&first)),
            Some(&anna),
            Some(&people),
            1,
        );
        assert!(hub.to_mount("sdd1").is_ok(), "her act");
        hub.mounted("sdd1", "/run/media/anna/sdd1", "anna", Some(&anna.session));
        assert!(!hub.released("sdd1"), "no mark at or below 1-4.1");
        assert_eq!(
            hub.marks().iter().cloned().collect::<Vec<_>>(),
            [port("1-4")]
        );
        let next = on_port("sde1", "1-4.2", "EEEE-0005");
        let acts = hub.round(&found(&[first, next]), Some(&anna), Some(&people), 2);
        assert_eq!(mounts(&acts), Vec::<String>::new(), "the hub's next port");
    }

    /// Verifies: REQ-PERIPHERAL-136. Technique: decision-table. Oracle: specification.
    /// acts-r9's item 2: a medium the journal of acts names -- by its
    /// drive's serial, or by its disk's kernel name --, in an act or whose
    /// act was interrupted, is never mounted, by itself or on request, and
    /// the refusal says the act; every act of the list alike; a medium the
    /// journal does not name mounts.
    #[test]
    fn a_medium_in_an_act_or_whose_act_was_interrupted_is_never_mounted() {
        let anna = person(1000, "anna");
        let people = logged_in(&["anna"]);
        for act in ACTS {
            for (named, by) in [("SanDisk_4C53", "serial"), ("sdb", "disk")] {
                let mut media = Media::default();
                media.in_acts([(named.to_owned(), act.to_owned())].into_iter().collect());
                media.round(&found(&[]), Some(&anna), Some(&people), 0);
                let held = Volume {
                    serial: Some("SanDisk_4C53".to_owned()),
                    ..volume("sdb1", Some("vfat"))
                };
                let free = volume("sdc1", Some("vfat"));
                let acts = media.round(&found(&[held, free]), Some(&anna), Some(&people), 1);
                assert_eq!(mounts(&acts), ["sdc1"], "{act} by {by}");
                let refusal = media.to_mount("sdb1").map(|_| ());
                assert_eq!(
                    refusal,
                    Err(Refusal::Held {
                        name: "sdb1".to_owned(),
                        act: act.to_owned()
                    }),
                    "{act} by {by}"
                );
                let said = refusal
                    .err()
                    .map_or_else(String::new, |refusal| refusal.to_string());
                assert!(said.contains(act), "{said}");
                media.in_acts(std::collections::BTreeMap::new());
                assert!(media.to_mount("sdb1").is_ok(), "the act ended whole");
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-137. Technique: property. Oracle: invariant.
        /// Over any sequence of rounds -- volumes plugged in and taken
        /// away, people present or not, logged in or out -- the service
        /// asks to mount a volume only in the round it first appears in,
        /// never in the first round, only while a person is present, only
        /// for a file system it mounts by itself; and it never asks to
        /// unmount what it was not told is mounted.
        #[test]
        fn a_volume_is_mounted_by_itself_only_in_the_round_it_comes_while_present(
            rounds in proptest::collection::vec(
                (
                    proptest::collection::btree_set(0_u8..4, 0..4),
                    any::<bool>(),
                    any::<bool>(),
                ),
                1..12,
            ),
        ) {
            let anna = person(1000, "anna");
            let signatures = ["vfat", "jfs", "udf", "ext4"];
            let mut media = Media::default();
            let mut before: BTreeSet<u8> = BTreeSet::new();
            let mut mounted: BTreeSet<String> = BTreeSet::new();
            for (index, (present_now, is_present, is_logged_in)) in rounds.iter().enumerate() {
                let volumes: Vec<Volume> = present_now
                    .iter()
                    .map(|each| volume(&format!("sd{}1", char::from(b'b' + each)), Some(signatures[usize::from(*each)])))
                    .collect();
                let present = is_present.then_some(&anna);
                let people = if *is_logged_in { logged_in(&["anna"]) } else { logged_in(&[]) };
                for act in media.round(&found(&volumes), present, Some(&people), 0) {
                    match act {
                        Act::Mount { volume, file_system, .. } => {
                            let each = volume.name.as_bytes()[2] - b'b';
                            prop_assert!(index > 0);
                            prop_assert!(*is_present);
                            prop_assert!(!before.contains(&each));
                            prop_assert!(matches!(file_system.kernel, "vfat" | "ext4"));
                            media.mounted(&volume.name, "/run/media/anna/x", "anna", Some(&anna.session));
                            mounted.insert(volume.name);
                        }
                        Act::Unmount { name, place, .. } => {
                            prop_assert!(mounted.remove(&name));
                            media.unmounted(&name, &place);
                        }
                    }
                }
                before.clone_from(present_now);
            }
        }

        /// Verifies: REQ-PERIPHERAL-137. Technique: property. Oracle: invariant.
        /// attack-r27-1 over any sequence of rounds on three ports, one
        /// behind a hub on another -- sticks come and go, media change,
        /// the person comes and goes, and mounts a stick by her own act --:
        /// no volume is mounted by itself on a port marked before its round;
        /// a mark goes only by her own act, which takes those at or below
        /// its port alone; and each port a volume came to while nobody was
        /// present is marked after its round.
        #[test]
        fn a_marked_port_mounts_nothing_by_itself_until_her_act(
            rounds in proptest::collection::vec(
                (
                    proptest::collection::btree_map(0_u8..3, 0_u8..3, 0..3),
                    any::<bool>(),
                    proptest::option::of(0_u8..3),
                ),
                1..14,
            ),
        ) {
            let anna = person(1000, "anna");
            let people = logged_in(&["anna"]);
            let ports = ["1-4", "1-4.2", "1-5"];
            let mut media = Media::default();
            for (index, (sticks, is_present, act)) in rounds.iter().enumerate() {
                let volumes: Vec<Volume> = sticks
                    .iter()
                    .map(|(at, medium)| on_port(
                        &format!("sd{}1", char::from(b'b' + at)),
                        ports[usize::from(*at)],
                        &format!("0000-000{medium}"),
                    ))
                    .collect();
                let present = is_present.then_some(&anna);
                let marked_before = media.marks().clone();
                let known_before = media.known().clone();
                let at = u64::try_from(index).unwrap_or(u64::MAX);
                for act in media.round(&found(&volumes), present, Some(&people), at) {
                    if let Act::Mount { volume, .. } = act {
                        let port = volume.port.clone().expect("on a port");
                        prop_assert!(!marked_before.iter().any(|mark| port.at_or_below(mark)));
                        media.mounted(&volume.name, "/run/media/anna/x", "anna", Some(&anna.session));
                    }
                }
                prop_assert!(marked_before.is_subset(media.marks()));
                if index > 0 && present.is_none() {
                    // Each that came in this round: new, or its medium
                    // changed.
                    for volume in volumes.iter().filter(|volume| {
                        known_before
                            .get(&volume.name)
                            .is_none_or(|known| known.volume.uuid != volume.uuid)
                    }) {
                        let port = volume.port.as_ref().expect("on a port");
                        prop_assert!(media.marks().iter().any(|mark| port.at_or_below(mark)));
                    }
                }
                if let (Some(at), true) = (act, *is_present) {
                    let name = format!("sd{}1", char::from(b'b' + at));
                    if media.to_mount(&name).is_ok() {
                        let port = port(ports[usize::from(*at)]);
                        let above: BTreeSet<Port> = media
                            .marks()
                            .iter()
                            .filter(|mark| !mark.at_or_below(&port))
                            .cloned()
                            .collect();
                        media.released(&name);
                        prop_assert_eq!(media.marks(), &above);
                    }
                }
            }
        }
    }
}
