// SPDX-License-Identifier: Apache-2.0

//! The decisions carried out (decision 0310): the bus brought into line with
//! the state, as a whole, whenever the kernel announces a USB device or the
//! state may have changed.
//!
//! **Level, not edge.** Every round looks at every device and every
//! interface the kernel holds, so an announcement lost to a full socket, a
//! restart, or a device that came while the service was not running is
//! decided all the same; no announcement is read for what it says.
//!
//! **What it remembers.** What was admitted when the lock began, by port,
//! descriptors and serial number ([`Origin::AtTheLock`]); what came while
//! the machine was locked ([`Origin::WhileLocked`]), until it is gone while
//! the machine is unlocked; and what ended the service. All three are
//! kept in the service's runtime directory, so a restart changes nothing of
//! what a lock remembers (the coordinator, 2026-12-23: decision 0310's
//! question 3, (a)); and a device
//! whose driver ended the service is refused at its next start and never
//! decided again on this boot, and its mark keeps `atomos-hotplug open`
//! from opening the gates ([`crate::opening`]) -- a device that ends the
//! service, however often and under whatever name, never opens them.
//!
//! **It does not end for a failure of its own.** A mark that cannot be
//! written holds the device it was for, said; a round goes on past every
//! device it cannot decide. Only a start that cannot use its runtime
//! directory fails.
//!
//! **The state is asked again before every admission** (the study's B5.3):
//! a lock that came while the round ran is heard before the next write.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use atomos_checksum::fnv;
use atomos_error::said;
use atomos_init::peripherals::bus::{Bus, Device};
use atomos_init::peripherals::drivers::Families;
use atomos_init::peripherals::{Facts, Origin, State, Verdict, decide};
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::Message;
use atomos_journal::message::hotplug::{
    USB_ADMITTED, USB_CONTROLLER_NOT_HELD, USB_DEVICE_ENDED_THE_SERVICE, USB_DEVICE_NOT_CONFIGURED,
    USB_HELD, USB_INTERFACE_NOT_ADMITTED, USB_MARK_NOT_REMOVED, USB_MARK_NOT_WRITTEN,
    USB_MEMORY_NOT_KEPT, USB_REFUSED, USB_STATE_SEEN,
};
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::replacement::{Existing, Name, moved};

/// The field that names the USB device or interface an entry is of: its
/// kernel name, `1-2` or `1-2:1.0`.
pub const USB_NAME: FieldName = FieldName::new("ATOMOS_USB_NAME");

/// The field that says whether the machine is `locked` or `unlocked`, as
/// [`State::word`] says it.
pub const USB_STATE: FieldName = FieldName::new("ATOMOS_USB_STATE");

/// Where, in the runtime directory, the devices that ended the service are
/// kept.
pub const REFUSED: &str = "refused";

/// Where, in the runtime directory, the devices that came while the machine
/// was locked are kept.
const WHILE_LOCKED: &str = "while-locked";

/// Why a device that ended the service is held.
const REFUSED_BEFORE: &str = "it ended the service before";

/// Where, in the runtime directory, what was admitted when the lock began is
/// kept, the directory there while the lock lasts: a directory per device,
/// named by its mark, holding its port ([`PORT`]), what it says it is
/// ([`IDENTITY`]) and the numbers of its interfaces admitted then
/// ([`INTERFACES`]), each as it is -- the mark names the place, and the
/// device is matched by all it is, never by the mark.
const AT_THE_LOCK: &str = "at-the-lock";

/// A kept device's port.
const PORT: &str = "port";

/// What a kept device says it is.
const IDENTITY: &str = "identity";

/// The numbers of a kept device's interfaces admitted when the lock began.
const INTERFACES: &str = "interfaces";

/// The ending of the mark kept while a device is being decided.
const DECIDING: &str = ".deciding";

/// A device as the service tells it apart: its port and what it says it is.
type Key = (String, Vec<u8>);

/// The service's memory and the bus it acts on.
#[derive(Debug)]
pub struct Service {
    bus: Bus,
    families: Families,
    refused: PathBuf,
    while_locked: PathBuf,
    /// What came while locked, by mark, as this run knows it: a memory the
    /// runtime directory could not keep is kept here all the same.
    remembered: BTreeSet<String>,
    /// Where what was admitted when the lock began is kept.
    kept_lock: PathBuf,
    /// What was admitted when the lock began: each device's interfaces
    /// admitted then.
    at_the_lock: BTreeMap<Key, BTreeSet<u8>>,
    /// Whether a lock kept by a run before this one still holds: its
    /// memory is taken as it was, not again at this run's first round.
    lock_kept: bool,
    said: BTreeMap<String, (Verdict, &'static str)>,
    last: Option<State>,
}

impl Service {
    /// The service for `bus`, matching drivers by `families`, keeping what it
    /// remembers under `runtime`. A device marked as being decided when the
    /// service last ended is refused from now on, and said.
    ///
    /// # Errors
    ///
    /// Where the runtime directory cannot be read or written.
    pub fn start(
        bus: Bus,
        families: Families,
        runtime: &Path,
        journal: &mut dyn Journal,
    ) -> Result<Self, io::Error> {
        let refused = runtime.join(REFUSED);
        let while_locked = runtime.join(WHILE_LOCKED);
        let kept_lock = runtime.join(AT_THE_LOCK);
        std::fs::create_dir_all(&refused)?;
        std::fs::create_dir_all(&while_locked)?;
        let at_the_lock = Self::kept_at_the_lock(&kept_lock).unwrap_or_else(|error| {
            // Read as a lock at which nothing was there: what it held waits.
            journal.say(
                Priority::Error,
                &USB_MEMORY_NOT_KEPT,
                format_args!(
                    "what was there when the machine was locked cannot be read, so it is held \
                     while the lock lasts: {}",
                    said(&error)
                ),
            );
            Some(BTreeMap::new())
        });
        for entry in std::fs::read_dir(&refused)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some(mark) = name.strip_suffix(DECIDING) {
                moved(
                    Name::path(&refused.join(&name)),
                    Name::path(&refused.join(mark)),
                    Existing::Replaced,
                )?;
                journal.say(
                    Priority::Critical,
                    &USB_DEVICE_ENDED_THE_SERVICE,
                    format_args!(
                        "the service ended while it admitted the USB device {mark}: it is refused \
                         until the machine starts again, and never decided again before"
                    ),
                );
            }
        }
        Ok(Self {
            bus,
            families,
            refused,
            while_locked,
            remembered: BTreeSet::new(),
            kept_lock,
            lock_kept: at_the_lock.is_some(),
            at_the_lock: at_the_lock.unwrap_or_default(),
            said: BTreeMap::new(),
            last: None,
        })
    }

    /// What was admitted when the lock began, as a run before this one kept
    /// it in `directory`; `None` where no lock is kept.
    fn kept_at_the_lock(
        directory: &Path,
    ) -> Result<Option<BTreeMap<Key, BTreeSet<u8>>>, io::Error> {
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut kept = BTreeMap::new();
        for entry in entries {
            let device = entry?.path();
            let port = String::from_utf8(std::fs::read(device.join(PORT))?)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let identity = std::fs::read(device.join(IDENTITY))?;
            let numbers = std::fs::read(device.join(INTERFACES))?;
            kept.insert((port, identity), numbers.into_iter().collect());
        }
        Ok(Some(kept))
    }

    /// What was admitted when the lock began, kept; what cannot be kept is
    /// said, and a restart then holds what it could not keep.
    fn keep_lock(&self, journal: &mut dyn Journal) {
        let kept = || -> Result<(), io::Error> {
            Self::forget_lock(&self.kept_lock)?;
            std::fs::create_dir(&self.kept_lock)?;
            for (key, numbers) in &self.at_the_lock {
                let device = self.kept_lock.join(Self::mark(key));
                std::fs::create_dir(&device)?;
                std::fs::write(device.join(PORT), &key.0)?;
                std::fs::write(device.join(IDENTITY), &key.1)?;
                let numbers: Vec<u8> = numbers.iter().copied().collect();
                std::fs::write(device.join(INTERFACES), numbers)?;
            }
            Ok(())
        };
        if let Err(error) = kept() {
            journal.say(
                Priority::Error,
                &USB_MEMORY_NOT_KEPT,
                format_args!(
                    "what was there when the machine was locked cannot be kept, so a restart of \
                     the service while the lock lasts may forget some of it, and holds what it \
                     forgot: {}",
                    said(&error)
                ),
            );
        }
    }

    /// The lock kept in `directory` forgotten; none kept is none to forget.
    fn forget_lock(directory: &Path) -> Result<(), io::Error> {
        match std::fs::remove_dir_all(directory) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// One round: the state asked of `now`, and every device and interface
    /// the kernel holds decided in it. `now` is asked again before every
    /// admission; where it changed, the round starts again in the new
    /// state.
    pub fn reconcile(&mut self, now: &mut dyn FnMut() -> State, journal: &mut dyn Journal) {
        let mut state = now();
        while let Some(changed) = self.round(state, now, journal) {
            state = changed;
        }
    }

    /// One round in `state`; the state it changed to, where it did.
    fn round(
        &mut self,
        state: State,
        now: &mut dyn FnMut() -> State,
        journal: &mut dyn Journal,
    ) -> Option<State> {
        // Listed before the controllers are held: a controller that comes
        // after the listing has none of its devices among them.
        let devices = self.bus.devices();
        let keyed: Vec<(Device, Option<Key>)> = devices
            .into_iter()
            .map(|device| {
                let key = key(&device).ok();
                (device, key)
            })
            .collect();
        self.entered(state, &keyed, journal);
        // What is gone is said again when it comes back.
        let here: BTreeSet<&str> = keyed.iter().map(|(device, _)| device.name()).collect();
        self.said
            .retain(|name, _| here.contains(name.split(':').next().unwrap_or(name)));
        if let Err(error) = self.bus.hold_controllers() {
            // An interface of a device configured below a controller that
            // still lets interfaces bind by default would bind at once: no
            // device is configured this round.
            journal.say(
                Priority::Error,
                &USB_CONTROLLER_NOT_HELD,
                format_args!(
                    "a USB controller's interfaces could not be held: {}",
                    said(&error)
                ),
            );
            return None;
        }
        for (device, key) in &keyed {
            let Some(key) = key else {
                continue;
            };
            let mark = Self::mark(key);
            if self.refused.join(&mark).exists() {
                self.tell(
                    journal,
                    device.name(),
                    Verdict::Refused,
                    state,
                    REFUSED_BEFORE,
                );
                continue;
            }
            if state == State::Absent && !device.built_in() && !self.at_the_lock.contains_key(key) {
                self.remember_while_locked(&mark, device, journal);
            }
            if let Some(changed) = self.decide_device(device, key, state, now, journal) {
                return Some(changed);
            }
        }
        None
    }

    /// `device`, marked `mark`, remembered as come while the machine was
    /// locked; a memory that cannot be kept is said.
    fn remember_while_locked(&mut self, mark: &str, device: &Device, journal: &mut dyn Journal) {
        self.remembered.insert(mark.to_owned());
        let path = self.while_locked.join(mark);
        if path.exists() {
            return;
        }
        if let Err(error) = std::fs::write(&path, device.name()) {
            of_the_device(
                journal,
                &USB_MEMORY_NOT_KEPT,
                device.name(),
                &format!(
                    "that the USB device {} came while the machine was locked cannot be kept, so \
                     a restart of the service would forget it: {}",
                    device.name(),
                    said(&error)
                ),
            );
        }
    }

    /// Whether the device marked `mark` came while the machine was locked.
    fn came_while_locked(&self, mark: &str) -> bool {
        self.remembered.contains(mark) || self.while_locked.join(mark).exists()
    }

    /// What a change of state from the last round's to `state` remembers,
    /// and what an unlocked machine forgets: at a lock, what is admitted
    /// then; once unlocked, nothing of the last lock, and, in every
    /// unlocked round, nothing that came while locked and is gone.
    fn entered(
        &mut self,
        state: State,
        devices: &[(Device, Option<Key>)],
        journal: &mut dyn Journal,
    ) {
        if state == State::Present {
            let here: BTreeSet<String> = devices
                .iter()
                .filter_map(|(_, key)| key.as_ref().map(Self::mark))
                .collect();
            self.remembered.retain(|mark| here.contains(mark));
            for entry in std::fs::read_dir(&self.while_locked)
                .into_iter()
                .flatten()
                .flatten()
            {
                if !here.contains(entry.file_name().to_string_lossy().as_ref()) {
                    // A memory that cannot be removed only holds a device
                    // that is gone, until it is plugged in again.
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        if self.last == Some(state) {
            return;
        }
        if state == State::Absent && std::mem::take(&mut self.lock_kept) {
            // A lock a run before this one kept: what it remembered holds.
        } else if state == State::Absent {
            // What has no interface admitted was not there for the person:
            // a device plugged in between the lock and this round, or held
            // before it.
            self.at_the_lock = devices
                .iter()
                .filter_map(|(device, key)| {
                    let admitted: BTreeSet<u8> = device
                        .interfaces()
                        .iter()
                        .filter(|interface| interface.admitted().unwrap_or(false))
                        .filter_map(|interface| interface.number().ok())
                        .collect();
                    (!admitted.is_empty()).then(|| Some((key.clone()?, admitted)))?
                })
                .collect();
            self.keep_lock(journal);
        } else {
            self.lock_kept = false;
            self.at_the_lock.clear();
            if let Err(error) = Self::forget_lock(&self.kept_lock) {
                journal.say(
                    Priority::Error,
                    &USB_MEMORY_NOT_KEPT,
                    format_args!(
                        "what was there when the machine was last locked cannot be forgotten, so \
                         a restart of the service while it is locked again would let that work \
                         as well: {}",
                        said(&error)
                    ),
                );
            }
        }
        let text = format!("the machine is {}", state.word());
        journal.record(
            &Entry::new(Priority::Info, &USB_STATE_SEEN, &text)
                .with(&[Field::new(USB_STATE, &Technical(state.word()))]),
        );
        self.last = Some(state);
    }

    /// `device` configured and each of its held interfaces decided, under
    /// the mark that refuses it should the service end meanwhile. A mark
    /// that cannot be written holds the device.
    fn decide_device(
        &mut self,
        device: &Device,
        key: &Key,
        state: State,
        now: &mut dyn FnMut() -> State,
        journal: &mut dyn Journal,
    ) -> Option<State> {
        let configured = device.configured().unwrap_or(true);
        let interfaces = device.interfaces();
        let held: Vec<_> = interfaces
            .iter()
            .filter(|interface| !interface.admitted().unwrap_or(true))
            .collect();
        if configured && held.is_empty() {
            return None;
        }
        let mark = self.refused.join(format!("{}{DECIDING}", Self::mark(key)));
        if let Err(error) = std::fs::write(&mark, device.name()) {
            of_the_device(
                journal,
                &USB_MARK_NOT_WRITTEN,
                device.name(),
                &format!(
                    "the USB device {} is held, as the mark that would refuse it should its \
                     driver end the service cannot be written: {}",
                    device.name(),
                    said(&error)
                ),
            );
            return None;
        }
        let decided = self.decide_interfaces(device, key, &held, configured, state, now, journal);
        if let Err(error) = std::fs::remove_file(&mark) {
            of_the_device(
                journal,
                &USB_MARK_NOT_REMOVED,
                device.name(),
                &format!(
                    "the mark of the USB device {} cannot be removed, so it is refused once the \
                     service starts again: {}",
                    device.name(),
                    said(&error)
                ),
            );
        }
        decided
    }

    /// Each of `held`, interfaces of `device`, decided in `state`. Where one
    /// is refused, none of the device's is admitted in this state.
    #[expect(
        clippy::too_many_arguments,
        reason = "one device's decision needs each of them, and they are not one thing"
    )]
    fn decide_interfaces(
        &mut self,
        device: &Device,
        key: &Key,
        held: &[&atomos_init::peripherals::bus::Interface],
        configured: bool,
        state: State,
        now: &mut dyn FnMut() -> State,
        journal: &mut dyn Journal,
    ) -> Option<State> {
        if !configured {
            // Configured in every state: its interfaces made, each held,
            // and the device allowed the current a configuration asks for.
            if let Err(error) = device.configure() {
                let text = format!(
                    "the USB device {} could not be configured: {}",
                    device.name(),
                    said(&error)
                );
                journal.record(
                    &Entry::new(Priority::Warning, &USB_DEVICE_NOT_CONFIGURED, &text)
                        .with(&[Field::new(USB_NAME, &Technical(device.name()))]),
                );
            }
            return None;
        }
        let while_locked = self.came_while_locked(&Self::mark(key));
        let mut decided = Vec::new();
        for interface in held {
            let (Ok(class), Ok(number), Ok(modalias)) =
                (interface.class(), interface.number(), interface.modalias())
            else {
                continue;
            };
            let origin = if device.built_in() {
                Origin::BuiltIn
            } else if self
                .at_the_lock
                .get(key)
                .is_some_and(|admitted| admitted.contains(&number))
            {
                Origin::AtTheLock
            } else if while_locked {
                Origin::WhileLocked
            } else {
                Origin::New
            };
            let facts = Facts {
                class,
                drivers: self.families.matched(&modalias),
            };
            decided.push((*interface, origin, facts, decide(state, origin, facts)));
        }
        let refused = decided
            .iter()
            .any(|(_, _, _, verdict)| *verdict == Verdict::Refused);
        for (interface, origin, facts, verdict) in decided {
            let verdict = match verdict {
                // Its device is not what it says: nothing of it is admitted.
                Verdict::Admitted if refused => Verdict::Held,
                Verdict::Admitted => {
                    let again = now();
                    if again != state {
                        return Some(again);
                    }
                    if let Err(error) = self.bus.admit(interface) {
                        let text = format!(
                            "the USB interface {} could not be admitted: {}",
                            interface.name(),
                            said(&error)
                        );
                        journal.record(
                            &Entry::new(Priority::Warning, &USB_INTERFACE_NOT_ADMITTED, &text)
                                .with(&[Field::new(USB_NAME, &Technical(interface.name()))]),
                        );
                        continue;
                    }
                    Verdict::Admitted
                }
                other => other,
            };
            let why = if refused && verdict == Verdict::Held {
                "another interface of its device is refused"
            } else {
                reason(state, origin, facts, verdict)
            };
            self.tell(journal, interface.name(), verdict, state, why);
        }
        None
    }

    /// A verdict said, once for as long as it stands.
    fn tell(
        &mut self,
        journal: &mut dyn Journal,
        name: &str,
        verdict: Verdict,
        state: State,
        why: &'static str,
    ) {
        if self.said.insert(name.to_owned(), (verdict, why)) == Some((verdict, why)) {
            return;
        }
        let (priority, message) = match verdict {
            Verdict::Admitted => (Priority::Info, &USB_ADMITTED),
            Verdict::Held => (Priority::Notice, &USB_HELD),
            Verdict::Refused => (Priority::Warning, &USB_REFUSED),
        };
        let text = format!(
            "the USB {name} is {} while the machine is {}: {why}",
            verdict.word(),
            state.word()
        );
        journal.record(&Entry::new(priority, message, &text).with(&[
            Field::new(USB_NAME, &Technical(name)),
            Field::new(USB_STATE, &Technical(state.word())),
        ]));
    }

    /// The name of the mark of the device `key`: FNV-1a over its port, a
    /// NUL and what it says it is, in hexadecimal, by the workspace's one
    /// FNV-1a (atomos-checksum's).
    fn mark((port, identity): &Key) -> String {
        let hash = fnv::hash(
            identity,
            fnv::hash(&[0], fnv::hash(port.as_bytes(), fnv::START)),
        );
        format!("{hash:016x}")
    }
}

/// Says at the error level `message`, a fault of the service's runtime
/// directory, of the USB device `name`, which [`USB_NAME`] names.
#[track_caller]
fn of_the_device(journal: &mut dyn Journal, message: &'static Message, name: &str, text: &str) {
    journal.record(
        &Entry::new(Priority::Error, message, text).with(&[Field::new(USB_NAME, &Technical(name))]),
    );
}

/// How the service tells `device` apart.
fn key(device: &Device) -> Result<Key, io::Error> {
    Ok((device.port()?, device.identity()?))
}

/// Why `verdict` came of `origin` and `facts` in `state`, for the journal.
fn reason(state: State, origin: Origin, facts: Facts, verdict: Verdict) -> &'static str {
    use atomos_init::peripherals::HUB;
    match (verdict, origin) {
        (Verdict::Refused, _) if facts.class == HUB => {
            "it says it is a hub, and a driver of another kind would take it"
        }
        (Verdict::Refused, _) => {
            "it says it is an input device, and a driver of another kind would take it"
        }
        (Verdict::Admitted, Origin::BuiltIn) => "it is fixed in the machine",
        (Verdict::Admitted, Origin::AtTheLock) => "it was there when the machine was locked",
        (Verdict::Admitted, _) if facts.class == HUB => "it is a hub",
        (Verdict::Admitted, _) => "nothing holds it",
        (Verdict::Held, Origin::WhileLocked) if state == State::Present => {
            "it came while the machine was locked, and waits for the person's answer"
        }
        (Verdict::Held, _) => "a new device gets no driver while the machine is locked",
    }
}

#[cfg(test)]
mod tests {
    use super::Service;

    /// A device's mark is FNV-1a 64 of its port, a NUL and what it says
    /// it is, in sixteen hexadecimal digits.
    ///
    /// Verifies: REQ-CI-6091
    /// Technique: known answer.
    /// Oracle: FNV-1a 64 as the IETF draft draft-eastlake-fnv specifies
    /// it, computed apart from the workspace over `1-2`, a NUL and the
    /// bytes 1, 2, 3.
    #[test]
    fn a_device_s_mark_is_fnv_1a_of_its_port_and_what_it_says_it_is() {
        assert_eq!(
            Service::mark(&("1-2".to_owned(), vec![1, 2, 3])),
            "62df685a7b626987"
        );
    }
}
