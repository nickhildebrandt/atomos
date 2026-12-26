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
//!
//! **What comes while nobody tells the state** (the coordinator's ruling of
//! 2026-12-26 on the review's finding 2): a device plugged while no relay
//! told the service anything is held and remembered as come unheard; the
//! first call the relay then makes judges it -- absent where it begins or
//! where it ends, it counts as come while locked and waits for the
//! person's answer; present in both, it goes its ordinary way. Nobody's
//! word begins no lock.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_crc::fnv;
use atomos_error::said;
use atomos_hardware_admission_interface::bus::{Bus, Device};
use atomos_init::peripherals::drivers::Families;
use atomos_init::peripherals::{Facts, Origin, State, Verdict, decide};
use atomos_journal::Priority;
use atomos_syscall_process::replacement::{Existing, Name, moved};

use crate::say;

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

/// Whose word the state asked of a round is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// Nobody's yet: no relay told the service anything.
    Untold,
    /// The relay's, as it told before.
    Told,
    /// The relay's first call after nobody's word, and the state that
    /// judges what came unheard by it: absent where the call began or ended
    /// absent, present only where both were present -- though later calls
    /// read with it changed the state again.
    First(State),
}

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
    /// Whether the state asked last is nobody's word -- no relay told the
    /// service anything yet: absent, but no lock begins, and what is
    /// admitted is not taken as what was there at a lock.
    untold: Rc<Cell<bool>>,
    /// The state the first call after nobody's word left, once told, until
    /// the round judges what came unheard by it.
    first: Rc<Cell<Option<State>>>,
    /// What came while nobody told the state, by mark, each with its
    /// device's name: held, and judged by the first state told.
    unheard: BTreeMap<String, String>,
    /// Whether the state said last was untold: the first told absence
    /// after it is a lock's beginning, though nothing is said again.
    said_untold: bool,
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
        journal: &mut dyn Write,
    ) -> Result<Self, io::Error> {
        let refused = runtime.join(REFUSED);
        let while_locked = runtime.join(WHILE_LOCKED);
        let kept_lock = runtime.join(AT_THE_LOCK);
        std::fs::create_dir_all(&refused)?;
        std::fs::create_dir_all(&while_locked)?;
        let at_the_lock = Self::kept_at_the_lock(&kept_lock).unwrap_or_else(|error| {
            // Read as a lock at which nothing was there: what it held waits.
            say(
                journal,
                Priority::Error,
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
                say(
                    journal,
                    Priority::Critical,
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
            untold: Rc::new(Cell::new(false)),
            first: Rc::new(Cell::new(None)),
            unheard: BTreeMap::new(),
            said_untold: false,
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
    fn keep_lock(&self, journal: &mut dyn Write) {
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
            say(
                journal,
                Priority::Error,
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
    pub fn reconcile(&mut self, now: &mut dyn FnMut() -> State, journal: &mut dyn Write) {
        let mut state = now();
        while let Some(changed) = self.round(state, now, journal) {
            state = changed;
        }
    }

    /// One round as [`Self::reconcile`]'s, `now` saying with the state
    /// whether it was told -- by the relay, where a person sits at the
    /// machine -- or is nobody's word yet ([`Told`]): an untold absence
    /// holds what it must as a lock does, but begins none, and what comes
    /// in it waits for the first state told.
    pub fn reconcile_told(
        &mut self,
        now: &mut dyn FnMut() -> (State, Told),
        journal: &mut dyn Write,
    ) {
        let untold = Rc::clone(&self.untold);
        let first = Rc::clone(&self.first);
        let mut asked = move || {
            let (state, told) = now();
            untold.set(told == Told::Untold);
            if let Told::First(state) = told {
                first.set(Some(state));
            }
            state
        };
        self.reconcile(&mut asked, journal);
    }

    /// What came unheard, judged by `first`, the first state told after
    /// nobody's word: come while locked where it is absent, nothing where
    /// it is present.
    fn judge_unheard(&mut self, first: State, journal: &mut dyn Write) {
        for (mark, name) in std::mem::take(&mut self.unheard) {
            if first == State::Absent {
                self.remember_while_locked(&mark, &name, journal);
            }
        }
    }

    /// One round in `state`; the state it changed to, where it did.
    fn round(
        &mut self,
        state: State,
        now: &mut dyn FnMut() -> State,
        journal: &mut dyn Write,
    ) -> Option<State> {
        if let Some(first) = self.first.take() {
            self.judge_unheard(first, journal);
        }
        let untold = self.untold.get();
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
        // What is gone is said again when it comes back, and was not there
        // unheard.
        let marks: BTreeSet<String> = keyed
            .iter()
            .filter_map(|(_, key)| key.as_ref().map(Self::mark))
            .collect();
        self.unheard.retain(|mark, _| marks.contains(mark));
        let here: BTreeSet<&str> = keyed.iter().map(|(device, _)| device.name()).collect();
        self.said
            .retain(|name, _| here.contains(name.split(':').next().unwrap_or(name)));
        if let Err(error) = self.bus.hold_controllers() {
            // An interface of a device configured below a controller that
            // still lets interfaces bind by default would bind at once: no
            // device is configured this round.
            say(
                journal,
                Priority::Error,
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
                if !untold {
                    self.remember_while_locked(&mark, device.name(), journal);
                } else if !device
                    .interfaces()
                    .iter()
                    .any(|interface| interface.admitted().unwrap_or(false))
                {
                    // Admitted before nobody's word, it was there for the
                    // person.
                    self.unheard
                        .entry(mark.clone())
                        .or_insert_with(|| device.name().to_owned());
                }
            }
            if let Some(changed) = self.decide_device(device, key, state, now, journal) {
                return Some(changed);
            }
            if self.untold.get() != untold || self.first.get().is_some() {
                // Told at last, or untold again: the same state, but the
                // round starts again in it.
                return Some(state);
            }
        }
        None
    }

    /// The device `name`, marked `mark`, remembered as come while the
    /// machine was locked; a memory that cannot be kept is said.
    fn remember_while_locked(&mut self, mark: &str, name: &str, journal: &mut dyn Write) {
        self.remembered.insert(mark.to_owned());
        let path = self.while_locked.join(mark);
        if path.exists() {
            return;
        }
        if let Err(error) = std::fs::write(&path, name) {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "that the USB device {name} came while the machine was locked cannot be kept, \
                     so a restart of the service would forget it: {}",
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
        journal: &mut dyn Write,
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
        let untold = state == State::Absent && self.untold.get();
        let begun = self.last == Some(state) && (!self.said_untold || untold);
        if begun {
            return;
        }
        let said_already = self.last == Some(state);
        self.said_untold = untold;
        if untold {
            // Nobody's word: no lock begins, nor ends.
        } else if state == State::Absent && std::mem::take(&mut self.lock_kept) {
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
                say(
                    journal,
                    Priority::Error,
                    format_args!(
                        "what was there when the machine was last locked cannot be forgotten, so \
                         a restart of the service while it is locked again would let that work \
                         as well: {}",
                        said(&error)
                    ),
                );
            }
        }
        if !said_already {
            say(
                journal,
                Priority::Info,
                format_args!("the machine is {}", state.word()),
            );
        }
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
        journal: &mut dyn Write,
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
            say(
                journal,
                Priority::Error,
                format_args!(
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
            say(
                journal,
                Priority::Error,
                format_args!(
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
        held: &[&atomos_hardware_admission_interface::bus::Interface],
        configured: bool,
        state: State,
        now: &mut dyn FnMut() -> State,
        journal: &mut dyn Write,
    ) -> Option<State> {
        if !configured {
            // Configured in every state: its interfaces made, each held,
            // and the device allowed the current a configuration asks for.
            if let Err(error) = device.configure() {
                say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "the USB device {} could not be configured: {}",
                        device.name(),
                        said(&error)
                    ),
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
                        say(
                            journal,
                            Priority::Warning,
                            format_args!(
                                "the USB interface {} could not be admitted: {}",
                                interface.name(),
                                said(&error)
                            ),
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
        journal: &mut dyn Write,
        name: &str,
        verdict: Verdict,
        state: State,
        why: &'static str,
    ) {
        if self.said.insert(name.to_owned(), (verdict, why)) == Some((verdict, why)) {
            return;
        }
        let priority = match verdict {
            Verdict::Admitted => Priority::Info,
            Verdict::Held => Priority::Notice,
            Verdict::Refused => Priority::Warning,
        };
        say(
            journal,
            priority,
            format_args!(
                "the USB {name} is {} while the machine is {}: {why}",
                verdict.word(),
                state.word()
            ),
        );
    }

    /// The name of the mark of the device `key`: FNV-1a over its port, a
    /// NUL and what it says it is, in hexadecimal, by the workspace's one
    /// FNV-1a (atomos-crc's).
    fn mark((port, identity): &Key) -> String {
        let hash = fnv::hash(
            identity,
            fnv::hash(&[0], fnv::hash(port.as_bytes(), fnv::START)),
        );
        format!("{hash:016x}")
    }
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
