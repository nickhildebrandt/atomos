// SPDX-License-Identifier: Apache-2.0

//! Which interface of a USB device gets its driver, and when (decision
//! 0310; the owner, 2026-12-23 06:24): the one decision PID 1 makes while
//! it looks for the system and `atomos-hotplug` makes on the running
//! machine.
//!
//! The kernel holds every new USB device without a configuration
//! (`usbcore.authorized_default=0`) and every interface of a configured one
//! without a driver (each controller's `interface_authorized_default=0`):
//! nothing binds before a decision. A device itself is always configured --
//! that is what lets it draw more than 100 mA, so charging works in every
//! state -- and the decision is made per interface, on what the kernel
//! itself made of the device's descriptors: the interface's class and the
//! drivers its `modalias` matches ([`drivers`]). There is no second reading
//! of the descriptors here: the kernel splits a configuration by the length
//! it found, not the one the device claims, so a reader of our own could be
//! made to see interfaces the kernel never made.
//!
//! - **Unlocked** ([`State::Present`]): every interface at once, but those
//!   of a device that came while the machine was locked, which wait for the
//!   person's answer.
//! - **Locked, asleep, or with nobody's session** ([`State::Absent`]):
//!   what is fixed in the machine; what was admitted when the lock began,
//!   back on the same port with the same descriptors; a hub that no driver
//!   but the hub driver would take; an interface of the HID class whose
//!   every matching driver is an input driver -- a keyboard or a mouse,
//!   which reaches nothing but the password field there; and a screen whose
//!   every matching driver is a display driver. Nothing else: a gamepad's or
//!   a touch table's interface of the vendor's class, which an input driver
//!   takes by its IDs, waits.
//! - **While PID 1 looks for the system** ([`State::FindingTheSystem`]):
//!   hubs whose every matching driver is a hub or a storage driver --
//!   the system may lie behind one; storage whose every matching driver is
//!   a storage driver; and HID
//!   input as above -- a USB keyboard answers a prompt before the service
//!   runs; what does not hold the system is withdrawn again once it is found
//!   ([`search`]).
//!
//! **An interface that says it is a hub or an input device while a driver
//! of another family would also take it is refused** while the machine is
//! locked: the kernel offers an interface to every driver that matches it,
//! in turn, until one binds -- a "hub" the hub driver turns away goes on to
//! `usb-storage` where that matches the device's IDs, and a disk would come
//! up at a locked machine. The refusal stands for the state, not the boot:
//! unlocked, the device is decided as any other that came while locked.
//!
//! A crate of its own beside PID 1 (archreview-r1 A8): the decision is the
//! same on both sides, and `atomos-hotplug` links it without linking PID 1.
//! So is the Landlock domain the service narrows its writes to
//! ([`confinement`]): the test daemon that breaks the service from inside
//! its unit lays the same domain without linking the program.
//!
//! A keyboard plugged in at a locked machine reaches the password field;
//! a disk waits:
//!
//! ```
//! use atomos_usb_admission::drivers::Matched;
//! use atomos_usb_admission::{Facts, HID, MASS_STORAGE, Origin, State, Verdict, decide};
//!
//! let keyboard = Facts {
//!     class: HID,
//!     drivers: Matched { input: 1, ..Matched::default() },
//! };
//! let disk = Facts {
//!     class: MASS_STORAGE,
//!     drivers: Matched { storage: 1, ..Matched::default() },
//! };
//! assert_eq!(decide(State::Absent, Origin::New, keyboard), Verdict::Admitted);
//! assert_eq!(decide(State::Absent, Origin::New, disk), Verdict::Held);
//! ```

#![forbid(unsafe_code)]

pub mod bus;
pub mod confinement;
pub mod drivers;
pub mod search;

/// An interface's class code for a hub (USB 2.0, 11.23.1).
pub const HUB: u8 = 0x09;

/// An interface's class code for a human interface device (HID 1.11, 4.1).
pub const HID: u8 = 0x03;

/// An interface's class code for mass storage (USB Mass Storage Class
/// Specification Overview 1.4, 2).
pub const MASS_STORAGE: u8 = 0x08;

/// Whether a person is at the machine, as the decision needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// A person's local session is on the seat and unlocked, and the machine
    /// is not going to sleep.
    Present,
    /// Locked, asleep, before a login, or a machine with no local session at
    /// all: a server's every moment.
    Absent,
    /// PID 1 before the system is found: nobody can be present yet, and the
    /// disk the system is on may be behind USB.
    FindingTheSystem,
}

impl State {
    /// The word for the journal and the state's line.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Present => "unlocked",
            Self::Absent => "locked",
            Self::FindingTheSystem => "finding the system",
        }
    }
}

/// Where an interface's device stands, apart from what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Fixed in the machine: the port it is on hard-wired as the firmware
    /// says (`connect_type`), and the device not removable. A device cannot
    /// say this of itself: an external hub's ports are never hard-wired.
    BuiltIn,
    /// The interface was admitted when the lock began, and its device is
    /// back on the same port with the same descriptors and serial number:
    /// a monitor's hub after sleep, a dock's network adapter.
    AtTheLock,
    /// Came while the machine was locked and has not been allowed since:
    /// it waits for the person's answer after unlocking.
    WhileLocked,
    /// Anything else.
    New,
}

/// What the kernel made of an interface, as far as the decision reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// Its class code, `bInterfaceClass`.
    pub class: u8,
    /// Which drivers its `modalias` matches, by family.
    pub drivers: drivers::Matched,
}

/// What becomes of an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Its driver may bind.
    Admitted,
    /// It waits without a driver, and is decided again when the state
    /// changes.
    Held,
    /// It waits without a driver: it says it is what a driver of another
    /// family would also take, or its device ended the service.
    Refused,
}

impl Verdict {
    /// The word for the journal.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Held => "held",
            Self::Refused => "refused",
        }
    }
}

/// What becomes of `interface`, whose device stands as `origin`, while the
/// machine is in `state`: the one decision of decision 0310.
#[must_use]
pub fn decide(state: State, origin: Origin, interface: Facts) -> Verdict {
    use drivers::Family;
    let matched = interface.drivers;
    // A hub no driver of another family would take: its children are
    // decided one by one, and it carries nothing itself.
    let hub = interface.class == HUB && matched.beside(Family::Hub) == 0;
    // A keyboard or a mouse: the HID class, and input drivers alone.
    let input = interface.class == HID && matched.only(|family| family == Family::Input);
    match state {
        State::Present => {
            if origin == Origin::WhileLocked && !hub {
                Verdict::Held
            } else {
                Verdict::Admitted
            }
        }
        State::FindingTheSystem => {
            // A hub's children are decided one by one. A hub a storage
            // driver would also take is read as a disk, and withdrawn with
            // the storage once the system is found unless the system lies
            // behind it (search); one a driver of any other family would
            // take waits.
            let storage =
                interface.class == MASS_STORAGE && matched.only(|family| family == Family::Storage);
            let hub = interface.class == HUB
                && matched.only(|family| matches!(family, Family::Hub | Family::Storage));
            if hub || storage || input {
                Verdict::Admitted
            } else {
                Verdict::Held
            }
        }
        State::Absent => {
            if matches!(origin, Origin::BuiltIn | Origin::AtTheLock) {
                return Verdict::Admitted;
            }
            let lying = match interface.class {
                HUB => !hub,
                HID => matched.beside(Family::Input) > 0,
                _ => false,
            };
            if lying {
                Verdict::Refused
            } else if hub || input || matched.only(|family| family == Family::Display) {
                Verdict::Admitted
            } else {
                Verdict::Held
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::drivers::Matched;
    use super::{Facts, HID, HUB, MASS_STORAGE, Origin, State, Verdict, decide};

    const STATES: [State; 3] = [State::Present, State::Absent, State::FindingTheSystem];
    const ORIGINS: [Origin; 4] = [
        Origin::BuiltIn,
        Origin::AtTheLock,
        Origin::WhileLocked,
        Origin::New,
    ];

    /// An interface of `class` that `input`, `hub`, `display` and `other`
    /// drivers match.
    fn interface(class: u8, [input, hub, display, storage, other]: [usize; 5]) -> Facts {
        Facts {
            class,
            drivers: Matched {
                input,
                hub,
                display,
                storage,
                other,
            },
        }
    }

    /// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-3. Technique: decision-table. Oracle: specification.
    /// A locked machine: every origin against a hub, a hub another driver
    /// would take, a keyboard, a lying HID interface, storage, a vendor's
    /// interface, a screen and a gamepad an input driver takes by its IDs;
    /// the owner's rule of 2026-12-23 06:24, item 2 -- keyboard and mouse.
    #[test]
    fn a_locked_machine_admits_hubs_input_screens_built_in_and_what_was_there_alone() {
        let hub = interface(HUB, [0, 1, 0, 0, 0]);
        let lying_hub = interface(HUB, [0, 1, 0, 0, 1]);
        let keyboard = interface(HID, [1, 0, 0, 0, 0]);
        let lying = interface(HID, [1, 0, 0, 0, 1]);
        let stick = interface(MASS_STORAGE, [0, 0, 0, 1, 0]);
        let vendor = interface(0xFF, [0, 0, 0, 0, 0]);
        let screen = interface(0xFF, [0, 0, 1, 0, 0]);
        // A gamepad's or a touch table's interface of the vendor's class,
        // which an input driver takes by its IDs.
        let gamepad = interface(0xFF, [1, 0, 0, 0, 0]);
        let (a, h, r) = (Verdict::Admitted, Verdict::Held, Verdict::Refused);
        let table = [
            (Origin::New, [a, r, a, r, h, h, a, h]),
            (Origin::WhileLocked, [a, r, a, r, h, h, a, h]),
            (Origin::BuiltIn, [a; 8]),
            (Origin::AtTheLock, [a; 8]),
        ];
        for (origin, verdicts) in table {
            for (interface, verdict) in [
                hub, lying_hub, keyboard, lying, stick, vendor, screen, gamepad,
            ]
            .into_iter()
            .zip(verdicts)
            {
                assert_eq!(
                    decide(State::Absent, origin, interface),
                    verdict,
                    "{origin:?} {interface:?}"
                );
            }
        }
    }

    /// Verifies: REQ-PERIPHERAL-2. Technique: partition. Oracle: specification.
    /// An unlocked machine's origins; the owner's rule, items 1 and 3: a new
    /// device works at once, one that came while locked asks first.
    #[test]
    fn an_unlocked_machine_admits_everything_but_what_came_while_it_was_locked() {
        for class in [HID, MASS_STORAGE, 0x02, 0x0E, 0xFF] {
            let lying = interface(class, [1, 0, 0, 0, 1]);
            for origin in [Origin::New, Origin::BuiltIn, Origin::AtTheLock] {
                assert_eq!(decide(State::Present, origin, lying), Verdict::Admitted);
            }
            assert_eq!(
                decide(State::Present, Origin::WhileLocked, lying),
                Verdict::Held
            );
        }
        // A hub that came while locked carries nothing and is admitted; one
        // another driver would also take waits as everything else.
        assert_eq!(
            decide(
                State::Present,
                Origin::WhileLocked,
                interface(HUB, [0, 1, 0, 0, 0])
            ),
            Verdict::Admitted
        );
        assert_eq!(
            decide(
                State::Present,
                Origin::WhileLocked,
                interface(HUB, [0, 1, 0, 0, 1])
            ),
            Verdict::Held
        );
    }

    /// Verifies: REQ-PERIPHERAL-15. Technique: partition. Oracle: specification.
    /// The classes while PID 1 looks for the system; decision 0310, "the
    /// initramfs".
    #[test]
    fn finding_the_system_admits_hubs_storage_and_input_alone() {
        for origin in [
            Origin::New,
            Origin::BuiltIn,
            Origin::AtTheLock,
            Origin::WhileLocked,
        ] {
            for (facts, verdict) in [
                (interface(MASS_STORAGE, [0, 0, 0, 1, 0]), Verdict::Admitted),
                (interface(MASS_STORAGE, [0, 0, 0, 1, 1]), Verdict::Held),
                (interface(MASS_STORAGE, [0, 0, 0, 0, 0]), Verdict::Held),
                (interface(0xFF, [1, 0, 0, 0, 0]), Verdict::Held),
                (interface(HUB, [0, 1, 0, 0, 0]), Verdict::Admitted),
                (interface(HUB, [0, 1, 0, 1, 0]), Verdict::Admitted),
                (interface(HUB, [0, 1, 0, 0, 1]), Verdict::Held),
                (interface(HUB, [0, 1, 1, 0, 0]), Verdict::Held),
                (interface(HID, [1, 0, 0, 0, 0]), Verdict::Admitted),
                (interface(HID, [1, 0, 0, 0, 1]), Verdict::Held),
                (interface(0xFF, [0, 0, 1, 0, 0]), Verdict::Held),
                (interface(0xFF, [0, 0, 0, 0, 0]), Verdict::Held),
            ] {
                assert_eq!(
                    decide(State::FindingTheSystem, origin, facts),
                    verdict,
                    "{origin:?} {facts:?}"
                );
            }
        }
    }

    /// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-2. Technique: partition. Oracle: specification.
    /// The words said, each state's and verdict's, as decision 0310's
    /// journal records give them.
    #[test]
    fn every_state_and_verdict_has_its_word() {
        assert_eq!(
            STATES.map(State::word),
            ["unlocked", "locked", "finding the system"]
        );
        assert_eq!(
            [Verdict::Admitted, Verdict::Held, Verdict::Refused].map(Verdict::word),
            ["admitted", "held", "refused"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-2, REQ-PERIPHERAL-3, REQ-PERIPHERAL-15. Technique: property. Oracle: invariant.
        /// Over every state, origin, class and match: locking never admits
        /// what unlocking holds, a locked machine admits nothing new that a
        /// driver outside the hub, input and display families would take,
        /// and the search no driver outside the hub, input and storage
        /// families.
        #[test]
        fn locking_never_widens(
            class in any::<u8>(),
            counts in proptest::array::uniform5(0_usize..3),
            state in proptest::sample::select(STATES.to_vec()),
            origin in proptest::sample::select(ORIGINS.to_vec()),
        ) {
            let interface = interface(class, counts);
            let verdict = decide(state, origin, interface);
            if decide(State::Absent, origin, interface) == Verdict::Admitted
                && origin != Origin::WhileLocked
            {
                prop_assert_eq!(decide(State::Present, origin, interface), Verdict::Admitted);
            }
            if state == State::Absent
                && verdict == Verdict::Admitted
                && matches!(origin, Origin::New | Origin::WhileLocked)
            {
                prop_assert_eq!(interface.drivers.other + interface.drivers.storage, 0);
                if interface.drivers.input > 0 {
                    prop_assert_eq!(class, HID);
                }
            }
            // While the system is looked for, no driver but a hub's, an
            // input device's and a disk's -- a disk's only for what says it
            // is storage or a hub.
            if state == State::FindingTheSystem && verdict == Verdict::Admitted {
                prop_assert_eq!(interface.drivers.other + interface.drivers.display, 0);
                if interface.drivers.storage > 0 {
                    prop_assert!(class == MASS_STORAGE || class == HUB);
                }
            }
        }
    }
}
