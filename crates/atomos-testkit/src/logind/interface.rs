// SPDX-License-Identifier: Apache-2.0

//! The members of logind's interface the stand-in answers and sends, each
//! with its signature: a part of systemd 257's, as
//! `org.freedesktop.login1(5)` lists it -- which the oracle test
//! `the_stand_in_s_interface_is_systemd_s` holds it to.

use super::{MANAGER, SEAT, SESSION, USER};

/// A member of logind's interface: a method, a signal or a property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Member {
    /// A method: the signature of its arguments and of its answer.
    Method {
        /// The interface it is of.
        interface: &'static str,
        /// Its name.
        name: &'static str,
        /// Its arguments' signature.
        input: &'static str,
        /// Its answer's signature.
        output: &'static str,
    },
    /// A signal: the signature of its body.
    Signal {
        /// The interface it is of.
        interface: &'static str,
        /// Its name.
        name: &'static str,
        /// Its body's signature.
        signature: &'static str,
    },
    /// A property: the signature of its value.
    Property {
        /// The interface it is of.
        interface: &'static str,
        /// Its name.
        name: &'static str,
        /// Its value's signature.
        signature: &'static str,
    },
}

/// Every member the stand-in answers or sends.
pub const INTERFACE: &[Member] = &[
    Member::Method {
        interface: MANAGER,
        name: "GetSession",
        input: "s",
        output: "o",
    },
    Member::Method {
        interface: MANAGER,
        name: "GetSessionByPID",
        input: "u",
        output: "o",
    },
    Member::Method {
        interface: MANAGER,
        name: "GetUser",
        input: "u",
        output: "o",
    },
    Member::Method {
        interface: MANAGER,
        name: "ListInhibitors",
        input: "",
        output: "a(ssssuu)",
    },
    Member::Method {
        interface: MANAGER,
        name: "Inhibit",
        input: "ssss",
        output: "h",
    },
    Member::Method {
        interface: MANAGER,
        name: "Suspend",
        input: "b",
        output: "",
    },
    Member::Signal {
        interface: MANAGER,
        name: "SessionNew",
        signature: "so",
    },
    Member::Signal {
        interface: MANAGER,
        name: "PrepareForSleep",
        signature: "b",
    },
    Member::Property {
        interface: MANAGER,
        name: "Docked",
        signature: "b",
    },
    Member::Property {
        interface: MANAGER,
        name: "LidClosed",
        signature: "b",
    },
    Member::Property {
        interface: MANAGER,
        name: "BlockInhibited",
        signature: "s",
    },
    Member::Property {
        interface: MANAGER,
        name: "BlockWeakInhibited",
        signature: "s",
    },
    Member::Property {
        interface: MANAGER,
        name: "DelayInhibited",
        signature: "s",
    },
    Member::Method {
        interface: SEAT,
        name: "SwitchTo",
        input: "u",
        output: "",
    },
    Member::Property {
        interface: SEAT,
        name: "Id",
        signature: "s",
    },
    Member::Property {
        interface: USER,
        name: "Display",
        signature: "(so)",
    },
    Member::Method {
        interface: SESSION,
        name: "Lock",
        input: "",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "Unlock",
        input: "",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "SetIdleHint",
        input: "b",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "SetLockedHint",
        input: "b",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "TakeControl",
        input: "b",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "TakeDevice",
        input: "uu",
        output: "hb",
    },
    Member::Method {
        interface: SESSION,
        name: "ReleaseDevice",
        input: "uu",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "PauseDeviceComplete",
        input: "uu",
        output: "",
    },
    Member::Method {
        interface: SESSION,
        name: "SetBrightness",
        input: "ssu",
        output: "",
    },
    Member::Signal {
        interface: SESSION,
        name: "PauseDevice",
        signature: "uus",
    },
    Member::Signal {
        interface: SESSION,
        name: "ResumeDevice",
        signature: "uuh",
    },
    Member::Signal {
        interface: SESSION,
        name: "Lock",
        signature: "",
    },
    Member::Signal {
        interface: SESSION,
        name: "Unlock",
        signature: "",
    },
    Member::Property {
        interface: SESSION,
        name: "Id",
        signature: "s",
    },
    Member::Property {
        interface: SESSION,
        name: "VTNr",
        signature: "u",
    },
    Member::Property {
        interface: SESSION,
        name: "Seat",
        signature: "(so)",
    },
    Member::Property {
        interface: SESSION,
        name: "Class",
        signature: "s",
    },
    Member::Property {
        interface: SESSION,
        name: "Active",
        signature: "b",
    },
    Member::Property {
        interface: SESSION,
        name: "IdleHint",
        signature: "b",
    },
    Member::Property {
        interface: SESSION,
        name: "IdleSinceHint",
        signature: "t",
    },
    Member::Property {
        interface: SESSION,
        name: "IdleSinceHintMonotonic",
        signature: "t",
    },
    Member::Property {
        interface: SESSION,
        name: "LockedHint",
        signature: "b",
    },
];
