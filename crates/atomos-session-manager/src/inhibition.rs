// SPDX-License-Identifier: Apache-2.0

//! The inhibitions the session holds (decision 0209): what an app asked to
//! be held off, by whom, why, and how logind is told of it -- the session's
//! own record, without a bus or a descriptor of its own.
//!
//! - **What is held off** is GTK's `GtkApplicationInhibitFlags` and
//!   gnome-session's `GsmInhibitorFlag`, bit for bit ([`Flags`]): the
//!   session's end, the switch to another person, suspend, idle and the
//!   automatic mounting of media. A request with no bit, or with a bit
//!   neither defines, holds nothing and is refused.
//! - **What logind is told** is atomos's own mapping, decision 0209's
//!   table ([`LOGIND`]): the session's end to `shutdown`, suspend to
//!   `sleep`, idle to `idle`, each as one `block` inhibitor per inhibition
//!   ([`Flags::logind`]). It is not gnome-session's, which takes one
//!   `sleep:shutdown` block for suspend alone and tells logind nothing of
//!   the session's end or of idle. The switch to another person and the
//!   mounting have no counterpart at logind and are the session's alone.
//! - **Who holds it** is the connection that asked, by its unique name on
//!   the session bus: only it gives it back, and all it holds goes when it
//!   leaves the bus -- an app's end, a crash among them.
//! - **How many** are bounded ([`Limits`]): a connection that asks for more
//!   than any app holds at once, or a bus that asks for more than a session
//!   holds, is refused rather than allowed to fill the machine's inhibitors.
//! - **Each is named by its cookie**, the number its holder gives back:
//!   never 0, which GTK reads as no inhibition, never one in use, counted
//!   on from the last and past the largest `u32` back to 1.

use std::collections::BTreeMap;

/// Decision 0209's table: what logind is asked to hold off for each flag
/// that has a counterpart there, in the order logind's `what` is written.
/// A flag on no line is the session's alone.
pub const LOGIND: [(Flags, &str); 3] = [
    (Flags::LOGOUT, "shutdown"),
    (Flags::SUSPEND, "sleep"),
    (Flags::IDLE, "idle"),
];

/// What an inhibition holds off: GTK's and gnome-session's bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Flags(u32);

impl Flags {
    /// The session's end: logout, power-off, restart (`LOGOUT`).
    pub const LOGOUT: Self = Self(1);
    /// The switch to another person's session (`SWITCH`).
    pub const SWITCH: Self = Self(2);
    /// The machine's suspend (`SUSPEND`).
    pub const SUSPEND: Self = Self(4);
    /// The session counted idle: the screen's dimming and blanking, the
    /// lock and the suspend that follow it (`IDLE`).
    pub const IDLE: Self = Self(8);
    /// The automatic mounting of media (gnome-session's `AUTOMOUNT`).
    pub const AUTOMOUNT: Self = Self(16);

    /// Every bit defined, in the order of their values.
    pub const ALL: [Self; 5] = [
        Self::LOGOUT,
        Self::SWITCH,
        Self::SUSPEND,
        Self::IDLE,
        Self::AUTOMOUNT,
    ];

    /// No bit.
    pub const NONE: Self = Self(0);

    /// The flags of `bits`, where every bit is one defined and one is set.
    #[must_use]
    pub fn of(bits: u32) -> Option<Self> {
        let defined = Self::ALL.iter().fold(0, |all, flag| all | flag.0);
        (bits != 0 && bits & !defined == 0).then_some(Self(bits))
    }

    /// The bits, as the bus carries them.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether any bit of `other` is set here too.
    #[must_use]
    pub const fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Both together.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// What logind is asked to hold off for them by [`LOGIND`], its
    /// `what` written as logind reads it (`shutdown:sleep:idle`, in that
    /// order): `None` where none of them has a counterpart at logind.
    #[must_use]
    pub fn logind(self) -> Option<String> {
        let words: Vec<&str> = LOGIND
            .into_iter()
            .filter(|(flag, _)| self.meets(*flag))
            .map(|(_, word)| word)
            .collect();
        (!words.is_empty()).then(|| words.join(":"))
    }
}

/// How many inhibitions are held at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// By one connection.
    pub per_holder: usize,
    /// By the whole session.
    pub per_session: usize,
    /// The longest application identifier, in bytes: the D-Bus
    /// Specification's bound of a bus name, which an identifier is.
    pub identifier: usize,
    /// The longest reason, in bytes.
    pub reason: usize,
}

impl Limits {
    /// The session's: 32 for a connection, more than any app holds at once
    /// -- the kit holds one for each of its reasons --, 256 for the
    /// session, a 255-byte identifier and a reason of 1 KiB, a sentence in
    /// any script.
    pub const SESSION: Self = Self {
        per_holder: 32,
        per_session: 256,
        identifier: 255,
        reason: 1024,
    };
}

/// One inhibition, as its app asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inhibition {
    /// The connection that holds it, by its unique name.
    pub holder: String,
    /// The app's identifier, as it gave it.
    pub application: String,
    /// Why, in the app's words.
    pub reason: String,
    /// What it holds off.
    pub flags: Flags,
    /// The X11 window it was asked for, as GTK gives it: 0 on Wayland.
    pub toplevel: u32,
}

atomos_error::error! {
    /// Why an inhibition was not held.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The flags name nothing, or a bit nobody defines.
        #[error("the flags {0:#x} name nothing an inhibition holds off")]
        Flags(u32),
        /// The identifier is longer than a bus name may be.
        #[error("the application identifier is longer than {0} bytes")]
        Identifier(usize),
        /// The reason is too long.
        #[error("the reason is longer than {0} bytes")]
        Reason(usize),
        /// The connection holds as many as it may.
        #[error("the connection already holds {0} inhibitions")]
        Holder(usize),
        /// The session holds as many as it may.
        #[error("the session already holds {0} inhibitions")]
        Session(usize),
        /// No inhibition has the cookie.
        #[error("no inhibition has the cookie {0}")]
        Unknown(u32),
        /// The inhibition is another connection's.
        #[error("the inhibition {0} is another connection's")]
        NotTheHolder(u32),
    }
}

/// The inhibitions held, by their cookies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    limits: Limits,
    /// The cookie handed out last.
    last: u32,
    /// The inhibitions, by their cookies.
    by_cookie: BTreeMap<u32, Inhibition>,
}

impl Held {
    /// Nothing held, within `limits`.
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            last: 0,
            by_cookie: BTreeMap::new(),
        }
    }

    /// Holds `inhibition`, and returns its cookie.
    ///
    /// # Errors
    ///
    /// [`Refusal`] where its identifier or reason is too long, or its holder
    /// or the session holds as many as they may.
    pub fn hold(&mut self, inhibition: Inhibition) -> Result<u32, Refusal> {
        if inhibition.application.len() > self.limits.identifier {
            return Err(Refusal::Identifier(self.limits.identifier));
        }
        if inhibition.reason.len() > self.limits.reason {
            return Err(Refusal::Reason(self.limits.reason));
        }
        if self.by_cookie.len() >= self.limits.per_session {
            return Err(Refusal::Session(self.by_cookie.len()));
        }
        let by_holder = self
            .by_cookie
            .values()
            .filter(|held| held.holder == inhibition.holder)
            .count();
        if by_holder >= self.limits.per_holder {
            return Err(Refusal::Holder(by_holder));
        }
        let cookie = self.next_cookie();
        self.by_cookie.insert(cookie, inhibition);
        self.last = cookie;
        Ok(cookie)
    }

    /// The next cookie free after the last: never 0, never one held. One
    /// is always free, as the session holds fewer than `u32::MAX`.
    fn next_cookie(&self) -> u32 {
        let mut cookie = self.last;
        loop {
            cookie = cookie.checked_add(1).unwrap_or(1);
            if !self.by_cookie.contains_key(&cookie) {
                return cookie;
            }
        }
    }

    /// Lets go of the inhibition `cookie`, which `holder` asks to give
    /// back, and returns it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unknown`] where none has the cookie,
    /// [`Refusal::NotTheHolder`] where it is another connection's.
    pub fn give_back(&mut self, cookie: u32, holder: &str) -> Result<Inhibition, Refusal> {
        match self.by_cookie.get(&cookie) {
            None => Err(Refusal::Unknown(cookie)),
            Some(held) if held.holder != holder => Err(Refusal::NotTheHolder(cookie)),
            Some(_) => self
                .by_cookie
                .remove(&cookie)
                .ok_or(Refusal::Unknown(cookie)),
        }
    }

    /// Lets go of every inhibition `holder` held, as it left the bus, and
    /// returns them by their cookies, in their order.
    pub fn left(&mut self, holder: &str) -> Vec<(u32, Inhibition)> {
        let (gone, kept) = std::mem::take(&mut self.by_cookie)
            .into_iter()
            .partition(|(_, held)| held.holder == holder);
        self.by_cookie = kept;
        gone.into_iter().collect()
    }

    /// The inhibition `cookie`, where it is held.
    #[must_use]
    pub fn get(&self, cookie: u32) -> Option<&Inhibition> {
        self.by_cookie.get(&cookie)
    }

    /// Every inhibition held, by its cookie, in their order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &Inhibition)> {
        self.by_cookie.iter().map(|(cookie, held)| (*cookie, held))
    }

    /// The cookies of every inhibition that holds off any of `flags`.
    #[must_use]
    pub fn holding(&self, flags: Flags) -> Vec<u32> {
        self.iter()
            .filter(|(_, held)| held.flags.meets(flags))
            .map(|(cookie, _)| cookie)
            .collect()
    }

    /// Whether any inhibition holds off any of `flags`.
    #[must_use]
    pub fn inhibits(&self, flags: Flags) -> bool {
        self.by_cookie.values().any(|held| held.flags.meets(flags))
    }

    /// What the inhibitions hold off together.
    #[must_use]
    pub fn inhibited(&self) -> Flags {
        self.by_cookie
            .values()
            .fold(Flags::NONE, |all, held| all.union(held.flags))
    }
}

#[cfg(test)]
mod tests {
    //! The cookie's wrap past `u32::MAX`, which a test of the public
    //! interface would need four billion inhibitions to reach, and the
    //! session's bound, held to smaller limits than a session's.

    use super::{Flags, Held, Inhibition, Limits, Refusal};

    fn asked(holder: &str) -> Inhibition {
        Inhibition {
            holder: holder.to_owned(),
            application: "de.ts13.atomos.Files".to_owned(),
            reason: "Copying".to_owned(),
            flags: Flags::LOGOUT,
            toplevel: 0,
        }
    }

    /// Verifies: R23.15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_cookie_after_the_largest_is_the_first_free_past_zero() {
        // Boundary: the counter at u32::MAX wraps to 1, never 0, and passes
        // over a cookie still held.
        let mut held = Held::new(Limits::SESSION);
        assert_eq!(held.hold(asked(":1.1")), Ok(1));
        held.last = u32::MAX - 1;
        assert_eq!(held.hold(asked(":1.1")), Ok(u32::MAX));
        assert_eq!(held.hold(asked(":1.1")), Ok(2));
    }

    /// Verifies: R23.15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_session_holds_no_more_than_its_bound_whoever_asks() {
        // Boundary: the bound's last inhibition held, the one past it
        // refused, though its holder holds none.
        let mut held = Held::new(Limits {
            per_holder: 2,
            per_session: 3,
            ..Limits::SESSION
        });
        for holder in [":1.1", ":1.1", ":1.2"] {
            assert!(held.hold(asked(holder)).is_ok(), "{holder}");
        }
        assert_eq!(held.hold(asked(":1.3")), Err(Refusal::Session(3)));
    }

    /// Verifies: R23.15. Technique: exhaustive. Oracle: specification.
    #[test]
    fn logind_s_table_is_decision_0209_s_one_line_a_flag() {
        // Decision 0209's table, line for line: the session's end, suspend
        // and idle each one line, so that a flag's line goes alone where
        // the table changes.
        assert_eq!(
            super::LOGIND,
            [
                (Flags::LOGOUT, "shutdown"),
                (Flags::SUSPEND, "sleep"),
                (Flags::IDLE, "idle"),
            ]
        );
    }
}
