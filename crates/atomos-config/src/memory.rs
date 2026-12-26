// SPDX-License-Identifier: Apache-2.0

//! What the logins of a machine may hold of its memory, and what of it is
//! kept for its services (Q-229; measurements 0052 and 0193).
//!
//! **The purpose** is one and the same on every machine: no login takes the
//! machine's services down. A login that wrote what does not compress to
//! `/tmp` and `/dev/shm` took a machine of 1 GiB down, the kernel killing
//! NetworkManager, the clock and the console for it, and the files that
//! caused it stayed (measurement 0052). So everything the logins hold
//! together is bounded below the machine's memory -- in memory and in swap
//! together, as swap in memory is memory too and no smaller for what does
//! not compress -- and each login is bounded below that, so that one which
//! fills what it may hold meets its own bound first and the kernel picks
//! what to kill among its processes alone.
//!
//! **What the bound is** follows from what the machine runs, which its
//! configuration says (Q-340: tuned per image; Q-465: a session at its seat
//! is what a configuration declares, never a label) -- by one fact, whether
//! it has a session at its seat ([`SeatSession`]), a desktop session or a
//! kiosk:
//!
//! - **Without a seat session** every login together holds a quarter of the
//!   memory, none of it in swap ([`Shares::WITHOUT_SEAT_SESSION`]).
//! - **With a seat session** the session runs as logins do -- a desktop's
//!   compositor, the session's services and every app, a kiosk's compositor
//!   and its page or program, in `user.slice`: a kiosk's program in its
//!   account's slice there, as a person's programs are in theirs
//!   (D-20261223-0720-3). A quarter starved it: the kernel killed the
//!   Calculator and the compositor kept the windows of apps that had stopped
//!   (QA, 2026-12-22). There, the logins together may hold everything but
//!   **the services' floor** -- the kernel's own memory and the services' --
//!   three fifths in memory and three twentieths more in swap, which
//!   compressed memory serves; the services are guaranteed what they run in
//!   (`memory.min`), and the logins are protected against the machine's own
//!   background work (`memory.low`) ([`Shares::WITH_SEAT_SESSION`],
//!   measurement 0193).
//!
//! On both, each login -- an SSH login among them, a person's own -- holds a
//! fifth at most, none of it in swap, with a `/tmp`, a `/var/tmp` and a
//! `/dev/shm` of its own of a tenth each; and each account -- its logins and
//! its own service manager together -- a quarter, none of it in swap, but
//! each account the seat session runs its programs as
//! ([`SeatSession::accounts`]), which holds what every login together may,
//! protected as they are.
//!
//! Every share is a whole percentage of the memory the kernel says the
//! machine has, which systemd and the kernel work out on the machine itself:
//! an image is built before anybody knows the machine it will run on.

use std::fmt;

use crate::schema::Config;
use crate::seat::SeatSession;

/// What a machine's logins may hold of its memory, and what is kept for its
/// services: each a whole percentage of `MemTotal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shares {
    /// Each of a login's own `/tmp`, `/var/tmp` and `/dev/shm`: a tmpfs in
    /// its namespace.
    pub directory: u8,
    /// Each login, its scope: what its processes hold and what they wrote in
    /// memory, none of it in swap.
    pub login: u8,
    /// Each account, its slice -- every login of it and its own service
    /// manager, which a login can start a unit in -- none of it in swap:
    /// above what a login holds, so that a login that fills what it may hold
    /// meets its own bound first, and the kernel kills among its processes
    /// rather than its account's manager (measurement 0052). An account a
    /// seat session runs its programs as is not held to it: it holds what
    /// every login together does.
    pub account: u8,
    /// Every login together, `user.slice`, in memory (`memory.max`).
    pub logins: u8,
    /// Of what every login together holds, how much may be in swap
    /// (`memory.swap.max`).
    pub logins_swapped: u8,
    /// What of every login's memory together is protected from the
    /// machine's own background work (`memory.low`): reclaimed only once
    /// nothing unprotected is left.
    pub logins_protected: u8,
    /// What the services together are guaranteed, `system.slice`
    /// (`memory.min`): not reclaimed from them while they hold no more.
    pub services_guaranteed: u8,
}

impl Shares {
    /// A machine without a seat session: every login together holds a
    /// quarter, none of it in swap (measurement 0052).
    pub const WITHOUT_SEAT_SESSION: Self = Self {
        directory: 10,
        login: 20,
        account: 25,
        logins: 25,
        logins_swapped: 0,
        logins_protected: 0,
        services_guaranteed: 0,
    };

    /// A machine with a seat session, a desktop session or a kiosk: the
    /// session runs as logins do, and every login together may hold all but
    /// the services' floor (measurement 0193).
    pub const WITH_SEAT_SESSION: Self = Self {
        directory: 10,
        login: 20,
        account: 25,
        logins: 60,
        logins_swapped: 15,
        logins_protected: 30,
        services_guaranteed: 8,
    };

    /// Every set of shares a machine is held to, the one [`Shares::of`]
    /// gives among them.
    pub const ALL: [Self; 2] = [Self::WITHOUT_SEAT_SESSION, Self::WITH_SEAT_SESSION];

    /// The shares `config`'s machine is held to: whether it has a seat
    /// session decides, and nothing else (Q-465).
    #[must_use]
    pub fn of(config: &Config) -> Self {
        match SeatSession::of(config) {
            Some(_) => Self::WITH_SEAT_SESSION,
            None => Self::WITHOUT_SEAT_SESSION,
        }
    }

    /// The set of shares `said` prints as ([`fmt::Display`]), as a build's
    /// step carries them: `None` for text no set prints as.
    #[must_use]
    pub fn said(said: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|shares| shares.to_string() == said)
    }

    /// The services' floor: what no login may take, in memory or in swap --
    /// the kernel's own memory and the services'.
    #[must_use]
    pub const fn floor(self) -> u8 {
        100 - self.logins - self.logins_swapped
    }

    /// What the slices these shares bound keep of the memory beside the
    /// base and the workload, which the workload's bound leaves room for
    /// (decision 0152 as amended 2026-12-26): for each slice the greater of
    /// what is guaranteed it and what is protected for it -- the logins'
    /// protection and the services' guarantee -- as
    /// `atomos_init::layers::kept` reads them from the drop-ins the memory
    /// module writes, which a test of the modules holds it to.
    #[must_use]
    pub const fn kept(self) -> u8 {
        self.logins_protected + self.services_guaranteed
    }
}

/// A service the machine must not lose to a shortage of memory, and what of
/// its memory is never reclaimed from it on a machine with a seat session:
/// the services named as the ones that must survive -- logind, the journal,
/// the network, the clock and the console (measurement 0193).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Survivor {
    /// Its unit, or the template every instance of it is: `getty@.service`.
    pub unit: &'static str,
    /// The slice its instances are in, where that is neither
    /// `system.slice` itself nor a layer of the base, each of which keeps
    /// what it is guaranteed already -- `system.slice` its share, a base
    /// layer the base's floor (decision 0152): what is kept for a unit is
    /// bounded by what is kept for the slice it is in.
    pub slice: Option<&'static str>,
    /// What is kept for it, in mebibytes: what it held at most in
    /// measurement 0193 (run 5, its unit's `memory.peak`), rounded up to a
    /// power of two with at least a quarter of it to spare -- what it runs
    /// in does not grow with the machine.
    pub mebibytes: u32,
    /// The most instances of it that run at once: one for a unit; for a
    /// template, what starts them -- logind's six consoles (`NAutoVTs=`),
    /// the one serial console the kernel's command line names. Its slice
    /// is kept as much for each.
    pub instances: u32,
    /// What it is, for whoever reads the drop-in, as a sentence starts.
    pub what: &'static str,
}

/// The services that must survive, each kept what it runs in.
pub const SURVIVORS: [Survivor; 7] = [
    Survivor {
        unit: "systemd-logind.service",
        slice: None,
        mebibytes: 4,
        instances: 1,
        what: "The logins' daemon",
    },
    Survivor {
        unit: "systemd-journald.service",
        slice: None,
        mebibytes: 16,
        instances: 1,
        what: "The journal",
    },
    Survivor {
        unit: "NetworkManager.service",
        slice: None,
        mebibytes: 16,
        instances: 1,
        what: "The network",
    },
    // The clock: the time service's two processes that keep it (decision
    // 0207), the synchronising process and the steerer that alone sets it
    // -- not its waiter, which ends once the clock is set, nor its server,
    // which keeps other machines' clocks and not this one's. Not measured
    // yet: measurement 0193 measured chrony, 4.0 MiB for one process that
    // did both; each is kept that budget until a run of its own measures
    // it.
    Survivor {
        unit: crate::schema::time::SYNCHRONISER_UNIT,
        slice: None,
        mebibytes: 8,
        instances: 1,
        what: "The clock's synchronising process",
    },
    Survivor {
        unit: crate::schema::time::STEERER_UNIT,
        slice: None,
        mebibytes: 8,
        instances: 1,
        what: "The clock's steerer",
    },
    Survivor {
        unit: "getty@.service",
        slice: Some("system-getty.slice"),
        mebibytes: 4,
        instances: 6,
        what: "The console",
    },
    Survivor {
        unit: "serial-getty@.service",
        slice: Some("system-serial\\x2dgetty.slice"),
        mebibytes: 4,
        instances: 1,
        what: "The serial console",
    },
];

/// Each share by its name, as a build's step carries them: `directory 10%,
/// login 20%, ...`.
impl fmt::Display for Shares {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "directory {}%, login {}%, account {}%, logins {}%, swapped {}%, protected {}%, \
             guaranteed {}%",
            self.directory,
            self.login,
            self.account,
            self.logins,
            self.logins_swapped,
            self.logins_protected,
            self.services_guaranteed
        )
    }
}
