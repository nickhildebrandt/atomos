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

use crate::machine::{NETWORK_MANAGER_UNIT, Subsystem};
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
    /// `atomos_init_interface::layers::kept` reads them from the drop-ins the memory
    /// module writes, which a test of the modules holds it to.
    #[must_use]
    pub const fn kept(self) -> u8 {
        self.logins_protected + self.services_guaranteed
    }
}

/// A service the machine must not lose to a shortage of memory, and what of
/// its memory is never reclaimed from it on a machine with a seat session:
/// the services named as the ones that must survive -- logind, the journal,
/// the network and the clock (measurement 0193), and not the console's
/// login, which no machine has (D-20261226-1715).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Survivor {
    /// Its unit: `systemd-logind.service`.
    pub unit: &'static str,
    /// What is kept for it, in mebibytes: what it held at most in
    /// measurement 0193 (run 5, its unit's `memory.peak`), rounded up to a
    /// power of two with at least a quarter of it to spare -- what it runs
    /// in does not grow with the machine.
    pub mebibytes: u32,
    /// What it is, for whoever reads the drop-in, as a sentence starts.
    pub what: &'static str,
}

/// The services that must survive on a machine whose links `subsystem`
/// owns, each kept what it runs in: the network is the service that owns
/// its links (decision 0338), never one the image does not carry.
#[must_use]
pub const fn survivors(subsystem: Subsystem) -> [Survivor; 5] {
    [
        Survivor {
            unit: LOGIND_UNIT,
            mebibytes: 4,
            what: "The logins' daemon",
        },
        Survivor {
            unit: JOURNALD_UNIT,
            mebibytes: 16,
            what: "The journal",
        },
        match subsystem {
            Subsystem::NetworkManager => Survivor {
                unit: crate::schema::networks::BACKEND_UNIT,
                mebibytes: 16,
                what: "The network",
            },
            // The atomos Network Manager, which owns the links under the
            // preview (decision 0338): measured in the preview router's QEMU
            // run on 2026-12-24 (atomos-build13, its claims held, a fixed way
            // out and a LAN it serves), its unit's `memory.peak` 3.1 MiB
            // (3,272,704 bytes; VmHWM 3,996 kB) -- 4 MiB by measurement 0193's
            // rule. Roadmap M21.52 measures it again beside NetworkManager.
            Subsystem::AtomosNetworkManager => Survivor {
                unit: NETWORK_MANAGER_UNIT,
                mebibytes: 4,
                what: "The network",
            },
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
            mebibytes: 8,
            what: "The clock's synchronising process",
        },
        Survivor {
            unit: crate::schema::time::STEERER_UNIT,
            mebibytes: 8,
            what: "The clock's steerer",
        },
    ]
}

/// systemd's daemon of the logins.
pub const LOGIND_UNIT: &str = "systemd-logind.service";

/// systemd's journal.
pub const JOURNALD_UNIT: &str = "systemd-journald.service";

/// The system bus, as Debian ships it.
pub const BUS_UNIT: &str = "dbus.service";

/// What the system bus keeps for one connection, queued to it and read
/// from it, each: 1 MiB, twice the most measured for any connection --
/// 530 141 bytes, the shell's on a desktop's session bus (measurement
/// 0171) -- and the largest message it takes. The bus stands out of the
/// killer's reach, so what it keeps for others is bounded by its limits
/// or by nothing (decision 0354, amended 2026-12-30; `bus::LIMITS` in
/// atomos-modules writes them).
pub const BUS_QUEUE: u32 = 1 << 20;

/// The connections of one account the system bus admits: 96, 1.6 times
/// the most one account held on a desktop's system bus, 61, the person at
/// its seat (measurement 0171's addendum of 2026-12-26).
pub const BUS_CONNECTIONS: u32 = 96;

/// All the connections the system bus admits: 192, 2.2 times the 86 that
/// desktop's system bus held.
pub const BUS_ALL_CONNECTIONS: u32 = 192;

/// Where a protected service's weight is said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Described {
    /// In the unit atomos writes from the program's description
    /// (`ProgramManifest::oom_score_adjust`), by the module that brings the
    /// unit in.
    ByAtomos,
    /// In a drop-in of the memory module's over the unit a package ships,
    /// read after every other drop-in of the unit's.
    ByItsPackage,
}

/// A service the kernel's out-of-memory killer never ends (decision 0354,
/// item 2; speed-r8's D-R8-1 (a)): one without which the machine, or the
/// way into it, is lost. Each of its processes weighs
/// [`OUT_OF_REACH`](atomos_program_manifest::OUT_OF_REACH), which the kernel
/// never picks -- or, where its unit bounds its memory itself,
/// [`WITHIN_ITS_BOUND`] ([`Protected::weight`]) -- and every child it starts
/// inherits it -- each a part of the same purpose (`docs/boot/exhaustion-attacks.md`, "The protected list").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    /// Its unit: `atomos-keyring.service`; a template's for each of its
    /// instances, `atomos-update-push-a@.service`.
    pub unit: String,
    /// What it is for, as a sentence starts: "The vault".
    pub what: &'static str,
    /// Where its weight is said.
    pub described: Described,
    /// Whether its unit bounds its memory itself (`MemoryMax=`): its weight
    /// is then [`WITHIN_ITS_BOUND`], so that its own bound still ends it, and
    /// its unit starts it again, where it outgrows the bound.
    pub bounded: bool,
}

impl Protected {
    /// The weight the kernel's killer weighs its processes by: out of its
    /// reach ([`OUT_OF_REACH`]) where no bound of the unit's own is set;
    /// [`WITHIN_ITS_BOUND`] where one is, since a group at its bound whose
    /// every process is out of reach leaves the killer nothing to end, and
    /// the process that asks for memory there retries its fault without end
    /// (the coordinator's ruling of 2026-12-31 on oomprotected's review, 1).
    ///
    /// [`OUT_OF_REACH`]: atomos_program_manifest::OUT_OF_REACH
    #[must_use]
    pub fn weight(&self) -> i16 {
        if self.bounded {
            WITHIN_ITS_BOUND
        } else {
            atomos_program_manifest::OUT_OF_REACH
        }
    }

    /// Whether its unit is a template's, whose instances run and the
    /// template never does.
    #[must_use]
    pub fn template(&self) -> bool {
        self.unit.ends_with("@.service")
    }
}

/// The weight of a service of the protected list whose unit bounds its
/// memory itself: the least the kernel's killer still takes, one above
/// [`OUT_OF_REACH`](atomos_program_manifest::OUT_OF_REACH). Its own bound's
/// killer then has it to end, and the machine's killer takes it only once
/// everything else at an ordinary weight is gone.
pub const WITHIN_ITS_BOUND: i16 = atomos_program_manifest::OUT_OF_REACH + 1;

/// A row of the protected list, and whether a machine configured so runs
/// its unit.
type Row = (Protected, fn(&Config) -> bool);

/// The protected list whole, by purpose -- the vault, sshd's host key,
/// logind, the journal, the bus, the network, storage and the update -- each
/// row with the configurations that run its unit.
fn rows() -> Vec<Row> {
    let row = |unit: &str,
               what: &'static str,
               described: Described,
               bounded: bool,
               runs: fn(&Config) -> bool| {
        (
            Protected {
                unit: unit.to_owned(),
                what,
                described,
                bounded,
            },
            runs,
        )
    };
    let mut rows: Vec<Row> = vec![
        row(
            crate::schema::vault::KEYRING_UNIT,
            "The vault",
            Described::ByAtomos,
            false,
            |config| config.vault_opened_at_boot().is_some(),
        ),
        row(
            &format!("{}.service", crate::expectations::SSH_HOST_KEY_AGENT),
            "sshd's host key, which every login is answered with",
            // The ssh module bounds the agent at 64 MiB (`MemoryMax=`).
            Described::ByAtomos,
            true,
            |config| config.ssh.is_some(),
        ),
        row(
            LOGIND_UNIT,
            "The logins' daemon",
            Described::ByItsPackage,
            false,
            |_| true,
        ),
        row(
            JOURNALD_UNIT,
            "The journal",
            Described::ByItsPackage,
            false,
            |_| true,
        ),
        row(
            BUS_UNIT,
            "The system bus",
            Described::ByItsPackage,
            false,
            |_| true,
        ),
        // The network: the service that owns its links (decision 0338), the
        // one `survivors` keeps -- NetworkManager's package unit, or the
        // atomos Network Manager's, which atomos writes.
        row(
            crate::schema::networks::BACKEND_UNIT,
            "The network",
            Described::ByItsPackage,
            false,
            |config| {
                !config.networks.is_empty() && Subsystem::of(config) == Subsystem::NetworkManager
            },
        ),
        row(
            NETWORK_MANAGER_UNIT,
            "The network",
            Described::ByAtomos,
            false,
            |config| {
                !config.networks.is_empty()
                    && Subsystem::of(config) == Subsystem::AtomosNetworkManager
            },
        ),
        row(
            crate::schema::storage::ZED,
            "Storage's response to what its pools go through",
            Described::ByItsPackage,
            false,
            // As the storage module starts it: a pool, and its file cache's share.
            |config| {
                config
                    .pools
                    .first()
                    .zip(config.file_cache_percent())
                    .is_some()
            },
        ),
    ];
    rows.extend(crate::schema::update::SLOTS.map(|slot| {
        row(
            &crate::schema::update::writer(slot),
            "The update, written into its slot",
            Described::ByAtomos,
            false,
            Config::receives_pushes,
        )
    }));
    rows
}

/// What the protected list holds on a machine configured as `config`: the
/// services of the list's rows it runs, in the list's order -- what its
/// modules weigh and its claims read back.
#[must_use]
pub fn protected(config: &Config) -> Vec<Protected> {
    rows()
        .into_iter()
        .filter(|(_, runs)| runs(config))
        .map(|(protected, _)| protected)
        .collect()
}

/// The row of the protected list that names `unit`, on any machine.
#[must_use]
pub fn listed(unit: &str) -> Option<Protected> {
    rows()
        .into_iter()
        .map(|(protected, _)| protected)
        .find(|protected| protected.unit == unit)
}

/// The weight the kernel's killer weighs `unit`'s processes by, where the
/// protected list names it on any machine ([`Protected::weight`]) -- what
/// the module that writes the unit from its program's description says in
/// it.
#[must_use]
pub fn weight_of(unit: &str) -> Option<i16> {
    listed(unit).map(|protected| protected.weight())
}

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
