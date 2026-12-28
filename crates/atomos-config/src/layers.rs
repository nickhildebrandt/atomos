// SPDX-License-Identifier: Apache-2.0

//! The layers a machine's services stand in, and the slice each layer runs
//! in (decision 0152).
//!
//! What a machine provides at a lower layer -- its clock, its storage, its
//! network, its keys, the agent that looks after it -- never depends on what
//! runs above it: k3s, databases, applications, a kiosk's browser (the
//! owner's principle of 2026-12-20, F11 generalised). The rule is the same
//! on every machine, with no case for a router or a server; a machine whose
//! upper layer is empty has an empty slice, and nothing changes.
//!
//! Each layer is a slice of systemd's, and the slices are one tree:
//! `base.slice`, with a child for each base layer above the clock, and
//! `workload.slice` beside it. What protects the base is said on the slices
//! and nowhere else (the `layers` module), and what is protected is the
//! slice, not a service: a unit is placed in its layer where it is written,
//! by a [`Layer`] the unit module's builder takes and says as `Slice=`.
//!
//! **A unit is in the workload unless it is declared in the base.**
//! Protection is a privilege, and a privilege is declared: a service the
//! operator declares, or one nobody placed, is limited and unprotected, never
//! the other way round. The units atomos writes in the base each declare
//! their layer, and a test holds every unit any example writes to the layer
//! decision 0152 assigns it.

/// A layer of a machine's services, the lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// The clock the machine keeps before any network: the real-time
    /// clock, the time saved, the build's epoch, and the hypervisor's clock
    /// where the machine is a guest.
    Clock,
    /// Pools, their import and keys, and what looks after them.
    Storage,
    /// The firewall, the links, addresses, routes, the resolver, DHCP and
    /// the clock taken from the network.
    Network,
    /// The vault and the keyring, and what holds the machine's identity.
    Trust,
    /// What looks after the machine: logins over SSH, telemetry, updates,
    /// backups, its health.
    Agent,
    /// Everything above the base: the operator's services, k3s, databases,
    /// the plane, a kiosk.
    Workload,
}

impl Layer {
    /// Every layer, the lowest first.
    pub const ALL: [Self; 6] = [
        Self::Clock,
        Self::Storage,
        Self::Network,
        Self::Trust,
        Self::Agent,
        Self::Workload,
    ];

    /// The slice its units run in: a child of [`BASE`] for each base layer
    /// above the clock -- systemd reads a dash in a slice's name as a step
    /// down its tree -- and [`WORKLOAD`].
    #[must_use]
    pub fn slice(self) -> &'static str {
        match self {
            Self::Clock => BASE,
            Self::Storage => "base-storage.slice",
            Self::Network => "base-network.slice",
            Self::Trust => "base-trust.slice",
            Self::Agent => "base-agent.slice",
            Self::Workload => WORKLOAD,
        }
    }

    /// The word the layer is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Clock => "clock",
            Self::Storage => "storage",
            Self::Network => "network",
            Self::Trust => "trust",
            Self::Agent => "agent",
            Self::Workload => "workload",
        }
    }

    /// Whether it is part of the base, which the machine protects.
    #[must_use]
    pub fn is_base(self) -> bool {
        self != Self::Workload
    }
}

/// The slice the base runs in, and protects: its floor of memory is said
/// here, and every base layer's slice is a child of it.
pub const BASE: &str = "base.slice";

/// The slice everything above the base runs in, and is limited in.
pub const WORKLOAD: &str = "workload.slice";

/// The service manager's group, PID 1's: a scope of the root systemd keeps
/// it in, beside the slices.
pub const MANAGER: &str = "init.scope";

/// The least of the machine's memory the base's floor is, in bytes: what
/// the measured base of a machine of one service needs, with room
/// (measurement 0140). `atomos_init::layers` works the floor out at every
/// start, and a test holds the two to the same numbers.
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the base's floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The share of the memory the base's floor is, between [`FLOOR_LEAST`]
/// and [`FLOOR_MOST`]: one part in this many.
pub const FLOOR_PARTS: u64 = 8;

/// The room kept beside the base and the workload for the kernel and
/// everything else, at least: one part of the memory in this many.
pub const HEADROOM_PARTS: u64 = 20;

/// The room kept besides, at least, where the memory is large enough:
/// 1 GiB, or a quarter of the memory, whichever is less.
pub const HEADROOM_LEAST: u64 = 1 << 30;

/// The base's share of the processors when they are busy, against
/// [`WORKLOAD_CPU`] (`CPUWeight=`): ten times the workload's, which kept a
/// base service at its whole pace beside a workload that took every
/// processor (measurement 0140).
pub const BASE_CPU: u16 = 1000;

/// The workload's share of the processors when they are busy: systemd's
/// default, said.
pub const WORKLOAD_CPU: u16 = 100;

/// The service manager's share of the processors when they are busy: the
/// base's. Every unit's start goes through PID 1, the base's own among
/// them, and a fork bomb above leaves PID 1 every orphan to reap: at
/// systemd's default, beside the workload's, PID 1 waited a median 5.9
/// seconds of each minute's storm for a processor, at the base's share 1.6
/// seconds, on the built image too. The base's starts followed less firmly:
/// past 2 seconds 19 of 228 became 15 of 348 (p = 0.04), past 5 seconds 4
/// became 1 (p = 0.08), each guest's first storm left out; the built image
/// had 6 of 335 past 5 seconds, and 2 storms of 36 failed whole in the test
/// console's lock. The base itself ran as much (measurement 0491).
pub const MANAGER_CPU: u16 = BASE_CPU;

/// The workload's swap is one part of the memory in this many
/// (`atomos_init::layers`).
pub const SWAP_PARTS: u64 = 8;

/// The workload is throttled one part of the memory in this many below its
/// bound.
pub const THROTTLE_PARTS: u64 = 20;

/// Where `atomos-init` lays the base's floor over its slice, for one boot
/// (`atomos_init::layers::BASE_MEMORY`, held equal by a test).
pub const BASE_MEMORY: &str = "/run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where `atomos-init` lays the workload's bounds over its slice, for one
/// boot (`atomos_init::layers::WORKLOAD_MEMORY`).
pub const WORKLOAD_MEMORY: &str = "/run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// Where the image carries the text of [`BASE_MEMORY`], as the unit module
/// writes it, its numbers left for `atomos-init` to fill in
/// (`atomos_init::layers::BASE_MEMORY_TEXT`).
pub const BASE_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/base-memory.conf";

/// Where the image carries the text of [`WORKLOAD_MEMORY`], its numbers
/// left for `atomos-init` (`atomos_init::layers::WORKLOAD_MEMORY_TEXT`).
pub const WORKLOAD_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/workload-memory.conf";

/// What one process of a fork bomb holds of the workload's memory, in
/// bytes, held at 280 KiB (measurement 0432;
/// `atomos_init::layers::PROCESS_COST`, held equal by a test).
pub const PROCESS_COST: u64 = 280 << 10;

/// The workload's bound of tasks holds as many processes as one part in
/// this many of its throttle does, each at [`PROCESS_COST`]
/// (`atomos_init::layers::TASKS_OF_THE_THROTTLE`).
pub const TASKS_OF_THE_THROTTLE: u64 = 2;

/// The most process IDs the kernel gives out, which every image's kernel
/// command line sets before the first program starts
/// (`atomos_engine::deliver`'s `sysctl.kernel.pid_max=`): the limit of a
/// 64-bit kernel, 2^22, and the value systemd's own [`PID_MAX_CONF`] sets
/// again once `systemd-sysctl` runs. Set only there, a share of tasks
/// systemd worked out before that run was one of the kernel's first
/// `pid_max`, 32,768, and one worked out after it one of
/// `kernel.threads-max`: on a machine of more than about 4 GiB, two bounds
/// of one slice (the breakwaits review, 2026-12-26).
pub const PID_MAX: u64 = 1 << 22;

/// systemd's own file of `sysctl.d` that sets [`PID_MAX`] again.
pub const PID_MAX_CONF: &str = "/usr/lib/sysctl.d/50-pid-max.conf";

/// Where the image declares its units and the drop-ins over them, whose
/// top-level slices' floors and protections the workload's bound leaves
/// room for (`atomos_init::layers::UNITS` and `atomos_init::layers::kept`).
pub const UNITS: &str = "/etc/systemd/system";

/// Whether what `unit` keeps of the memory is one of what the workload's
/// bound leaves room for: a top-level slice beside the base and the
/// workload -- a slice whose name holds no dash, which would put it a step
/// down the tree (systemd.slice(5)), nor names the base's or the
/// workload's -- as `atomos_init::layers::kept` reads the image's drop-ins.
/// What such a slice keeps is a share of the memory, which grows with the
/// machine as the bound does; a size there `atomos-init` refuses at every
/// start, so a build refuses to write one (the review of 2026-12-26).
#[must_use]
pub fn kept_beside(unit: &str) -> bool {
    unit.strip_suffix(".slice")
        .is_some_and(|name| !name.contains('-') && unit != BASE && unit != WORKLOAD)
}

/// The workload's bound on a machine of `total` bytes whose image's slices
/// beside the base and the workload keep `kept` percent of it: decision
/// 0152's rule as `atomos_init::layers::of` works it out at every start --
/// the memory less the base's floor, the room kept with the workload's swap,
/// and what those slices keep -- for what a build reckons before any machine
/// is known (`crate::requirements`). A test of the modules holds the two to
/// the same byte.
#[must_use]
pub fn workload_most(total: u64, kept: u8) -> u64 {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let room = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter)) + swap;
    let kept = total / 100 * u64::from(kept) + total % 100 * u64::from(kept) / 100;
    total
        .saturating_sub(floor)
        .saturating_sub(room)
        .saturating_sub(kept)
}

/// The workload's bound of tasks on a machine of `total` bytes whose
/// image's slices beside the base and the workload keep `kept` percent of
/// it: as many processes as [`TASKS_OF_THE_THROTTLE`] of its throttle hold,
/// each at [`PROCESS_COST`], and one at the least -- what
/// `atomos_init::layers::of` lays at every start, for what a build reckons
/// before any machine is known. A test of the modules holds the two equal.
#[must_use]
pub fn workload_tasks(total: u64, kept: u8) -> u64 {
    let high = workload_most(total, kept).saturating_sub(total / THROTTLE_PARTS);
    (high / TASKS_OF_THE_THROTTLE / PROCESS_COST).max(1)
}

/// The settings of a unit for which systemd 257's executor, while it sets
/// the unit up, forks a helper into the unit's group beside itself and
/// ends it before it goes on: `(sd-mkuserns)` for each execution directory,
/// to learn whether its file system maps IDs (src/core/exec-invoke.c:2700,
/// src/basic/namespace-util.c:354); `(sd-userns)` for `PrivateUsers=`
/// (exec-invoke.c:2165); `(sd-pidns-child)` for `PrivatePIDs=`
/// (exec-invoke.c:2348); and `(sd-mkdcreds)` for a credential
/// (src/core/exec-credential.c:1061).
pub const FORKED_FOR: [&str; 12] = [
    "RuntimeDirectory",
    "StateDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "PrivateUsers",
    "PrivatePIDs",
    "LoadCredential",
    "LoadCredentialEncrypted",
    "SetCredential",
    "SetCredentialEncrypted",
    "ImportCredential",
];

/// The tasks a unit's start holds at once where a setting of
/// [`FORKED_FOR`] has the executor fork its helper: the executor, which
/// becomes the program, and the helper beside it.
pub const HELPED_START: u64 = 2;

/// The most tasks a unit's start holds at once in its group before its
/// program runs, its settings' last values given by `last`: the executor,
/// which becomes the program; its helper, where a setting of [`FORKED_FOR`]
/// is on ([`HELPED_START`]); and the `(sd-pam)` that stays beside the
/// program where it says `PAMName=` (src/core/exec-invoke.c:1186). A
/// `TasksMax=` below it fails the start with EAGAIN at every attempt,
/// before the program runs.
#[must_use]
pub fn start_tasks(last: impl Fn(&str) -> Option<String>) -> u64 {
    let on = |key: &str| {
        last(key).is_some_and(|value| !matches!(value.trim(), "" | "no" | "false" | "off" | "0"))
    };
    let alone = if FORKED_FOR.iter().any(|key| on(key)) {
        HELPED_START
    } else {
        1
    };
    alone + u64::from(on("PAMName"))
}

#[cfg(test)]
mod tests {
    use super::{BASE, Layer, WORKLOAD};

    /// Requirement: decision 0152 §1 -- six layers, each a slice; every
    /// base layer above the clock a child of `base.slice`, as systemd
    /// reads a dash in a slice's name. Technique: exhaustive over
    /// [`Layer::ALL`]. Oracle: systemd.slice(5)'s naming of a child slice.
    #[test]
    fn each_base_layer_but_the_clock_is_a_child_of_the_base_slice() {
        for layer in Layer::ALL {
            let slice = layer.slice();
            match layer {
                Layer::Clock => assert_eq!(slice, BASE),
                Layer::Workload => assert_eq!(slice, WORKLOAD),
                _ => assert_eq!(slice, format!("base-{}.slice", layer.word()), "{layer:?}"),
            }
            assert_eq!(layer.is_base(), layer != Layer::Workload, "{layer:?}");
        }
        let words: Vec<&str> = Layer::ALL.iter().map(|layer| layer.word()).collect();
        assert_eq!(
            words,
            ["clock", "storage", "network", "trust", "agent", "workload"]
        );
    }

    /// Requirement: decision 0152 as amended 2026-12-26 -- what the
    /// workload's bound leaves room for is what the top-level slices beside
    /// the base and the workload keep. Technique: equivalence partitioning
    /// of unit names -- top-level slices, the base's and the workload's,
    /// slices a step down, the root slice, other kinds of unit. Oracle:
    /// systemd.slice(5), a dash a step down the tree.
    #[test]
    fn what_is_kept_beside_is_a_top_level_slice_other_than_the_base_and_the_workload() {
        for unit in ["user.slice", "system.slice", "machine.slice", "kiosk.slice"] {
            assert!(super::kept_beside(unit), "{unit}");
        }
        for unit in [
            BASE,
            WORKLOAD,
            "base-agent.slice",
            "user-.slice",
            "user-1000.slice",
            "-.slice",
            "ssh.service",
            "session-.scope",
            "user.slice.d",
        ] {
            assert!(!super::kept_beside(unit), "{unit}");
        }
    }

    /// Verifies: REQ-BOOT-215. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_start_holds_the_executor_its_helper_and_pam_s_process_as_its_settings_say() {
        // systemd 257's executor alone; with a helper for an execution
        // directory, a private user or PID namespace or a credential;
        // with PAM's process beside it -- and a setting turned off, or a
        // list emptied, forks nothing.
        let holds = |settings: &[(&'static str, &'static str)]| {
            super::start_tasks(|key| {
                settings
                    .iter()
                    .rev()
                    .find(|(set, _)| *set == key)
                    .map(|(_, value)| (*value).to_owned())
            })
        };
        assert_eq!(holds(&[]), 1);
        assert_eq!(
            holds(&[("ExecStart", "/bin/true"), ("PrivateNetwork", "yes")]),
            1
        );
        for key in super::FORKED_FOR {
            assert_eq!(holds(&[(key, "yes")]), super::HELPED_START, "{key}");
        }
        assert_eq!(holds(&[("StateDirectory", "bluetooth")]), 2);
        assert_eq!(holds(&[("StateDirectory", "")]), 1);
        assert_eq!(holds(&[("PrivateUsers", "self")]), 2);
        for off in ["no", "false", "off", "0"] {
            assert_eq!(holds(&[("PrivateUsers", off)]), 1, "{off}");
        }
        assert_eq!(holds(&[("PAMName", "login")]), 2);
        assert_eq!(holds(&[("PAMName", "login"), ("RuntimeDirectory", "a")]), 3);
    }
}
