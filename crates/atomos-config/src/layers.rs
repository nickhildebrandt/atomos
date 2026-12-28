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

    /// How the kernel weighs its units' processes when it picks what to
    /// kill for the machine's memory (`OOMScoreAdjust=`; decision 0152 §5
    /// as amended 2026-12-27): the workload's first
    /// ([`WORKLOAD_OOM_SCORE_ADJUST`]), the base's last
    /// ([`BASE_OOM_SCORE_ADJUST`]).
    #[must_use]
    pub fn oom_score_adjust(self) -> i16 {
        match self {
            Self::Workload => WORKLOAD_OOM_SCORE_ADJUST,
            Self::Clock | Self::Storage | Self::Network | Self::Trust | Self::Agent => {
                BASE_OOM_SCORE_ADJUST
            }
        }
    }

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

/// The least throttle under which a unit of the workload starts, in bytes:
/// twice the least seen to start one. Under `MemoryHigh=1M` systemd 257
/// started no unit running `true` within 40 s, three times in three; under
/// 2 MiB each started in 0.055 s or less, three times in three (build3,
/// 2026-12-27), and under 4 MiB the first in 3.47 s (build19, the same
/// day): what the executor that sets a unit up charges to it before its
/// program runs, more than a process of a fork bomb holds
/// ([`PROCESS_COST`]).
pub const THROTTLE_STARTING: u64 = 4 << 20;

/// How the kernel weighs a process of the base's when it picks what to
/// kill for the machine's memory: the least weight that still lets it be
/// killed, -1000 making a process immune -- so that one that grows without
/// end is still taken once nothing else is left. The kernel scores a
/// process by its size, adding a thousandth of the machine's memory and
/// swap for each step of weight: against the workload's 500 the base is
/// 1.5 times the memory behind, which no size overturns; against
/// Kubernetes' own weights, -997 for a pod of the Guaranteed class
/// (`pkg/kubelet/qos/policy.go`) and its agent's -998
/// ([`AGENT_OOM_SCORE_ADJUST`]), two and one thousandths, so that there
/// size decides, by that much in the base's favour. Not a bound: a
/// workload filling its own bound is killed within it (`MemoryMax=`), and
/// this weight is the second wall, the sum the first (decision 0152 §5 as
/// amended 2026-12-27).
pub const BASE_OOM_SCORE_ADJUST: i16 = -999;

/// How the kernel weighs a cluster's agent, k3s's own process and the
/// containerd it starts, whose kubelet and kube-proxy set the process's
/// weight themselves (`--oom-score-adj`, -999 by default, which tied it
/// with the base in a guest, 2026-12-27): one step above the base's, and
/// below every pod's -- the -997 of the Guaranteed class, the 3 to 999 of
/// the Burstable, the 1000 of the best-effort -- tied only with the pods'
/// infrastructure containers' -998 (`pkg/kubelet/qos/policy.go`). Of the
/// same size, a pod is taken before its agent and the agent before the
/// base; a step is a thousandth of the memory beside each process's size
/// ([`BASE_OOM_SCORE_ADJUST`]; the coordinator's ruling of 2026-12-27).
pub const AGENT_OOM_SCORE_ADJUST: i16 = BASE_OOM_SCORE_ADJUST + 1;

/// How the kernel weighs a process of a declared workload unit's when it
/// picks what to kill for the machine's memory: above the 200 a person's
/// service manager gives each of the person's apps (measurement 0193), so
/// that in a shortage of the whole machine a workload's process is taken
/// before a person's app and before every service of the system's, each
/// at systemd's 0 (decision 0152 §5 as amended 2026-12-27).
pub const WORKLOAD_OOM_SCORE_ADJUST: i16 = 500;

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

/// Where the image carries what its own services, its system and its kernel
/// hold of a machine's memory while it runs ([`Own::text`]), which
/// `atomos-init` reads at every start (`atomos_init::layers::OWN_MEMORY_TEXT`).
pub const OWN_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/own-memory";

/// What a machine's own services, its system and its kernel hold of its
/// memory while it runs, beside its workload (decision 0152 §5, amended
/// 2026-12-27): the requirements' measured model of it
/// (`crate::requirements::own`), as the image carries it for `atomos-init`
/// to reckon on the machine it starts on -- the reserve the workload's bound
/// leaves, where it is more than the base's floor and the room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// What they hold whatever the memory, in bytes: the rest of the
    /// machine's and every part's that peaks while it runs.
    pub held: u64,
    /// The shares of the installed memory they keep besides, each a part
    /// of it in so many and at least so many bytes: the rest's growth with
    /// the memory, and the ARC's floor on a machine with a pool.
    pub kept: Vec<(u64, u64)>,
    /// What they hold besides where the installed memory is more than the
    /// first number, in bytes: the second.
    pub above: (u64, u64),
    /// What the kernel keeps of the installed memory before `MemTotal`:
    /// so many bytes, so many 2048ths of it, and so many bytes more above
    /// [`Own::above`]'s first number.
    pub before: (u64, u64, u64),
}

impl Own {
    /// The installed memory of a machine whose `MemTotal` is `total` bytes:
    /// what the kernel keeps before `MemTotal` added back -- of each whole
    /// 2048 bytes installed it keeps [`Own::before`]'s second number, so the
    /// `MemTotal` counts `2048 - parts` of them, and of the rest, which is
    /// less than 2048, all. Where several sizes give the `MemTotal`, the one
    /// whose own hold the most within it: above [`Own::above`]'s size
    /// rather than below it, as they hold more there than the kernel's
    /// bounce buffers take, and the least size otherwise, as of each byte
    /// more installed they hold a share alone, and all of it lies before
    /// `MemTotal`.
    #[must_use]
    pub fn installed(&self, total: u64) -> u64 {
        let (bytes, parts, bounced) = self.before;
        let parts = parts.min(2047);
        let counted = 2048 - parts;
        // Each size whose `MemTotal` it is, the least first: `blocks` whole
        // 2048 bytes and the rest, or, where the rest is less than what the
        // kernel keeps of a whole one, a whole one fewer and the rest more.
        let back = |plus: u64| {
            let whole = total.saturating_add(bytes).saturating_add(plus);
            let (blocks, rest) = (whole / counted, whole % counted);
            let installed = blocks.saturating_mul(2048).saturating_add(rest);
            let fewer = (rest < parts && blocks > 0).then(|| installed - parts);
            fewer.into_iter().chain([installed])
        };
        // Read as a machine above the size first: where a `MemTotal` could
        // be either's, its own hold more there than on the smaller one.
        back(bounced)
            .find(|installed| *installed > self.above.0)
            .or_else(|| back(0).next())
            .unwrap_or(total)
    }

    /// What they hold of a machine of `installed` bytes, as the
    /// requirements count it: what they hold whatever the memory, each
    /// share of it, and what they hold above [`Own::above`]'s size.
    #[must_use]
    pub fn of_installed(&self, installed: u64) -> u64 {
        let shares = self.kept.iter().fold(0_u64, |sum, &(parts, least)| {
            sum.saturating_add(least.max(installed.div_ceil(parts.max(1))))
        });
        let above = if installed > self.above.0 {
            self.above.1
        } else {
            0
        };
        self.held.saturating_add(shares).saturating_add(above)
    }

    /// What they hold within a `MemTotal` of `total` bytes: what they hold
    /// of the memory installed ([`Own::installed`], [`Own::of_installed`])
    /// less what the kernel keeps of it before `MemTotal`, which is never
    /// counted there.
    #[must_use]
    pub fn within(&self, total: u64) -> u64 {
        let installed = self.installed(total);
        self.of_installed(installed)
            .saturating_sub(installed.saturating_sub(total))
    }

    /// The text the image carries at [`OWN_MEMORY_TEXT`], below its header:
    /// a line for each number, its word first -- `held`, `kept` for each
    /// share, `above` and `before` -- in decimal.
    #[must_use]
    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut text = format!("held {}\n", self.held);
        for (parts, least) in &self.kept {
            let _ = writeln!(text, "kept {parts} {least}");
        }
        let _ = writeln!(text, "above {} {}", self.above.0, self.above.1);
        let _ = writeln!(
            text,
            "before {} {} {}",
            self.before.0, self.before.1, self.before.2
        );
        text
    }
}

/// The workload's bound on a machine of `total` bytes whose image's slices
/// beside the base and the workload keep `kept` percent of it and whose own
/// services, system and kernel hold `own` ([`Own`]): decision 0152's rule
/// as `atomos_init::layers::of` works it out at every start -- the memory
/// less the greater of what the base's floor, the room and those slices
/// keep together and what the machine holds of its own, which those
/// protect, and less the workload's swap whole -- for what a build reckons
/// before any machine is known
/// (`crate::requirements`). A test of the modules holds the two to the same
/// byte. Nothing where they leave nothing ([`workload_room`]).
#[must_use]
pub fn workload_most(total: u64, kept: u8, own: &Own) -> u64 {
    workload_room(total, kept, own).unwrap_or(0)
}

/// [`workload_most`] where the machine holds its own, or what its floor,
/// its room and its other slices keep, and the workload's swap: `None`
/// where those together are more than its memory, and the workload's bound
/// would be less than nothing.
#[must_use]
pub fn workload_room(total: u64, kept: u8, own: &Own) -> Option<u64> {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let room = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter));
    let kept = total / 100 * u64::from(kept) + total % 100 * u64::from(kept) / 100;
    let reserve = floor
        .saturating_add(room)
        .saturating_add(kept)
        .max(own.within(total));
    total.checked_sub(reserve)?.checked_sub(swap)
}

/// The workload's bound of tasks on a machine of `total` bytes whose
/// image's slices beside the base and the workload keep `kept` percent of
/// it, and whose own services, system and kernel hold `own`: as many
/// processes as [`TASKS_OF_THE_THROTTLE`] of its throttle hold, each at
/// [`PROCESS_COST`], and one at the least -- what `atomos_init::layers::of`
/// lays at every start, for what a build reckons before any machine is
/// known. A test of the modules holds the two equal.
#[must_use]
pub fn workload_tasks(total: u64, kept: u8, own: &Own) -> u64 {
    let high = workload_most(total, kept, own).saturating_sub(total / THROTTLE_PARTS);
    (high / TASKS_OF_THE_THROTTLE / PROCESS_COST).max(1)
}

/// Whether the workload's throttle on a machine of `total` bytes of
/// `MemTotal` -- its bound ([`workload_room`]) less a twentieth of the
/// memory, as [`workload_tasks`] works it out -- starts a unit at all, at
/// [`THROTTLE_STARTING`]: a workload bound with no throttle left of it,
/// `MemoryHigh=0`, or one too small for a unit's setting up, holds even its
/// stand-in back from its start. False where there is no bound.
#[must_use]
pub fn throttle_holds_a_process(total: u64, kept: u8, own: &Own) -> bool {
    workload_room(total, kept, own)
        .is_some_and(|most| most.saturating_sub(total / THROTTLE_PARTS) >= THROTTLE_STARTING)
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
