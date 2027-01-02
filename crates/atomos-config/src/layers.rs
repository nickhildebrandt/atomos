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

    /// What places a unit in the layer, each a directive of systemd's and its
    /// value, in the order a unit says them: `Slice=` its layer's slice
    /// ([`Self::slice`]) and, in the workload, a share of the workload's
    /// processors of the unit's own ([`WORKLOAD_UNIT_CPU`], `CPUWeight=`). A
    /// weight on any unit of a slice has systemd enable the processor's
    /// controller in the slice's `cgroup.subtree_control`, so that every unit
    /// there is weighed in a group of its own from its executor's first
    /// instruction (`clone3` into its group): one unit's hundred processes no
    /// longer outweigh another unit's one, and a unit's start is not queued
    /// behind a storm's tasks. Without it the console's lock was held by a
    /// workload unit's executor, runnable and not run among a fork bomb's tasks
    /// in the slice's one group (measurement 0484); with it no workload task
    /// was seen in a terminal's code beside the bomb (measurement 0500), and a
    /// holder forced there was run at once (measurement 0590; the coordinator's
    /// ruling of 2026-12-29 on M4.271 (A)). The base's units say no weight of
    /// their own: the base shares its slices as systemd's default does, which
    /// no measurement asked to change. The one statement of a unit's place: the
    /// unit module writes it into every unit it places, and the claims of the
    /// layers and of the exhaustion attacks give it to every unit they start in
    /// the workload.
    #[must_use]
    pub fn placement(self) -> Vec<(&'static str, String)> {
        let mut placed = vec![("Slice", self.slice().to_owned())];
        if self == Self::Workload {
            placed.push(("CPUWeight", WORKLOAD_UNIT_CPU.to_string()));
        }
        placed
    }

    /// `systemd-run`'s words that start a unit placed in the layer as the
    /// unit module places every unit it writes there ([`Self::placement`]):
    /// each directive a `--property=`, in its order, separated by a space --
    /// so that a claim's, a harness's or a measurement's unit started in the
    /// workload stands there as an operator's service does, weighed in a
    /// group of its own.
    #[must_use]
    pub fn properties(self) -> String {
        self.placement()
            .iter()
            .map(|(directive, value)| format!("--property={directive}={value}"))
            .collect::<Vec<_>>()
            .join(" ")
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
}

/// The slice the base runs in, and protects: its floor of memory is said
/// here, and every base layer's slice is a child of it.
pub const BASE: &str = "base.slice";

/// The slice everything above the base runs in, and is limited in.
pub const WORKLOAD: &str = "workload.slice";

/// The service manager's group, PID 1's: a scope of the root systemd keeps
/// it in, beside the slices.
pub const MANAGER: &str = "init.scope";

/// The base's share of the processors when they are busy, against
/// [`WORKLOAD_CPU`] (`CPUWeight=`): ten times the workload's, which kept a
/// base service at its whole pace beside a workload that took every
/// processor (measurement 0140).
pub const BASE_CPU: u16 = 1000;

/// The workload's share of the processors when they are busy: systemd's
/// default, said.
pub const WORKLOAD_CPU: u16 = 100;

/// Each workload unit's share of the workload's processors when they are
/// busy, against the workload's other units ([`Layer::placement`]):
/// systemd's default, equal for every unit -- nothing measured asked for
/// unequal shares (measurement 0500) -- said on each unit, which makes the
/// processor's controller weigh it in a group of its own.
pub const WORKLOAD_UNIT_CPU: u16 = 100;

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

/// Where `atomos-init` lays the base's floor over its slice, for one boot
/// (`atomos_init_interface::layers::BASE_MEMORY`, held equal by a test).
pub const BASE_MEMORY: &str = "/run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where `atomos-init` lays the workload's bounds over its slice, for one
/// boot (`atomos_init_interface::layers::WORKLOAD_MEMORY`).
pub const WORKLOAD_MEMORY: &str = "/run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// Where the image carries the text of [`BASE_MEMORY`], as the unit module
/// writes it, its numbers left for `atomos-init` to fill in
/// (`atomos_init_interface::layers::BASE_MEMORY_TEXT`).
pub const BASE_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/base-memory.conf";

/// Where the image carries the text of [`WORKLOAD_MEMORY`], its numbers
/// left for `atomos-init` (`atomos_init_interface::layers::WORKLOAD_MEMORY_TEXT`).
pub const WORKLOAD_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/workload-memory.conf";

/// The least throttle under which a unit of the workload starts, in bytes:
/// twice the least seen to start one. Under `MemoryHigh=1M` systemd 257
/// started no unit running `true` within 40 s, three times in three; under
/// 2 MiB each started in 0.055 s or less, three times in three (build3,
/// 2026-12-27), and under 4 MiB the first in 3.47 s (build19, the same
/// day): what the executor that sets a unit up charges to it before its
/// program runs, more than a process of a fork bomb holds
/// ([`atomos_layer_memory::PROCESS_COST`]).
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
/// room for (`atomos_init_interface::layers::UNITS` and `atomos_init_interface::layers::kept`).
pub const UNITS: &str = "/etc/systemd/system";

/// Whether what `unit` keeps of the memory is one of what the workload's
/// bound leaves room for: a top-level slice beside the base and the
/// workload -- a slice whose name holds no dash, which would put it a step
/// down the tree (systemd.slice(5)), nor names the base's or the
/// workload's -- as `atomos_init_interface::layers::kept` reads the image's drop-ins.
/// What such a slice keeps is a share of the memory, which grows with the
/// machine as the bound does; a size there `atomos-init` refuses at every
/// start, so a build refuses to write one (the review of 2026-12-26).
#[must_use]
pub fn kept_beside(unit: &str) -> bool {
    unit.strip_suffix(".slice")
        .is_some_and(|name| !name.contains('-') && unit != BASE && unit != WORKLOAD)
}

/// Where the image carries what its own services, its system and its kernel
/// hold of a machine's memory while it runs
/// ([`atomos_layer_memory::Own::text`]), which `atomos-init` reads at every
/// start (`atomos_init_interface::layers::OWN_MEMORY_TEXT`).
pub const OWN_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/own-memory";

/// The workload's bound on a machine of `total` bytes of `MemTotal` whose
/// image's slices beside the base and the workload keep `kept` percent of
/// it and whose own services, system and kernel hold `own`
/// ([`atomos_layer_memory::Own`]): decision 0152's rule
/// ([`atomos_layer_memory::bound`]), as `atomos-init` lays it at every
/// start, for what a build reckons before any machine is known
/// (`crate::requirements`) -- `None` where they leave nothing, and the
/// workload's bound would be less than nothing.
#[must_use]
pub fn workload_room(total: u64, kept: u8, own: &atomos_layer_memory::Own) -> Option<u64> {
    atomos_layer_memory::bound(total, kept, own.within(total))
}

/// Whether the workload's throttle on a machine of `total` bytes of
/// `MemTotal` -- its bound ([`workload_room`]) less a twentieth of the
/// memory, as [`atomos_layer_memory::of`] works it out -- starts a unit at
/// all, at [`THROTTLE_STARTING`]: a workload bound with no throttle left of
/// it, `MemoryHigh=0`, or one too small for a unit's setting up, holds even
/// its stand-in back from its start. False where there is no bound.
#[must_use]
pub fn throttle_holds_a_process(total: u64, kept: u8, own: &atomos_layer_memory::Own) -> bool {
    workload_room(total, kept, own).is_some_and(|most| {
        most.saturating_sub(total / atomos_layer_memory::THROTTLE_PARTS) >= THROTTLE_STARTING
    })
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
        }
        let words: Vec<&str> = Layer::ALL.iter().map(|layer| layer.word()).collect();
        assert_eq!(
            words,
            ["clock", "storage", "network", "trust", "agent", "workload"]
        );
    }

    /// Requirement: decision 0152 §2 as amended 2026-12-31 -- a unit is
    /// placed by its layer's slice, and in the workload with a share of the
    /// processors of its own, systemd's default; a base unit says no weight.
    /// Technique: exhaustive over [`Layer::ALL`]. Oracle: the paragraph,
    /// and systemd.resource-control(5)'s `CPUWeight=` default of 100.
    #[test]
    fn a_unit_is_placed_by_its_layer_s_slice_and_in_the_workload_by_a_share_of_its_own() {
        for layer in Layer::ALL {
            let placed = layer.placement();
            let slice = ("Slice", layer.slice().to_owned());
            if layer != Layer::Workload {
                assert_eq!(placed, [slice], "{layer:?}");
            } else {
                assert_eq!(
                    placed,
                    [slice, ("CPUWeight", "100".to_owned())],
                    "{layer:?}"
                );
            }
        }
    }

    /// Requirement: decision 0152 §2 as amended 2026-12-31 -- a unit
    /// `systemd-run` starts in a layer is placed as the unit module places
    /// one it writes. Technique: partition -- the workload, a layer of the
    /// base. Oracle: systemd-run(1), each `--property=` one directive.
    #[test]
    fn a_unit_started_is_placed_by_the_same_properties_as_one_written() {
        assert_eq!(
            Layer::Workload.properties(),
            "--property=Slice=workload.slice --property=CPUWeight=100"
        );
        assert_eq!(
            Layer::Network.properties(),
            "--property=Slice=base-network.slice"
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
        assert_eq!(holds(&[("StateDirectory", "atomos-scand")]), 2);
        assert_eq!(holds(&[("StateDirectory", "")]), 1);
        assert_eq!(holds(&[("PrivateUsers", "self")]), 2);
        for off in ["no", "false", "off", "0"] {
            assert_eq!(holds(&[("PrivateUsers", off)]), 1, "{off}");
        }
        assert_eq!(holds(&[("PAMName", "login")]), 2);
        assert_eq!(holds(&[("PAMName", "login"), ("RuntimeDirectory", "a")]), 3);
    }
}
