// SPDX-License-Identifier: Apache-2.0

//! What a healthy start says at `warning` or above: exactly the lines of
//! [`LISTED`], each naming the carrier that will end it, the fact that
//! makes it true, or the virtual machine it is the hypervisor's line of
//! (roadmap M22.420; decision 0256 §7, which posts every warning to the
//! person's notifications). A line nobody listed fails the start, naming
//! it; a listed line a start of its kind always says that did not come
//! fails it too, naming the line to take out of the list -- its carrier
//! ended it, and takes it out in its own block.
//!
//! A start is read from the machine's own journal as it leaves the machine
//! ([`atomos_testkit::qemu::Machine::journal`]), its last boot alone: a
//! router's and a pooled server's from the boot's first entry to the test
//! daemon's first line (`TESTD `, its early bound of tasks, said before its
//! round asks anything), so that no claim's own lines are counted --
//! never ended by a time. A desktop's runs on to where its test reads it,
//! after its person's session started and its round of claims answered
//! (the claim this module widened from `err` to `warning`,
//! `journal::the_sound_stack_said_no_warning` beside it): its session
//! starts beside the daemon's round, and its shell's first lines come after
//! the shell's units are reported started -- an event of the session's that
//! would end the window before them (2026-12-31: the units started at 8.05
//! s, their first warnings from 8.56 s). A line the round's claims cause
//! counts there only within its claim's act: the daemon's next answer is
//! that claim's ([`Why::Claimed`]).
//!
//! Each start is held with its breaker: its test daemon, handed
//! [`breaker`] -- or, where `atomos test` boots the machine, told
//! [`BREAKER`] by `--warn` -- says [`BREAKER`] at `warning` as it begins,
//! inside the window, and the claim holds where that line is the one said
//! and listed nowhere -- the claim shown to fail on the machine, in every
//! start it holds.
//!
//! The router on a pool is read from the journal `atomos test` keeps of
//! it (`ATOMOS_TEST_CONSOLES`): its last boot, the start after the run's
//! reboot, its feeds fetched in the first and kept on the pool -- a
//! router's second start, which says none of the four lines of its feeds
//! before their first fetch ([`StartOf::RouterRebooted`]).
//!
//! A line is matched by what it is an instance of: a message of atomos's
//! catalogue by its identity, the one function for it
//! ([`atomos_journal::identity`], decision 0256 as amended 2026-12-27);
//! a line of a program not atomos's -- the kernel, systemd, Unbound -- and
//! one of atomos's said without its message's identity by the program
//! journald names (`SYSLOG_IDENTIFIER`) and the words it holds. Nothing is
//! filtered: every line of the start at `warning` or above is matched
//! against the list, and the whole start's such lines are printed under
//! [`READ`].

use atomos_catalogue::Entry;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::compositor::{
    COMPOSITOR_BAR_LATE, COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_REVEALED_AT_THE_DEADLINE,
};
use atomos_journal::message::session_manager::SESSION_END_ALLOWANCE_UNKNOWN;
use atomos_journal::message::shell::SHELL_QUICK_SETTING_NOT_ANSWERED;
use atomos_journal::message::test_setup::TEST_SETUP_ESCROWED_NOWHERE;
use atomos_journal::message::time::VOUCHED_TIME_FAILED;
use atomos_journal_export::Exported;
use atomos_qemu::machine::Credential;
use atomos_testkit::qemu::credential;

/// What starts the line that prints a start's lines at `warning` or above.
pub(crate) const READ: &str = "READ start";

/// What starts the test daemon's every line, its first among them, which
/// ends a router's and a pooled server's start.
const DAEMON: &str = "TESTD ";

/// The transient unit the claim `ssh:host_key_sealing_proven` is asked in
/// (`systemd-run --unit=`), as the configuration names it.
const SSH_HOST_KEY_SEALING_PROVEN_UNIT: &str = "atomos-ssh-host-key-sealing-proven.service";

/// The transient unit the claim `ssh:host_key_handed_kept` is asked in
/// (`systemd-run --unit=`), as the configuration names it.
const SSH_HOST_KEY_HANDED_KEPT_UNIT: &str = "atomos-ssh-host-key-handed-kept.service";

/// The starts the claim holds, each of its QEMU test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartOf {
    /// The desktop's (`desktop_session`), its person's session started.
    Desktop,
    /// The router's (`routed`), serving its network on a bond.
    Router,
    /// The pooled server's first (`pools`), which makes its encrypted pool.
    PoolMade,
    /// The pooled server's next (`pools`), which opens the pool it made.
    PoolOpened,
    /// The router's on a pool, as `atomos test` boots it (`pools`): its
    /// start after the run's reboot -- the last disturbance, and so the
    /// last boot of the run's journal -- with the feeds its first start
    /// fetched kept on its pool.
    RouterRebooted,
}

impl StartOf {
    /// Whether the test daemon's first line ends it: every start's but the
    /// desktop's, whose session starts beside the daemon's round.
    const fn ended_by_the_daemon(self) -> bool {
        !matches!(self, Self::Desktop)
    }
}

/// Every start the claim holds.
const EVERY: &[StartOf] = &[
    StartOf::Desktop,
    StartOf::Router,
    StartOf::PoolMade,
    StartOf::PoolOpened,
    StartOf::RouterRebooted,
];

/// The starts of a machine with a pool: the pooled server's, and the
/// router's on a pool.
const POOLED: &[StartOf] = &[
    StartOf::PoolMade,
    StartOf::PoolOpened,
    StartOf::RouterRebooted,
];

/// What a listed line is an instance of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Instance {
    /// A message of atomos's catalogue, by its identity.
    Message(&'static Entry),
    /// A message of atomos's catalogue, by its identity, whose text holds
    /// these words: one of the cases a message says.
    MessageHolding(&'static Entry, &'static str),
    /// A line said under `program` (`SYSLOG_IDENTIFIER`) that holds
    /// `words`: a foreign program's, or one of atomos's said without its
    /// message's identity.
    Words {
        /// The program journald names it by.
        program: &'static str,
        /// What the line holds.
        words: &'static str,
    },
    /// systemd's line that the unit of this name failed: `<unit>: Failed
    /// with result ...` -- the unit by its whole name, never a name systemd
    /// makes up for whichever transient unit (`run-p<pid>-i<id>`).
    UnitFailed(&'static str),
    /// A line of the stack dump the kernel says right after one of its own
    /// lines that holds `after`: a frame, an x86 register's line, or the
    /// dump's head (`CPU:`, `Hardware name:`, `Workqueue:`, `Call Trace:`,
    /// `Code:`) -- counted only while the dump runs on from that line, no
    /// other line of the kernel's between them ([`follows`]), never as a
    /// dump of any other line's.
    KernelDump {
        /// What the kernel's line before the dump holds.
        after: &'static str,
    },
}

/// Why a listed line is said in a healthy start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// A fault, which the named brief or roadmap row ends, taking the line
    /// out of the list in its own block.
    Carried(&'static str),
    /// A fact that makes the line true in every start of its kind.
    Fact(&'static str),
    /// The virtual machine's: its processor, firmware or devices, as the
    /// build VMs' QEMU gives them.
    VirtualMachine(&'static str),
    /// The act of a claim of the test daemon's round, which a desktop's
    /// session starts beside: the ids of the claims whose act says it. A
    /// line of it counts as listed only where the daemon's next answer is
    /// one of those claims' -- the claim asking it, one at a time in its
    /// round ([`answered_by`]); anywhere else it is a line listed nowhere.
    Claimed(&'static [&'static str]),
}

/// Whether a listed line comes in every start of its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coming {
    /// In every such start: one that does not say it fails, naming it.
    Always,
    /// Where its cause holds, which the test does not decide: the cause.
    Where(&'static str),
}

/// A line a healthy start says at `warning` or above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListedLine {
    /// What it is an instance of.
    pub(crate) said: Instance,
    /// Why it is said.
    pub(crate) why: Why,
    /// The starts it comes in.
    pub(crate) starts: &'static [StartOf],
    /// Whether it comes in each of them.
    pub(crate) coming: Coming,
}

/// The claims of the layers the desktop's round asks that start the
/// workload's stand-in, `atomos-layers-upper.service`, and stop it: the
/// two whose words start it, and `layers:workload_units_weighed`, whose
/// test daemon places it as every workload unit is and stops it again.
const LAYERS_STAND_IN: &[&str] = &[
    "layers:workload_bounded",
    "layers:workload_units_weighed",
    "layers:workload_unpressed",
];

/// The cause of lease-names' refusals said again: leases of Kea's kept
/// from before the start, each refused its name then, not yet run out.
const LEASES_KEPT: &str = "leases kept from before, refused their names then and not yet run out";

/// The kernel's lines, said under its own name.
const fn kernel(words: &'static str) -> Instance {
    Instance::Words {
        program: "kernel",
        words,
    }
}

/// The lines a healthy start says at `warning` or above, every start's
/// that holds them; a line found in several starts stands once, with the
/// starts it comes in.
pub(crate) const LISTED: &[ListedLine] = &[
    // The processor the build VMs hand through (`-cpu host`), an AMD EPYC
    // 9V45 on each that runs the QEMU tests: without the microcode's
    // extension of IBPB, which the hypervisor does not give the guest, the
    // kernel's mitigation of SRSO is said incomplete. A host of another
    // processor says other lines, which the list names once one runs them.
    ListedLine {
        said: kernel("Speculative Return Stack Overflow: IBPB-extending microcode not applied!"),
        why: Why::VirtualMachine("the build VMs' processor, its microcode the host's"),
        starts: EVERY,
        coming: Coming::Always,
    },
    ListedLine {
        said: kernel(
            "Speculative Return Stack Overflow: WARNING: See https://kernel.org/doc/html/latest/admin-guide/hw-vuln/srso.html",
        ),
        why: Why::VirtualMachine("the build VMs' processor, its microcode the host's"),
        starts: EVERY,
        coming: Coming::Always,
    },
    // QEMU's firmware gives the guest no CPPC (`_CPC`) object.
    ListedLine {
        said: kernel(
            "amd_pstate: The CPPC feature is supported but currently disabled by the BIOS.",
        ),
        why: Why::VirtualMachine("QEMU's firmware, which has no CPPC"),
        starts: EVERY,
        coming: Coming::Always,
    },
    ListedLine {
        said: kernel("amd_pstate: the _CPC object is not present in SBIOS or ACPI disabled"),
        why: Why::VirtualMachine("QEMU's firmware, which has no CPPC"),
        starts: EVERY,
        coming: Coming::Always,
    },
    // Debian's kernel builds IMA without its hash table, which atomos
    // does not use: its own kernel's configuration leaves IMA out.
    ListedLine {
        said: kernel("device-mapper: core: CONFIG_IMA_DISABLE_HTABLE is disabled."),
        why: Why::Carried("queue/03-kernelownconfig (the kernel's own configuration, IMA off)"),
        starts: EVERY,
        coming: Coming::Always,
    },
    // The ingress program on a card of QEMU's virtio-net, which has one
    // queue pair on every network QEMU's harness wires -- a stream, a
    // datagram socket and QEMU's user network take no `queues=`, which
    // only a tap's or vhost's take -- where XDP asks one for each
    // processor.
    ListedLine {
        said: kernel(
            "queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.",
        ),
        why: Why::VirtualMachine("QEMU's virtio-net on a socket or user network: one queue pair"),
        starts: EVERY,
        coming: Coming::Always,
    },
    // OpenZFS, a module built out of Linux's tree under the CDDL (decision
    // 0054): loading it taints the kernel, on every machine with a pool.
    ListedLine {
        said: kernel("spl: loading out-of-tree module taints kernel."),
        why: Why::Fact("OpenZFS is built out of the kernel's tree (decision 0054)"),
        starts: POOLED,
        coming: Coming::Always,
    },
    ListedLine {
        said: kernel("zfs: module license 'CDDL' taints kernel."),
        why: Why::Fact("OpenZFS's licence is the CDDL (decision 0054)"),
        starts: POOLED,
        coming: Coming::Always,
    },
    ListedLine {
        said: kernel("Disabling lock debugging due to kernel taint"),
        why: Why::Fact("OpenZFS's licence is the CDDL (decision 0054)"),
        starts: POOLED,
        coming: Coming::Always,
    },
    ListedLine {
        said: kernel("zfs: module license taints kernel."),
        why: Why::Fact("OpenZFS's licence is the CDDL (decision 0054)"),
        starts: POOLED,
        coming: Coming::Always,
    },
    // systemd 257 under `PrivatePIDs=yes`: the unit's main process is the
    // namespace's first, which systemd may or may not see as its child --
    // a race (M24.79 measured it: 20 starts by hand). The form, whichever
    // units start then; in quietstart's runs the router's start said it
    // in one and not in the next, and the desktop's (the SSH host key's
    // seal, the journal's retention) on develop 3bf724a9e80b.
    ListedLine {
        said: Instance::Words {
            program: "systemd",
            words: "which is not our child. We'll most likely not notice when it exits.",
        },
        why: Why::Carried(
            "roadmap M24.79 and started/01-rootsignalwall (systemd 257's PrivatePIDs=yes)",
        ),
        starts: EVERY,
        coming: Coming::Where(
            "systemd 257 taking the unit's first process for none of its children, as it may (M24.79)",
        ),
    },
    // A test's machine whose image takes no updates -- the desktop's -- is
    // given no stand-in for atomos Setup's definition of atomos's NV
    // indices (`TestFitting::provisioning`, decision 0094 as amended
    // 2026-12-26), so the time service's steerer finds no record of the
    // latest time the machine vouches for (roadmap M5.179) and says so, as
    // on any machine Setup did not install. The missing record alone: a
    // record refused, another's or past the horizon is listed nowhere.
    ListedLine {
        said: Instance::MessageHolding(
            &VOUCHED_TIME_FAILED,
            "the TPM holds no NV index at the handle of the record of the latest time",
        ),
        why: Why::Fact(
            "a test's machine whose image takes no updates: no stand-in for atomos Setup defines \
             atomos's NV indices in its TPM, which Setup defines as it installs a machine",
        ),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    // The test's image carries no recovery key: the stand-in for atomos
    // Setup says the device's key escrowed nowhere.
    ListedLine {
        said: Instance::Message(&TEST_SETUP_ESCROWED_NOWHERE),
        why: Why::Fact("a test's image carries no recovery key; atomos Setup's escrows one"),
        starts: &[StartOf::Router, StartOf::PoolMade],
        coming: Coming::Always,
    },
    // A router's threat feeds before their first fetch: open, so that the
    // firewall drops nothing by them (crates/atomos-feeds/src/loading.rs,
    // `blocked`), and Unbound finds no zone of them yet
    // (crates/atomos-modules/src/unbound.rs). Never once a feed was
    // fetched and kept: the router on a pool after its reboot says none of
    // the four, and fails naming each where it does.
    ListedLine {
        said: Instance::Words {
            program: "atomos-feeds",
            words: "feodo: no version of it is believed, and the firewall drops nothing by it",
        },
        why: Why::Fact("a router's first start, before its first fetch of the feeds"),
        starts: &[StartOf::Router],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::Words {
            program: "atomos-feeds",
            words: "drop: no version of it is believed, and the firewall drops nothing by it",
        },
        why: Why::Fact("a router's first start, before its first fetch of the feeds"),
        starts: &[StartOf::Router],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::Words {
            program: "unbound",
            words: "warning: no zonefile /var/lib/atomos-feeds/feodo.rpz",
        },
        why: Why::Fact("a router's first start, before its first fetch of the feeds"),
        starts: &[StartOf::Router],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::Words {
            program: "unbound",
            words: "warning: no zonefile /var/lib/atomos-feeds/versions.rpz",
        },
        why: Why::Fact("a router's first start, before its first fetch of the feeds"),
        starts: &[StartOf::Router],
        coming: Coming::Always,
    },
    // A router's start after its first, Kea's leases kept on its pool:
    // lease-names keeps the refusals it said in a state directory every
    // start makes again, and says again each refusal of a lease kept from
    // before -- a fault, found by this claim on that start, with the
    // coordinator's word of 2027-01-01. Each reason seen is listed by its
    // own words alone: a refusal for another reason -- a project machine's
    // name bound elsewhere above all -- is listed nowhere.
    ListedLine {
        said: Instance::Words {
            program: "lease-names",
            words: ": held by another lease while it lasts",
        },
        why: Why::Carried("roadmap M22.800 (lease-names says each refusal again at every start)"),
        starts: &[StartOf::RouterRebooted],
        coming: Coming::Where(LEASES_KEPT),
    },
    ListedLine {
        said: Instance::Words {
            program: "lease-names",
            words: ": a name no client is given",
        },
        why: Why::Carried("roadmap M22.800 (lease-names says each refusal again at every start)"),
        starts: &[StartOf::RouterRebooted],
        coming: Coming::Where(LEASES_KEPT),
    },
    // A machine without a GPU's render node: QEMU's bochs-drm card.
    ListedLine {
        said: Instance::Message(&COMPOSITOR_DRAWS_IN_SOFTWARE),
        why: Why::VirtualMachine("QEMU's bochs-drm card has no render node"),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    // The compositor's waits for the shell's top bar and for a client's
    // first frame, 3000 ms each from its own first frame -- the moment its
    // readiness starts the shell's units -- across those units' start, the
    // shell's first frame and its composition, all drawn in software on
    // QEMU's card. The measurement is the proof that it is the virtual
    // machine's: the shell served 0.6 s after the first frame on an idle
    // build VM (2026-12-31, no line), 3.5 s after it on a loaded one (the
    // laptop's start under `atomos test` of realuse-r19, both lines; and a
    // loaded run of 2026-12-31, its first frame 1.3 s of softpipe's
    // drawing). The units' order is the same either way. Stage 3 checks it
    // on the laptop's read: a machine with a GPU that says either line has
    // a defect, carried by a row of its own, and is never listed here (the
    // coordinator's ruling of 2026-12-31 on quietstart's review, item 4).
    ListedLine {
        said: Instance::Message(&COMPOSITOR_BAR_LATE),
        why: Why::VirtualMachine("drawing in software on QEMU's card, on a loaded build VM"),
        starts: &[StartOf::Desktop],
        coming: Coming::Where("the build VM's load: a deadline of 3000 ms"),
    },
    ListedLine {
        said: Instance::Message(&COMPOSITOR_REVEALED_AT_THE_DEADLINE),
        why: Why::VirtualMachine("drawing in software on QEMU's card, on a loaded build VM"),
        starts: &[StartOf::Desktop],
        coming: Coming::Where("the build VM's load: a deadline of 3000 ms"),
    },
    // The kernel's lines a loaded build VM makes, each found in a start's
    // window -- its first entry to the daemon's first line -- in the gates'
    // captures: 941 journals, 1028 boots, 2026-12-23 to 12-31. A host under
    // load holds the guest's processor: between the clocksource watchdog's
    // two readings (31 journals), across a timer's interrupt (31), and for
    // RCU's grace period, which then says its stall and the stack where its
    // thread last ran (4: `sealed`, 257 s into a start); and it holds QEMU's
    // software TPM past the guest's driver's wait, which IMA then cannot
    // reach (21). No other kernel line at `warning` or above came in a
    // start's window but the listed ones of every start above, and lines of
    // tests whose machine none of these starts is: the processor of another
    // build VM's family (`perfctr`, "What family is it: 0x1a", the PIT's
    // calibration -- 7 journals of `clocked`), and an ESP not cleanly
    // unmounted (27, after a machine its test stopped; once in the
    // desktop's, its second boot after a shutdown, whose cause is not
    // proven: not listed, so that it fails the start naming it).
    ListedLine {
        said: kernel("clocksource: Long readout interval, skipping watchdog check"),
        why: Why::VirtualMachine("the build VM's host holds the guest's processor under load"),
        starts: EVERY,
        coming: Coming::Where("the build VM's load"),
    },
    ListedLine {
        said: kernel("hrtimer: interrupt took"),
        why: Why::VirtualMachine("the build VM's host holds the guest's processor under load"),
        starts: EVERY,
        coming: Coming::Where("the build VM's load"),
    },
    ListedLine {
        said: kernel("rcu: "),
        why: Why::VirtualMachine("the build VM's host holds the guest's processor under load"),
        starts: EVERY,
        coming: Coming::Where("the build VM's load"),
    },
    ListedLine {
        said: Instance::KernelDump { after: "rcu: " },
        why: Why::VirtualMachine("the build VM's host holds the guest's processor under load"),
        starts: EVERY,
        coming: Coming::Where("the build VM's load"),
    },
    ListedLine {
        said: kernel("tpm tpm0: Operation Timed out"),
        why: Why::VirtualMachine("QEMU's software TPM, held by the loaded host"),
        starts: EVERY,
        coming: Coming::Where("the build VM's load"),
    },
    ListedLine {
        said: kernel("ima: Error Communicating to TPM chip"),
        why: Why::VirtualMachine("QEMU's software TPM, held by the loaded host"),
        starts: EVERY,
        coming: Coming::Where("the build VM's load"),
    },
    // The session's end asked of logind, which polkit refuses the
    // session's manager, and the shell's power menu told so.
    ListedLine {
        said: Instance::Message(&SESSION_END_ALLOWANCE_UNKNOWN),
        why: Why::Carried(
            "the lane authority (realuse-r1-1): logind's questions refused the session",
        ),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::MessageHolding(
            &SHELL_QUICK_SETTING_NOT_ANSWERED,
            "the session manager could not say whether the machine may",
        ),
        why: Why::Carried(
            "the lane authority (realuse-r1-1): logind's questions refused the session",
        ),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    // The round's claims that run beside the desktop's session, each line
    // counted only within its claim's act. The claim mounts a UDF disc of
    // its own, whose anchor the kernel seeks at 512 and 1024 bytes first.
    ListedLine {
        said: kernel("udf_load_vrs: No anchor found"),
        why: Why::Claimed(&["hardening:filesystems/udf_read_only"]),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    // The record's journald, the diagnostics module's namespace
    // `atomos-record`: as systemd 257 starts a namespace's journald, it is
    // refused `/dev/kmsg`, which it would only write to, and says so at each
    // of its starts. Said so on develop's own desktop starts as well
    // (b7d77365ab70, atomos-build9's runs C9T-desktop-b and -c), before
    // this list was laid beside it.
    ListedLine {
        said: Instance::Words {
            program: "systemd-journald",
            words: "Failed to open /dev/kmsg for wo access, ignoring: Operation not permitted",
        },
        why: Why::Fact(
            "systemd 257's journald of a namespace is refused /dev/kmsg, which it only writes to",
        ),
        starts: EVERY,
        coming: Coming::Where(
            "the record's journald of the diagnostics module starts in the window",
        ),
    },
    // The workload's stand-in of the claims of the layers
    // (`atomos_config::expectations::layers`, its prelude's `stand_in`),
    // stopped by `SIGKILL` as its unit's `KillSignal=` as each claim cleans
    // up: systemd says its main process killed and the unit failed.
    ListedLine {
        said: Instance::Words {
            program: "systemd",
            words: "atomos-layers-upper.service: Main process exited, code=killed, status=9/KILL",
        },
        why: Why::Claimed(LAYERS_STAND_IN),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::UnitFailed("atomos-layers-upper.service"),
        why: Why::Claimed(LAYERS_STAND_IN),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    // `atomos-init keep-the-sealed-host-key` asked in a transient unit of
    // the claim's own name, whose refusal the claim holds: systemd says
    // the unit failed.
    ListedLine {
        said: Instance::UnitFailed(SSH_HOST_KEY_SEALING_PROVEN_UNIT),
        why: Why::Claimed(&["ssh:host_key_sealing_proven"]),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::UnitFailed(SSH_HOST_KEY_HANDED_KEPT_UNIT),
        why: Why::Claimed(&["ssh:host_key_handed_kept"]),
        starts: &[StartOf::Desktop],
        coming: Coming::Always,
    },
];

/// What the test daemon says at `warning` as it begins, handed
/// [`breaker`]: a line no list names, in every start's window.
pub(crate) const BREAKER: &str = "the breaker of a start's list: a line no list names";

/// The system credential by which a start's test daemon says [`BREAKER`]
/// at `warning` before its first line (docs/boot/testd.md, "A line made to
/// warn"): the breaker of the claim [`said_its_list_and_its_breaker`]
/// makes, on the machine.
#[must_use]
pub(crate) fn breaker() -> Credential {
    credential("atomos.warned", BREAKER)
}

/// The start `start` said, read from `journal` -- the machine's, in
/// journald's export format as [`atomos_testkit::qemu::Machine::journal`]
/// hands it out, read by the journal's one reader of the format
/// ([`atomos_journal_export::forwarded`]), its machine handed [`breaker`]:
/// every line of it at `warning` or above one of [`LISTED`] for it but the
/// breaker's line alone, which the claim names as said and listed nowhere;
/// and every listed line it always says among them. The claim and its
/// breaker in one start: a start that says its list alone, or another line
/// besides, fails.
///
/// # Panics
///
/// Where it is not so, naming each line said and not listed and each
/// listed line not said; or where the start's end is not in the journal.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn said_its_list_and_its_breaker(start: StartOf, journal: &[u8]) {
    let entries = whole_entries(journal);
    let window = start_window(start, &entries).unwrap_or_else(|why| panic!("{why}"));
    let lines: Vec<String> = warned(&window).map(line).collect();
    println!(
        "{READ} {start:?}: at warning and above\n{}",
        lines.join("\n")
    );
    let departures = departures(start, &window, LISTED);
    assert!(
        broken_alone(&departures),
        "the {start:?} start did not say its list and its breaker's line alone -- each line \
         below but one naming {BREAKER:?} is the start's own:\n{}",
        departures.join("\n")
    );
}

/// Whether `departures` are the breaker's alone: one line said and listed
/// nowhere, [`BREAKER`]'s.
fn broken_alone(departures: &[String]) -> bool {
    matches!(departures, [only] if only.starts_with(UNLISTED) && only.ends_with(BREAKER))
}

/// The entries of the last boot in `entries` up to `start`'s end, at every
/// priority: a router's and a server's to the test daemon's first line, a
/// desktop's to the last entry read. Or, where the daemon's first line is
/// not there, why.
fn start_window(start: StartOf, entries: &[Fields]) -> Result<Vec<&Fields>, String> {
    let boot = entries
        .iter()
        .rev()
        .find_map(|entry| field_value(entry, "_BOOT_ID"))
        .ok_or_else(|| "the journal holds no entry of a boot".to_owned())?;
    let booted = entries
        .iter()
        .filter(|entry| field_value(entry, "_BOOT_ID") == Some(boot));
    let mut window = Vec::new();
    let mut ended = !start.ended_by_the_daemon();
    for entry in booted {
        if start.ended_by_the_daemon() && answer(entry).is_some() {
            ended = true;
            break;
        }
        window.push(entry);
    }
    if ended {
        Ok(window)
    } else {
        Err(format!(
            "the {start:?} start's journal holds no line of the test daemon's, which ends it: \
             it was not read whole"
        ))
    }
}

/// The entries of `window` at `warning` or above.
fn warned<'a>(window: &'a [&'a Fields]) -> impl Iterator<Item = &'a Fields> {
    window.iter().copied().filter(|entry| at_warning(entry))
}

/// Whether `entry` is said at `warning` or above.
fn at_warning(entry: &Fields) -> bool {
    field_value(entry, "PRIORITY")
        .and_then(|priority| priority.parse::<u8>().ok())
        .is_some_and(|priority| priority <= 4)
}

/// How a line said and listed nowhere is named.
const UNLISTED: &str = "said and listed nowhere -- name its carrier, its fact or the virtual \
                        machine in the list, or end it: ";

/// What is wrong with `window`, `start`'s entries, against `listed`: each
/// line at `warning` or above that no listed line is, and each listed line
/// of `start` that always comes and is none of them. Nothing where `start`
/// said its list alone.
fn departures(start: StartOf, window: &[&Fields], listed: &[ListedLine]) -> Vec<String> {
    let own: Vec<&ListedLine> = listed
        .iter()
        .filter(|listed| listed.starts.contains(&start))
        .collect();
    let counted = |at: usize, listed: &ListedLine| {
        window.get(at).is_some_and(|entry| is(entry, listed.said))
            && match listed.said {
                Instance::KernelDump { after } => {
                    follows(window.get(..at).unwrap_or_default(), after)
                }
                Instance::Message(_)
                | Instance::MessageHolding(..)
                | Instance::Words { .. }
                | Instance::UnitFailed(_) => true,
            }
            && match listed.why {
                Why::Claimed(claims) => answered_by(
                    window
                        .get(its_start_began(window, at) + 1..)
                        .unwrap_or_default(),
                    claims,
                ),
                Why::Carried(_) | Why::Fact(_) | Why::VirtualMachine(_) => true,
            }
    };
    let said: Vec<usize> = (0..window.len())
        .filter(|at| window.get(*at).is_some_and(|entry| at_warning(entry)))
        .collect();
    let mut wrong: Vec<String> = said
        .iter()
        .filter(|at| !own.iter().any(|listed| counted(**at, listed)))
        .filter_map(|at| window.get(*at))
        .map(|entry| format!("{UNLISTED}{}", line(entry)))
        .collect();
    wrong.extend(
        own.iter()
            .filter(|listed| listed.coming == Coming::Always)
            .filter(|listed| !said.iter().any(|at| counted(*at, listed)))
            .map(|listed| {
                format!(
                    "listed and not said -- take it out of the list where its cause ended: {} \
                     ({})",
                    listed.said,
                    why(listed.why)
                )
            }),
    );
    wrong
}

/// Whether `before` -- the entries before a dump's line -- ends in the
/// kernel's line that holds `after` and the dump's lines since it alone:
/// walking back over the kernel's entries, at every priority, each a line
/// of a dump until one that is not, which holds `after`. Another line of
/// the kernel's between them ends the dump; another program's line does
/// not, the journal holding every program's lines in the order they came.
fn follows(before: &[&Fields], after: &str) -> bool {
    before
        .iter()
        .rev()
        .filter(|entry| field_value(entry, "SYSLOG_IDENTIFIER") == Some("kernel"))
        .map(|entry| field_value(entry, "MESSAGE").unwrap_or_default())
        .find(|text| !of_a_dump(text))
        .is_some_and(|text| text.contains(after))
}

/// The x86 registers a stack dump of the kernel's says, each heading a line
/// of its registers (`RIP:`, `RAX:`, `R10:`, `FS:`, `CS:`, `CR2:` ...), as
/// Linux's `__show_regs` prints them: the debug registers' lines (`DR0:`,
/// `DR3:`) where they are set, and `PKRU:` where the processor has
/// protection keys.
const REGISTERS: [&str; 29] = [
    "RIP", "RSP", "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R08", "R09", "R10", "R11",
    "R12", "R13", "R14", "R15", "CS", "DS", "ES", "FS", "GS", "CR0", "CR2", "CR3", "CR4", "DR0",
    "DR3", "PKRU",
];

/// Whether the kernel's line `text` is one of a stack dump's: a frame or a
/// mark of one, indented; a line headed by one of [`REGISTERS`]; or the
/// dump's head.
fn of_a_dump(text: &str) -> bool {
    const HEADS: [&str; 5] = [
        "CPU: ",
        "Hardware name: ",
        "Workqueue: ",
        "Call Trace:",
        "Code: ",
    ];
    text.starts_with([' ', '\t'])
        || HEADS.iter().any(|head| text.starts_with(head))
        || text
            .split_once(": ")
            .is_some_and(|(register, _)| REGISTERS.contains(&register))
}

/// The claim the test daemon's line `entry` answers, where it is one of
/// its records: `TESTD <word> <claim>` and what follows.
fn answer(entry: &Fields) -> Option<&str> {
    let text = field_value(entry, "MESSAGE")?.strip_prefix(DAEMON)?;
    Some(text.split_whitespace().nth(1).unwrap_or_default())
}

/// Where in `window` the start of the unit the line at `at` is of began:
/// the first entry of the same start, its `INVOCATION_ID`, or the line
/// itself where it names none. systemd's lines of a unit and the test
/// daemon's answer reach the journal by two writers in no fixed order --
/// a stand-in's `Failed with result` seen after the answer of the claim
/// whose act stopped it, the stop ended before the answer --, so a line of
/// a unit is judged by its start, which its claim's act began.
fn its_start_began(window: &[&Fields], at: usize) -> usize {
    window
        .get(at)
        .and_then(|entry| field_value(entry, "INVOCATION_ID"))
        .and_then(|started| {
            window
                .iter()
                .position(|entry| field_value(entry, "INVOCATION_ID") == Some(started))
        })
        .map_or(at, |first| first.min(at))
}

/// Whether the daemon's next record in `after` -- the entries after a
/// line, or after its unit's start began ([`its_start_began`]) -- answers
/// one of the claims `claims`: the line was said in that claim's act, the
/// daemon asking one claim at a time.
fn answered_by(after: &[&Fields], claims: &[&str]) -> bool {
    after
        .iter()
        .find_map(|entry| answer(entry))
        .is_some_and(|claim| claims.contains(&claim))
}

/// Whether `entry` is an instance of `said`.
fn is(entry: &Fields, said: Instance) -> bool {
    let text = field_value(entry, "MESSAGE").unwrap_or_default();
    match said {
        Instance::Message(message) => identity::is(&identity_read(entry, text), message),
        Instance::MessageHolding(message, words) => identity::identity(&identity_read(entry, text))
            .is_some_and(|found| found.message.id == message.id && found.text.contains(words)),
        Instance::Words { program, words } => {
            field_value(entry, "SYSLOG_IDENTIFIER") == Some(program) && text.contains(words)
        }
        Instance::KernelDump { .. } => {
            field_value(entry, "SYSLOG_IDENTIFIER") == Some("kernel") && of_a_dump(text)
        }
        Instance::UnitFailed(unit) => {
            field_value(entry, "SYSLOG_IDENTIFIER") == Some("systemd")
                && text
                    .strip_prefix(unit)
                    .is_some_and(|rest| rest.starts_with(": Failed with result "))
        }
    }
}

/// What a listed line is, for a person: its message's name, or its
/// program and its words.
impl std::fmt::Display for Instance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Message(message) => write!(formatter, "the message {}", message.id),
            Self::MessageHolding(message, words) => {
                write!(formatter, "the message {} holding {words:?}", message.id)
            }
            Self::Words { program, words } => write!(formatter, "{program}: {words:?}"),
            Self::UnitFailed(unit) => write!(formatter, "systemd: {unit} failed"),
            Self::KernelDump { after } => {
                write!(formatter, "kernel: a stack dump after {after:?}")
            }
        }
    }
}

/// `why` a listed line is said, for a person.
fn why(why: Why) -> String {
    match why {
        Why::Carried(carrier) => format!("carried by {carrier}"),
        Why::Fact(fact) => format!("the fact: {fact}"),
        Why::VirtualMachine(what) => format!("the virtual machine's: {what}"),
        Why::Claimed(claims) => format!("the act of the claim {}, within it", claims.join(" or ")),
    }
}

/// `entry`, whose text is `text`, as the journal's identity reads it.
fn identity_read<'a>(entry: &'a Fields, text: &'a str) -> Read<'a> {
    Read {
        id: field_value(entry, "MESSAGE_ID"),
        identifier: field_value(entry, "SYSLOG_IDENTIFIER"),
        text,
    }
}

/// `entry` as one line: its priority, its program, its unit and its text.
fn line(entry: &Fields) -> String {
    format!(
        "<{}> {} [{}] {}",
        field_value(entry, "PRIORITY").unwrap_or("?"),
        field_value(entry, "SYSLOG_IDENTIFIER").unwrap_or("?"),
        field_value(entry, "_SYSTEMD_UNIT").unwrap_or("-"),
        field_value(entry, "MESSAGE").unwrap_or_default()
    )
}

/// An entry of a journal: its fields by name, in their order, each value
/// read as text, a byte that is none replaced.
type Fields = Vec<(String, String)>;

/// The entries of `journal`, in journald's export format as it forwards
/// them, read by the journal's one reader of the format
/// ([`atomos_journal_export::forwarded`]), each ended by its empty line: a
/// machine's journal read while it runs may end inside the entry being
/// written, which that reader keeps as whole as it reads, and which is
/// left out here, so that a half-written entry never enters a start's
/// window.
fn whole_entries(journal: &[u8]) -> Vec<Fields> {
    let mut read = atomos_journal_export::forwarded(journal);
    if !journal.ends_with(b"\n\n") {
        read.pop();
    }
    read.iter().map(fields).collect()
}

/// `entry`, as the journal's one reader of the export format read it
/// ([`atomos_journal_export::forwarded`]), as [`Fields`].
fn fields(entry: &Exported) -> Fields {
    entry
        .fields
        .iter()
        .map(|field| {
            (
                String::from_utf8_lossy(&field.name).into_owned(),
                String::from_utf8_lossy(&field.value).into_owned(),
            )
        })
        .collect()
}

/// The first value of the field `name` of `entry`.
fn field_value<'a>(entry: &'a Fields, name: &str) -> Option<&'a str> {
    entry
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
}

/// An entry of the boot `boot` at `priority`, said by `program` as `text`.
#[cfg(test)]
fn logged(boot: &str, priority: u8, program: &str, text: &str) -> Fields {
    vec![
        ("_BOOT_ID".to_owned(), boot.to_owned()),
        ("PRIORITY".to_owned(), priority.to_string()),
        ("SYSLOG_IDENTIFIER".to_owned(), program.to_owned()),
        ("MESSAGE".to_owned(), text.to_owned()),
    ]
}

/// A list of two lines: one a router always says, one a desktop says where
/// its cause holds.
#[cfg(test)]
const TWO: &[ListedLine] = &[
    ListedLine {
        said: Instance::Words {
            program: "kernel",
            words: "taints kernel",
        },
        why: Why::Fact("a module out of the tree"),
        starts: &[StartOf::Router],
        coming: Coming::Always,
    },
    ListedLine {
        said: Instance::Message(&COMPOSITOR_BAR_LATE),
        why: Why::VirtualMachine("software"),
        starts: &[StartOf::Desktop],
        coming: Coming::Where("load"),
    },
];

/// Verifies: M22.420 (a start read from the journal of a machine still
/// running). Technique: boundary -- a journal whole, one that ends between
/// two lines of the entry being written, and one that ends inside a
/// binary field's bytes. Oracle: journald's export format as it forwards
/// an entry (systemd's `JOURNAL_EXPORT_FORMATS`): an entry is whole at its
/// empty line, and the entries before the one being written are read whole.
#[test]
fn a_journal_is_read_up_to_the_entry_still_being_written() {
    let first = "_BOOT_ID=b1\nPRIORITY=4\nMESSAGE=one\n__MONOTONIC_TIMESTAMP=1\n\n";
    let second = "_BOOT_ID=b1\nPRIORITY=6\nMESSAGE=TESTD early-tasks\n__MONOTONIC_TIMESTAMP=2\n\n";
    let messages = |journal: &[u8]| -> Vec<String> {
        whole_entries(journal)
            .iter()
            .map(|entry| field_value(entry, "MESSAGE").unwrap_or_default().to_owned())
            .collect()
    };
    let whole = format!("{first}{second}");
    assert_eq!(messages(whole.as_bytes()), ["one", "TESTD early-tasks"]);
    let between = format!("{whole}_BOOT_ID=b1\nPRIORITY=3\nMESSAGE=half\n");
    assert_eq!(messages(between.as_bytes()), ["one", "TESTD early-tasks"]);
    let mut inside = format!("{whole}_BOOT_ID=b1\nPRIORITY=3\nMESSAGE\n").into_bytes();
    inside.extend_from_slice(&9_u64.to_le_bytes());
    inside.extend_from_slice(b"two\nli");
    assert_eq!(messages(&inside), ["one", "TESTD early-tasks"]);
    assert!(messages(b"").is_empty(), "an empty journal holds no entry");
}

/// Verifies: M22.420. Technique: state transition -- a router's start of
/// its last boot alone, ended by the daemon's first line: an earlier
/// boot's line, a line below `warning` judged as none and one after the
/// daemon's first left out. Oracle: the start's window as the module
/// defines it.
#[test]
fn a_start_is_its_last_boot_up_to_the_daemon_s_first_line_at_warning_and_above() {
    let entries = vec![
        logged("old", 3, "unbound", "a line of the boot before"),
        logged("new", 4, "kernel", "spl: taints kernel."),
        logged("new", 5, "systemd", "a notice"),
        logged("new", 6, "atomos-testd", "TESTD early-tasks journal=1"),
        logged("new", 3, "atomos-feeds", "a claim's own line"),
    ];
    let router = start_window(StartOf::Router, &entries).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(router, [&entries[1], &entries[2]]);
    assert_eq!(warned(&router).collect::<Vec<_>>(), [&entries[1]]);
    assert_eq!(
        departures(StartOf::Router, &router, TWO),
        Vec::<String>::new()
    );
    // A desktop's runs on to the last entry read.
    let desktop = start_window(StartOf::Desktop, &entries).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        warned(&desktop).collect::<Vec<_>>(),
        [&entries[1], &entries[4]]
    );
}

/// Verifies: M22.420 (the breakers: a unit made to warn once, a listed
/// line that no longer comes). Technique: fault injection. Oracle: each
/// wrong line named, a line said and not listed by its words, a listed
/// line not said by what it is; a line listed as coming where its cause
/// holds missed by none.
#[test]
fn a_line_said_and_not_listed_and_a_listed_line_not_said_each_fail_the_start() {
    let warned_once = logged("b", 4, "systemd", "atomos-made.service: made to warn once");
    assert_eq!(
        departures(StartOf::Router, &[&warned_once], TWO),
        [
            "said and listed nowhere -- name its carrier, its fact or the virtual machine in \
             the list, or end it: <4> systemd [-] atomos-made.service: made to warn once"
                .to_owned(),
            "listed and not said -- take it out of the list where its cause ended: kernel: \
             \"taints kernel\" (the fact: a module out of the tree)"
                .to_owned(),
        ]
    );
    // The desktop's line comes where its cause holds: its start without it
    // is whole.
    assert_eq!(departures(StartOf::Desktop, &[], TWO), Vec::<String>::new());
    // Another start's line is no line of this one's.
    let tainted = logged("b", 4, "kernel", "zfs: taints kernel");
    assert_eq!(departures(StartOf::Desktop, &[&tainted], TWO).len(), 1);
}

/// Verifies: M22.420 (a claim's own line counted within its act alone).
/// Technique: equivalence classes -- the line followed by its claim's
/// answer, by another claim's, and by none. Oracle: the daemon's round,
/// which asks one claim at a time and answers each as it is asked.
#[test]
fn a_claim_s_line_is_listed_within_that_claim_s_act_alone() {
    let failed = logged(
        "b",
        4,
        "systemd",
        "atomos-ssh-host-key-sealing-proven.service: Failed with result 'exit-code'.",
    );
    let its = logged(
        "b",
        6,
        "atomos-testd",
        "TESTD ok ssh:host_key_sealing_proven [ssh:-]\ttook=41",
    );
    let other = logged(
        "b",
        6,
        "atomos-testd",
        "TESTD ok ssh:host_key_ed25519 [ssh:-]\ttook=20",
    );
    let unlisted = format!(
        "said and listed nowhere -- name its carrier, its fact or the virtual machine in the \
         list, or end it: <4> systemd [-] {}",
        field_value(&failed, "MESSAGE").unwrap_or_default()
    );
    let not_said = "listed and not said -- take it out of the list where its cause ended: \
                    systemd: atomos-ssh-host-key-sealing-proven.service failed (the act of the \
                    claim ssh:host_key_sealing_proven, within it)";
    assert_eq!(
        departures(StartOf::Desktop, &[&failed, &its], CLAIMED),
        Vec::<String>::new()
    );
    assert_eq!(
        departures(StartOf::Desktop, &[&failed, &other, &its], CLAIMED),
        [unlisted.clone(), not_said.to_owned()]
    );
    assert_eq!(
        departures(StartOf::Desktop, &[&its, &failed], CLAIMED),
        [unlisted, not_said.to_owned()]
    );
}

/// The list of a claim's own line: the unit an SSH claim asks in, failed.
#[cfg(test)]
const CLAIMED: &[ListedLine] = &[ListedLine {
    said: Instance::UnitFailed(SSH_HOST_KEY_SEALING_PROVEN_UNIT),
    why: Why::Claimed(&["ssh:host_key_sealing_proven"]),
    starts: &[StartOf::Desktop],
    coming: Coming::Always,
}];

/// Verifies: M22.420 (the claim and its breaker in one start). Technique:
/// equivalence classes -- the breaker's line alone, nothing, the breaker's
/// line and another, another alone. Oracle: [`BREAKER`] said and listed
/// nowhere, and nothing else wrong.
#[test]
fn a_start_broken_by_its_breaker_alone_holds_the_claim() {
    let breaker = format!("{UNLISTED}<4> atomos-testd [atomos-testd.service] {BREAKER}");
    let another = format!("{UNLISTED}<4> kernel [-] a line nobody listed");
    assert!(broken_alone(std::slice::from_ref(&breaker)));
    assert!(!broken_alone(&[]));
    assert!(!broken_alone(&[breaker, another.clone()]));
    assert!(!broken_alone(&[another]));
    assert!(!broken_alone(&[format!(
        "listed and not said -- take it out of the list where its cause ended: {BREAKER}"
    )]));
}

/// Verifies: M22.420 (a loaded build VM's stall, and its stack dump).
/// Technique: equivalence classes -- a dump after the stall it is listed
/// after, a dump after another line, a dump the kernel's other line
/// parted from the stall, one another program's line parts, a line of the
/// kernel's after the dump that is none of it (a machine check), and a line
/// of no dump. Oracle: the kernel's lines of a stall in the gates' captures
/// (`sealed`, 2026-12-28); the review of 2026-12-31 (quietstart's second,
/// item 2) for the fault a stall must never mask.
#[test]
fn a_kernel_s_stack_dump_is_listed_after_the_line_it_is_listed_after_alone() {
    let stall = logged(
        "b",
        3,
        "kernel",
        "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:",
    );
    let dump = [
        "CPU: 0 UID: 0 PID: 14 Comm: kworker/u4:1 Not tainted 6.12.122+deb13-amd64 #1",
        "Hardware name: QEMU Standard PC (Q35 + ICH9, 2009)",
        "RIP: 0010:console_flush_all+0x2d3/0x3f0",
        "R10: ffffd22300087bc8 R11: 20676e6965657246 R12: 0000000000000000",
        "CS:  0010 DS: 0000 ES: 0000 CR0: 0000000080050033",
        "DR0: 0000000000000000 DR1: 0000000000000000 DR2: 0000000000000000",
        "DR3: 0000000000000000 DR6: 00000000fffe0ff0 DR7: 0000000000000400",
        "PKRU: 55555554",
        "Call Trace:",
        " <TASK>",
        " ? srso_return_thunk+0x5/0x5f",
    ]
    .map(|text| logged("b", 4, "kernel", text));
    let mut stalled: Vec<&Fields> = vec![&stall];
    stalled.extend(dump.iter());
    assert_eq!(
        departures(StartOf::Router, &stalled, LISTED_FOR_A_STALL),
        Vec::<String>::new()
    );
    let other = logged("b", 4, "kernel", "a line nobody listed");
    let mut after_another: Vec<&Fields> = vec![&other];
    after_another.extend(dump.iter());
    assert_eq!(
        departures(StartOf::Router, &after_another, LISTED_FOR_A_STALL).len(),
        1 + dump.len()
    );
    // A fault said after the stall's dump is no line of it: named.
    let fault = logged(
        "b",
        4,
        "kernel",
        "MCE: [Hardware Error]: Machine check events logged",
    );
    let mut then_a_fault = stalled.clone();
    then_a_fault.push(&fault);
    assert_eq!(
        departures(StartOf::Router, &then_a_fault, LISTED_FOR_A_STALL),
        vec![format!("{UNLISTED}{}", line(&fault))]
    );
    // The kernel's line between the stall and a dump, at any priority,
    // ends the stall's: each of the dump's lines is named.
    let between = logged("b", 6, "kernel", "virtio_net virtio1 enp0s2: renamed");
    let mut parted: Vec<&Fields> = vec![&stall, &between];
    parted.extend(dump.iter());
    assert_eq!(
        departures(StartOf::Router, &parted, LISTED_FOR_A_STALL).len(),
        dump.len()
    );
    // Another program's line between them parts nothing.
    let beside = logged("b", 6, "systemd", "Started a unit.");
    let mut interleaved: Vec<&Fields> = vec![&stall, &beside];
    interleaved.extend(dump.iter());
    assert_eq!(
        departures(StartOf::Router, &interleaved, LISTED_FOR_A_STALL),
        Vec::<String>::new()
    );
    for text in [
        "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:",
        "MCE: [Hardware Error]: Machine check events logged",
        "PCI: Using configuration type 1 for base access",
        "PM: hibernation: Registered nosave memory",
        "AB: two capitals",
    ] {
        assert!(!of_a_dump(text), "{text}");
    }
    assert!(!of_a_dump("hrtimer: interrupt took 13916030 ns"));
    assert!(!of_a_dump("Disabling lock debugging due to kernel taint"));
}

/// Verifies: M22.420 (a router's second start, once a feed was fetched).
/// Technique: equivalence classes -- a line of a feed not yet fetched in
/// the router's first start, and in the router on a pool's start after its
/// reboot. Oracle: the brief's question, what a router's second start says
/// once a feed was fetched -- none of the four lines of its feeds before
/// their first fetch, which a pool keeps (decision 0094).
#[test]
fn a_router_s_start_after_its_reboot_lists_none_of_its_feeds_lines_before_a_fetch() {
    let open = logged(
        "b",
        4,
        "atomos-feeds",
        "feodo: no version of it is believed, and the firewall drops nothing by it",
    );
    let unlisted = |start: StartOf| -> Vec<String> {
        departures(start, &[&open], LISTED)
            .into_iter()
            .filter(|departure| departure.starts_with(UNLISTED))
            .collect()
    };
    assert_eq!(unlisted(StartOf::Router), Vec::<String>::new());
    assert_eq!(
        unlisted(StartOf::RouterRebooted),
        vec![format!("{UNLISTED}{}", line(&open))]
    );
}

/// Verifies: M22.420 and M22.800 (lease-names' refusals said again, each
/// listed by its reason). Technique: equivalence classes -- a refusal for
/// each of the four reasons lease-names gives, in the router on a pool's
/// start after its reboot, and that start without any. Oracle: lease-names'
/// reasons (`because` in `atomos_modules::kea`); the interdiff review of
/// 2027-01-01 (quietstart's, items 1 and 2): a project machine's name
/// refused is never masked, and the leases kept from before are a cause the
/// test does not decide.
#[test]
fn a_refusal_of_lease_names_is_listed_by_its_reason_and_where_leases_were_kept() {
    let refused = |why: &str| {
        logged(
            "b",
            4,
            "lease-names",
            &format!("refused printer to 52:54:00:12:34:56 at 192.168.2.50: {why}"),
        )
    };
    let unlisted = |entry: &Fields| -> Vec<String> {
        departures(StartOf::RouterRebooted, &[entry], LISTED)
            .into_iter()
            .filter(|departure| departure.starts_with(UNLISTED))
            .collect()
    };
    for listed in [
        "held by another lease while it lasts",
        "a name no client is given",
    ] {
        assert_eq!(unlisted(&refused(listed)), Vec::<String>::new(), "{listed}");
    }
    for named in [
        "the name of a machine of the project, bound to another hardware address or to none",
        "a name the network publishes already",
    ] {
        let entry = refused(named);
        assert_eq!(
            unlisted(&entry),
            vec![format!("{UNLISTED}{}", line(&entry))]
        );
    }
    // No lease kept from before: the start says none, and is whole of them.
    assert!(
        departures(StartOf::RouterRebooted, &[], LISTED)
            .iter()
            .all(|departure| !departure.contains("lease-names")),
        "{:?}",
        departures(StartOf::RouterRebooted, &[], LISTED)
    );
}

/// Verifies: M22.420 (the desktop's start on develop 3bf724a9e80b: the
/// steerer's missing record, M24.79's race, the layers' stand-in).
/// Technique: equivalence classes -- each line in the desktop's start as
/// the desktop QEMU test's journal of 2027-01-01 holds it, beside a line of
/// the same message or unit that is none of them: the record refused past
/// its horizon, and the stand-in killed in another claim's act. Oracle:
/// that journal (vm-qemu run atomos-quietstart-qemu-20270101T033840-4110983),
/// each kill line followed by its claim's answer.
#[test]
fn a_desktop_start_lists_its_missing_record_its_race_and_its_layers_stand_in_alone() {
    let vouched = |text: &str| {
        let mut entry = logged("b", 4, "atomos-time", text);
        entry.push((
            "MESSAGE_ID".to_owned(),
            VOUCHED_TIME_FAILED
                .message_id
                .expect("a journal message has its MESSAGE_ID")
                .to_string(),
        ));
        entry
    };
    let missing = vouched(
        "the latest time the machine vouches for is not read, and the image's date alone bounds \
         the clock this boot, nothing kept: the TPM holds no NV index at the handle of the record \
         of the latest time the machine vouches for, 0x01a70009: atomos Setup defines it as it \
         installs the machine",
    );
    let raced = logged(
        "b",
        4,
        "systemd",
        "atomos-ssh-host-key-seal.service: Supervising process 534 which is not our child. We'll \
         most likely not notice when it exits.",
    );
    let killed = logged(
        "b",
        4,
        "systemd",
        "atomos-layers-upper.service: Main process exited, code=killed, status=9/KILL",
    );
    let failed = logged(
        "b",
        4,
        "systemd",
        "atomos-layers-upper.service: Failed with result 'signal'.",
    );
    let bounded = logged(
        "b",
        6,
        "atomos-testd",
        "TESTD ok layers:workload_bounded [layers:-]\t\ttook=231",
    );
    let floor = logged(
        "b",
        6,
        "atomos-testd",
        "TESTD ok layers:floor [layers:-]\t\ttook=214",
    );
    let unlisted = |window: &[&Fields]| -> Vec<String> {
        departures(StartOf::Desktop, window, LISTED)
            .into_iter()
            .filter(|departure| departure.starts_with(UNLISTED))
            .collect()
    };
    assert_eq!(
        unlisted(&[&missing, &raced, &killed, &failed, &bounded]),
        Vec::<String>::new()
    );
    let past = vouched(
        "the record of the latest time the machine vouches for holds 4102444800 s since 1970, \
         past the image's horizon",
    );
    assert_eq!(
        unlisted(&[&past, &killed, &failed, &floor]),
        [&past, &killed, &failed].map(|entry| format!("{UNLISTED}{}", line(entry)))
    );
}

/// Verifies: M22.420 (the desktop's start on baccfa10fc95: the stand-in's
/// `Failed with result` seen after its claim's answer). Technique:
/// state-transition -- a start of the stand-in whose last line came after
/// the answer of the claim whose act stopped it, and one begun after that
/// answer, which no claim of the stand-in answers. Oracle: that journal
/// (QA's run atomos-qa-c10p-qemu-20270102T175404-2693770, the start
/// 80dd69f8), each line of a start judged by where its start began.
#[test]
fn a_stand_in_s_line_after_its_claim_s_answer_is_judged_by_its_start() {
    let of = |started: &str, text: &str| {
        let mut entry = logged("b", 4, "systemd", text);
        entry.push(("INVOCATION_ID".to_owned(), started.to_owned()));
        entry
    };
    let start_of = |started: &str| {
        let mut entry = of(started, "Started atomos-layers-upper.service.");
        entry.retain(|(field, _)| field != "PRIORITY");
        entry.push(("PRIORITY".to_owned(), "6".to_owned()));
        entry
    };
    let killed = "atomos-layers-upper.service: Main process exited, code=killed, status=9/KILL";
    let failed = "atomos-layers-upper.service: Failed with result 'signal'.";
    let weighed = logged(
        "b",
        6,
        "atomos-testd",
        "TESTD ok layers:workload_units_weighed [layers:-]\t\ttook=96",
    );
    let floor = logged(
        "b",
        6,
        "atomos-testd",
        "TESTD ok layers:floor [layers:-]\t\ttook=214",
    );
    let unlisted = |window: &[&Fields]| -> Vec<String> {
        departures(StartOf::Desktop, window, LISTED)
            .into_iter()
            .filter(|departure| departure.starts_with(UNLISTED))
            .collect()
    };
    let (start, its_kill, its_end) = (start_of("80dd"), of("80dd", killed), of("80dd", failed));
    assert_eq!(
        unlisted(&[&start, &its_kill, &weighed, &its_end]),
        Vec::<String>::new()
    );
    let (late, late_kill, late_end) = (start_of("9ef3"), of("9ef3", killed), of("9ef3", failed));
    assert_eq!(
        unlisted(&[&weighed, &late, &late_kill, &late_end, &floor]),
        [&late_kill, &late_end].map(|entry| format!("{UNLISTED}{}", line(entry)))
    );
}

/// A stall and its dump, as [`LISTED`] lists them.
#[cfg(test)]
const LISTED_FOR_A_STALL: &[ListedLine] = &[
    ListedLine {
        said: kernel("rcu: "),
        why: Why::VirtualMachine("load"),
        starts: &[StartOf::Router],
        coming: Coming::Where("load"),
    },
    ListedLine {
        said: Instance::KernelDump { after: "rcu: " },
        why: Why::VirtualMachine("load"),
        starts: &[StartOf::Router],
        coming: Coming::Where("load"),
    },
];

/// Verifies: M22.420. Technique: error guessing -- a journal without the
/// daemon's first line, and one without any entry. Oracle: each said, never
/// a start read short.
#[test]
fn a_start_whose_end_is_not_in_the_journal_is_not_judged() {
    let entries = vec![logged("b", 4, "kernel", "spl: taints kernel.")];
    assert_eq!(
        start_window(StartOf::PoolMade, &entries),
        Err(
            "the PoolMade start's journal holds no line of the test daemon's, which ends it: \
             it was not read whole"
                .to_owned()
        )
    );
    assert_eq!(
        start_window(StartOf::Router, &[]),
        Err("the journal holds no entry of a boot".to_owned())
    );
}

/// Verifies: M22.420 (a message of atomos's matched by its identity, never
/// its prose). Technique: equivalence classes -- the message's identifier
/// on the native protocol, its name at the head of a stream's line, and its
/// words under no identity. Oracle: `atomos_journal::identity`.
#[test]
fn a_message_of_atomos_s_is_matched_by_its_identity() {
    let mut native = logged("b", 4, "atomos-compositor", "no top bar was shown");
    native.push((
        "MESSAGE_ID".to_owned(),
        COMPOSITOR_BAR_LATE
            .message_id
            .expect("a journal message has its MESSAGE_ID")
            .to_string(),
    ));
    assert!(is(&native, Instance::Message(&COMPOSITOR_BAR_LATE)));
    let streamed = logged(
        "b",
        4,
        "atomos-test-setup",
        "[test-setup-escrowed-nowhere] the image carries no recovery key",
    );
    assert!(is(
        &streamed,
        Instance::Message(&TEST_SETUP_ESCROWED_NOWHERE)
    ));
    let unnamed = logged("b", 4, "atomos-compositor", "no top bar was shown");
    assert!(!is(&unnamed, Instance::Message(&COMPOSITOR_BAR_LATE)));
}

/// Verifies: M22.420. Technique: inspection -- every listed line names a
/// start, and no line stands twice. Oracle: the list's own rule: a line of
/// several starts stands once, with its starts.
#[test]
fn every_listed_line_stands_once_with_its_starts() {
    for (at, listed) in LISTED.iter().enumerate() {
        assert!(!listed.starts.is_empty(), "{listed:?} names no start");
        assert!(
            LISTED[..at]
                .iter()
                .all(|earlier| earlier.said != listed.said),
            "{:?} stands twice",
            listed.said
        );
    }
}

/// Verifies: M22.420 (a message's case, a named unit's failure). Technique:
/// equivalence classes -- a message holding the case's words and the same
/// message of another case; the unit's failure, a transient unit's of
/// systemd-run's own name, and the unit's name in another line. Oracle: the
/// shell's two answers of `SHELL_QUICK_SETTING_NOT_ANSWERED`, systemd's line
/// of a failed unit.
#[test]
fn a_message_s_case_and_a_named_unit_s_failure_are_matched_as_listed() {
    let case = Instance::MessageHolding(
        &SHELL_QUICK_SETTING_NOT_ANSWERED,
        "the session manager could not say whether the machine may",
    );
    let mut asked = logged(
        "b",
        4,
        "atomos-shell",
        "the session manager could not say whether the machine may suspend: denied",
    );
    asked.push((
        "MESSAGE_ID".to_owned(),
        SHELL_QUICK_SETTING_NOT_ANSWERED
            .message_id
            .expect("a journal message has its MESSAGE_ID")
            .to_string(),
    ));
    assert!(is(&asked, case));
    let mut other = logged(
        "b",
        4,
        "atomos-shell",
        "the notification daemon's state could not be read: no owner",
    );
    other.push((
        "MESSAGE_ID".to_owned(),
        SHELL_QUICK_SETTING_NOT_ANSWERED
            .message_id
            .expect("a journal message has its MESSAGE_ID")
            .to_string(),
    ));
    assert!(!is(&other, case));
    let unit = Instance::UnitFailed(SSH_HOST_KEY_HANDED_KEPT_UNIT);
    let failed = logged(
        "b",
        4,
        "systemd",
        "atomos-ssh-host-key-handed-kept.service: Failed with result 'exit-code'.",
    );
    assert!(is(&failed, unit));
    let transient = logged(
        "b",
        4,
        "systemd",
        "run-p1255-i1555.service: Failed with result 'exit-code'.",
    );
    assert!(!is(&transient, unit));
    let named = logged(
        "b",
        4,
        "systemd",
        "atomos-ssh-host-key-handed-kept.service: Main process exited",
    );
    assert!(!is(&named, unit));
}

/// Verifies: M22.420. Technique: equivalence classes -- each form of what
/// a line is and of why it is said. Oracle: the words a failure names a
/// listed line by.
#[test]
fn a_listed_line_is_named_by_what_it_is_and_why_it_is_said() {
    assert_eq!(
        [
            Instance::Message(&COMPOSITOR_BAR_LATE).to_string(),
            Instance::MessageHolding(&SHELL_QUICK_SETTING_NOT_ANSWERED, "may").to_string(),
            Instance::Words {
                program: "kernel",
                words: "taints"
            }
            .to_string(),
            Instance::UnitFailed("a.service").to_string(),
        ],
        [
            "the message compositor-bar-late".to_owned(),
            "the message shell-quick-setting-not-answered holding \"may\"".to_owned(),
            "kernel: \"taints\"".to_owned(),
            "systemd: a.service failed".to_owned(),
        ]
    );
    assert_eq!(
        [
            why(Why::Carried("a brief")),
            why(Why::Fact("a fact")),
            why(Why::VirtualMachine("QEMU")),
            why(Why::Claimed(&["a:claim"])),
            why(Why::Claimed(&["a:claim", "b:claim"])),
        ],
        [
            "carried by a brief",
            "the fact: a fact",
            "the virtual machine's: QEMU",
            "the act of the claim a:claim, within it",
            "the act of the claim a:claim or b:claim, within it",
        ]
    );
}
