// SPDX-License-Identifier: Apache-2.0

//! The kernel's settings an image holds (§12), as one table: the hardening
//! module writes them into a `sysctl.d(5)` file from it, and the hardening
//! claims ask the running kernel for each of its rows -- so that no setting
//! is written that nothing asks for, nor asked for that nothing writes
//! (archreview-r5 R5-6: written twice, the two had drifted, and one key was
//! written that no claim read).
//!
//! Two rows the configuration decides, neither by a field of its own:
//! whether the machine forwards ([`forwarding`]), and Yama's ptrace scope
//! ([`PtraceScope`], Q-577) -- 1 where a desktop session is configured, 2
//! everywhere else -- with the one word of the kernel's command line that
//! goes with the scope ([`PtraceScope::forced_writes`]).

use super::{Check, quoted};
use crate::schema::Config;

/// Where the hardening module writes [`kernel_settings`] (`atomos-modules`).
/// The number puts it after a distribution's own files, which is where a
/// system's own answer belongs.
pub const KERNEL_SETTINGS_FILE: &str = "/etc/sysctl.d/90-atomos.conf";

/// The setting that says whether the machine forwards packets: one of the
/// two of [`kernel_settings`] the configuration decides ([`forwarding`]).
pub const FORWARDING: &str = "net.ipv4.ip_forward";

/// Yama's ptrace scope: who may trace a process, and with it read and
/// write its memory through `/proc/<pid>/mem` (the kernel's
/// `Documentation/admin-guide/LSM/Yama.rst`). One of the two rows of
/// [`kernel_settings`] the configuration decides ([`PtraceScope::of`]).
pub const PTRACE_SCOPE: &str = "kernel.yama.ptrace_scope";

/// One of the kernel's settings an image holds (§12): one row, which the
/// hardening module writes into [`KERNEL_SETTINGS_FILE`] as a kernel
/// parameter ([`Self::parameter`]) and the claims ask the running kernel
/// for -- so that no setting is written that nothing claims, and none is
/// claimed that nothing writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelSetting {
    /// One setting by its whole name, held at a value: claimed as
    /// `hardening:<facet>`, read under `/proc/sys` by the test daemon.
    Held {
        /// What its claim is called after `hardening:`.
        facet: &'static str,
        /// The setting, as `sysctl(8)` names it.
        key: &'static str,
        /// The value it holds.
        value: &'static str,
    },
    /// A switch every IPv4 interface has, `net.ipv4.conf.<interface>.<switch>`,
    /// held off on all of them, by name or not: `all` and `default`, those
    /// there when the file is read -- made with the kernel's own value, which
    /// `default` does not reach -- and those made later. The kernel acts on
    /// such a switch when `all` *or* the interface says so. Written as the one
    /// line `net.ipv4.conf.*.<switch> = 0`, `*` being every interface
    /// systemd-sysctl finds, `all` and `default` among them; claimed as
    /// `hardening:<facet>` of `all`, and `hardening:<facet>/everywhere` of
    /// every interface at once.
    OffEverywhere {
        /// What its claims are called after `hardening:`.
        facet: &'static str,
        /// The switch, the last part of the setting's name.
        switch: &'static str,
    },
}

impl KernelSetting {
    /// The kernel parameter that sets it, as `sysctl.d(5)` spells it: its
    /// key and its value.
    #[must_use]
    pub fn parameter(self) -> (String, &'static str) {
        match self {
            Self::Held { key, value, .. } => (key.to_owned(), value),
            Self::OffEverywhere { switch, .. } => (format!("net.ipv4.conf.*.{switch}"), "0"),
        }
    }
}

/// Settings that hold on every image, whatever it is for; [`kernel_settings`]
/// adds the ptrace scope ([`PtraceScope::setting`]) and [`forwarding`]. The
/// hardening claims are derived from its rows.
pub(super) const ALWAYS: &[KernelSetting] = &[
    // Somebody flooding half-open connections does not get to fill the table.
    held("syncookies", "net.ipv4.tcp_syncookies", "1"),
    // A packet claiming to come from a direction it could not have come from
    // is dropped by the firewall's early chain, once (`fib saddr . iif`;
    // `firewall:unspoofed/<network>` claims it): the kernel's own filter is
    // off, on every interface made later too -- it would look every
    // forwarded packet's route up a second time.
    held("rp_filter/all", "net.ipv4.conf.all.rp_filter", "0"),
    held("rp_filter/default", "net.ipv4.conf.default.rp_filter", "0"),
    held("arp_filter/all", "net.ipv4.conf.all.arp_filter", "1"),
    held(
        "arp_filter/default",
        "net.ipv4.conf.default.arp_filter",
        "1",
    ),
    // Redirects are a way to be told where to send traffic by somebody who
    // does not get to decide that; and a redirect from a gateway the machine
    // already uses is still somebody else deciding it (CIS Debian 13 3.3.x).
    // The kernel sends one when `all` *or* the interface says so, and takes
    // one the same way on a machine that does not forward.
    KernelSetting::OffEverywhere {
        facet: "redirects/accept",
        switch: "accept_redirects",
    },
    KernelSetting::OffEverywhere {
        facet: "redirects/send",
        switch: "send_redirects",
    },
    KernelSetting::OffEverywhere {
        facet: "redirects/secure",
        switch: "secure_redirects",
    },
    // Source routing lets the sender pick the path, which is a way around
    // every rule that depends on where a packet arrived.
    held("source_route", "net.ipv4.conf.all.accept_source_route", "0"),
    held(
        "source_route/default",
        "net.ipv4.conf.default.accept_source_route",
        "0",
    ),
    // Impossible addresses are logged rather than ignored: they are the first
    // sign of something misconfigured or somebody probing -- on an interface
    // made later, too.
    held("martians", "net.ipv4.conf.all.log_martians", "1"),
    held(
        "martians/default",
        "net.ipv4.conf.default.log_martians",
        "1",
    ),
    // The three that cost nothing at all.
    held("aslr", "kernel.randomize_va_space", "2"),
    held("kptr", "kernel.kptr_restrict", "2"),
    held("dmesg", "kernel.dmesg_restrict", "1"),
    // IPv6 is not partially supported. It is off, and "off" is checkable.
    held("ipv6/all", "net.ipv6.conf.all.disable_ipv6", "1"),
    held("ipv6/default", "net.ipv6.conf.default.disable_ipv6", "1"),
    // Cut to atomos (§12e, the hardening module's page), against CIS Debian
    // 13 1.5 and 3.3 and the Kernel Self-Protection Project. The kernel's own
    // defaults, said so that they are checked: no answer to a ping sent to a
    // broadcast address, nothing logged for a malformed ICMP error.
    held(
        "icmp/broadcasts",
        "net.ipv4.icmp_echo_ignore_broadcasts",
        "1",
    ),
    held(
        "icmp/bogus",
        "net.ipv4.icmp_ignore_bogus_error_responses",
        "1",
    ),
    // A program that crashes leaves no copy of its memory behind: not a core
    // file beside it -- a file of its own (§12d), with whatever secret it
    // held -- and not one of a program that changed its user. The kernel says
    // that it crashed, in the journal.
    held("core_dumps", "kernel.core_pattern", "|/bin/false"),
    held("core_dumps/setuid", "fs.suid_dumpable", "0"),
    // What the Kernel Self-Protection Project recommends and nothing here
    // uses: no line discipline loaded for an account that asks, no other
    // kernel started with kexec, no magic SysRq keys -- a stuck machine is
    // started again, and gives way to the version before by the boot count
    // (decision 0067) -- and BPF for root alone, hardened.
    held("ldisc_autoload", "dev.tty.ldisc_autoload", "0"),
    held("kexec", "kernel.kexec_load_disabled", "1"),
    // No io_uring instance made for any process, root's included: its
    // operations run past every seccomp filter, and the kernel's exploits
    // have gone through it (D-20261227-1555-9). The kernel's own switch, on
    // Debian's kernel, until M24.13: every image lays it, and it has
    // io_uring. The line's kernel is built without it (decision 0300); when
    // M24.13 lays it, this row, kexec's and sysrq's are derived from its
    // configuration (M24.13 waits for them). Its effect is claimed as well
    // (`hardening:io_uring/refused/<side>`).
    held("io_uring", "kernel.io_uring_disabled", "2"),
    // A kernel that panics reboots ten seconds after, its message on the
    // console, rather than staying where it stopped: Debian's stays, and a
    // machine nobody sits at without a watchdog would stay with it (Q-296).
    held("panic/reboots", "kernel.panic", "10"),
    held("sysrq", "kernel.sysrq", "0"),
    held("bpf/unprivileged", "kernel.unprivileged_bpf_disabled", "1"),
    held("bpf/jit", "net.core.bpf_jit_harden", "2"),
    held("perf", "kernel.perf_event_paranoid", "3"),
    // A FIFO or a file in a directory everybody may write to, sticky, that
    // somebody else made is not opened for writing by its name.
    held("protected/fifos", "fs.protected_fifos", "2"),
    held("protected/regular", "fs.protected_regular", "2"),
    // Values the machine has already -- systemd's for the links, the Debian
    // kernel's for the rest -- said so that they are checked (the Kernel
    // Self-Protection Project's, measurement 0063): no link followed and no
    // hard link made to a file somebody else owns, in a directory everybody
    // may write to; no character pushed into another's terminal; and no page
    // fault a user's program handles for the kernel, which is how a race in
    // the kernel is held open long enough to win.
    held("protected/symlinks", "fs.protected_symlinks", "1"),
    held("protected/hardlinks", "fs.protected_hardlinks", "1"),
    held("tiocsti", "dev.tty.legacy_tiocsti", "0"),
    held("userfaultfd", "vm.unprivileged_userfaultfd", "0"),
];

/// A row of [`ALWAYS`] held at a value.
const fn held(facet: &'static str, key: &'static str, value: &'static str) -> KernelSetting {
    KernelSetting::Held { facet, key, value }
}

/// The ptrace scope an image runs with (Q-577): a function of what its
/// configuration contains, decided here alone -- the hardening module
/// writes it ([`Self::setting`]), the delivery step writes the word of the
/// kernel's command line that goes with it ([`Self::forced_writes`]), and
/// the claims hold the machine to both.
///
/// Scope 2 refuses `PTRACE_TRACEME` too, so that under it `gdb ./prog`,
/// `strace` and `rr` fail even on what they start themselves; where a
/// person runs programs of their own from a terminal of a desktop session,
/// that contradicts the terminal's rule (Q-575: programs started from a
/// terminal may do everything the person may). Scope 1 keeps what a
/// debugger needs -- a process traces what it started -- and refuses a
/// stranger: no program of the person's session attaches to one it did
/// not start, the person's own included, and every secret holder of the
/// session is undumpable besides. The sysctl is the machine's, so the
/// services of a machine with a desktop session run under scope 1 too
/// (Q-577 as amended on 2026-12-23). Everywhere else scope 2 stays, and
/// nothing of a person's traces anything of the machine's namespace --
/// in a namespace of her own, root in it, her strace traces what she
/// starts there (measured 2026-12-31). Both scopes ask
/// `CAP_SYS_PTRACE` in the target's user namespace, which a person holds in
/// every namespace she makes; so these hold of what runs in the machine's
/// namespace, or in one root owns (`docs/modules/hardening.md`, "Who may
/// trace a process").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtraceScope {
    /// Scope 1: a process traces its own descendants alone, or one that
    /// named it its tracer (`PR_SET_PTRACER`) -- unless it holds
    /// `CAP_SYS_PTRACE`, which a person's process does not.
    Descendants,
    /// Scope 2: only a process with `CAP_SYS_PTRACE` traces another.
    Administrators,
}

impl PtraceScope {
    /// The scope of the image `config` describes: [`Self::Descendants`]
    /// where it configures a desktop session, [`Self::Administrators`]
    /// everywhere else -- a kiosk's one page included, which has no
    /// person and no terminal, and a person's login without a desktop
    /// session (Q-577 names the desktop session).
    #[must_use]
    pub const fn of(config: &Config) -> Self {
        if config.desktop.is_some() {
            Self::Descendants
        } else {
            Self::Administrators
        }
    }

    /// The value `sysctl` reads and writes for it.
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Descendants => "1",
            Self::Administrators => "2",
        }
    }

    /// The scope `value` stands for, as [`Self::value`] writes it: none for
    /// a value atomos never sets -- 0, which lets any process of an account
    /// trace any other of it, or 3, which takes the debugger from root too
    /// and only a reboot undoes.
    #[must_use]
    pub fn of_value(value: &str) -> Option<Self> {
        [Self::Descendants, Self::Administrators]
            .into_iter()
            .find(|scope| scope.value() == value)
    }

    /// Its row of [`kernel_settings`], claimed as `hardening:ptrace`.
    #[must_use]
    pub const fn setting(self) -> KernelSetting {
        held("ptrace", PTRACE_SCOPE, self.value())
    }

    /// The word of the kernel's command line that goes with it: who may
    /// write through `/proc/<pid>/mem` to what a process mapped read-only
    /// -- a debugger's privilege, and a way past a process's protection of
    /// its own code (measurement 0063 and its amendment of 2026-12-30).
    /// Under scope 2, nobody: nothing of a person's debugs there. Under
    /// scope 1, the process's own tracer alone: a debugger writes its
    /// breakpoints into the code of the program it traces -- GDB through
    /// that file; under `never` its breakpoints are never hit and a byte it
    /// writes into the code is refused -- and no process that is not
    /// tracing it writes there, as under `never`.
    #[must_use]
    pub const fn forced_writes(self) -> &'static str {
        match self {
            Self::Descendants => "proc_mem.force_override=ptrace",
            Self::Administrators => "proc_mem.force_override=never",
        }
    }
}

/// Forwarding, one of the two kernel settings the configuration decides,
/// and it decides it without a field: on for a machine that runs a network of its
/// own, which is a router, or is a member of a cluster, which forwards
/// between its pods (`forwards`, [`Config::forwards`]), and off for one that
/// only joins other people's -- a consumer-only machine that forwards is a
/// router nobody asked for. Written either way, never left out: "forwarding
/// is off" is a setting somebody can read, and an absent line is a default
/// somebody has to look up.
///
/// [`Config::forwards`]: crate::schema::Config::forwards
#[must_use]
pub const fn forwarding(forwards: bool) -> KernelSetting {
    held("ip_forward", FORWARDING, if forwards { "1" } else { "0" })
}

/// Every kernel setting an image holds: what every image holds, its ptrace
/// scope `ptrace` ([`PtraceScope::setting`]), and [`forwarding`] last. The
/// hardening module's file holds them in the order of their keys, as every
/// kernel parameter's file is written.
pub fn kernel_settings(forwards: bool, ptrace: PtraceScope) -> impl Iterator<Item = KernelSetting> {
    ALWAYS
        .iter()
        .copied()
        .chain([ptrace.setting(), forwarding(forwards)])
}

/// That the kernel setting `name` holds `value`, as the test daemon reads it
/// ([`Check::KernelSetting`]).
pub(super) fn kernel_setting(name: &str, value: &str) -> Check {
    Check::KernelSetting {
        name: name.to_owned(),
        value: value.to_owned(),
        held: true,
    }
}

/// What a breaker's script runs to give the kernel setting at `path` --
/// its path under `/proc/sys`, a dot within a part a dot -- the value
/// `value`: written to its file, as `sysctl.d(5)` writes it, no program
/// asked.
pub(super) fn setting_written(path: &str, value: &str) -> String {
    format!(
        "echo {} > {}",
        quoted(value),
        quoted(&format!("/proc/sys/{path}"))
    )
}

#[cfg(test)]
mod tests {
    use super::{ALWAYS, FORWARDING, KernelSetting, PTRACE_SCOPE, PtraceScope, kernel_settings};

    /// The table's rows as its file spells them.
    fn lines(forwards: bool, ptrace: PtraceScope) -> Vec<String> {
        kernel_settings(forwards, ptrace)
            .map(KernelSetting::parameter)
            .map(|(key, value)| format!("{key} = {value}"))
            .collect()
    }

    /// The rows two tables differ in, side by side.
    fn differing(one: &[String], other: &[String]) -> Vec<(String, String)> {
        one.iter()
            .zip(other)
            .filter(|(one, other)| one != other)
            .map(|(one, other)| (one.clone(), other.clone()))
            .collect()
    }

    /// Verifies: REQ-SEC-234. Technique: partition. Oracle: specification.
    #[test]
    fn forwarding_is_the_last_row_and_the_only_one_the_role_changes() {
        // Requirement (§12; the hardening module's page): forwarding is
        // in the table either way, after the standing settings, and it is
        // the one setting a router's file and another machine's differ in.
        // Technique: the two roles side by side. Oracle: the table and
        // the role.
        let (consumer, router) = (
            lines(false, PtraceScope::Administrators),
            lines(true, PtraceScope::Administrators),
        );
        assert_eq!(
            differing(&consumer, &router),
            [(format!("{FORWARDING} = 0"), format!("{FORWARDING} = 1"))]
        );
        assert_eq!(consumer.len(), ALWAYS.len() + 2);
        assert_eq!(router.last(), Some(&format!("{FORWARDING} = 1")));
    }

    /// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: partition. Oracle:
    /// specification (Q-577).
    #[test]
    fn the_ptrace_scope_is_a_row_of_the_table_and_the_only_one_the_scope_changes() {
        // Q-577: the scope is in the table either way, once, and it is the
        // one setting a file of scope 1 and one of scope 2 differ in; no
        // row every image holds says it a second time.
        let (descendants, administrators) = (
            lines(false, PtraceScope::Descendants),
            lines(false, PtraceScope::Administrators),
        );
        assert_eq!(
            differing(&descendants, &administrators),
            [(format!("{PTRACE_SCOPE} = 1"), format!("{PTRACE_SCOPE} = 2"))]
        );
        assert!(
            ALWAYS
                .iter()
                .all(|setting| setting.parameter().0 != PTRACE_SCOPE)
        );
    }

    /// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: boundary. Oracle:
    /// the kernel's `Documentation/admin-guide/LSM/Yama.rst`.
    #[test]
    fn a_scope_reads_back_from_its_value_and_no_other_value_is_one() {
        // Yama's values 0 to 3: 1 and 2 are the two atomos sets, each read
        // back as itself; 0 and 3, either side of them, a value outside
        // Yama's range and one spelt with more than its digit are none.
        for (scope, value) in [
            (PtraceScope::Descendants, "1"),
            (PtraceScope::Administrators, "2"),
        ] {
            assert_eq!(scope.value(), value);
            assert_eq!(PtraceScope::of_value(value), Some(scope));
        }
        for value in ["0", "3", "4", "", "1 ", "01"] {
            assert_eq!(PtraceScope::of_value(value), None, "{value:?}");
        }
    }

    /// Verifies: REQ-SEC-131, REQ-SEC-132, REQ-SEC-227. Technique:
    /// partition. Oracle: the kernel's `proc_mem.force_override` in
    /// `Documentation/admin-guide/kernel-parameters.txt`.
    #[test]
    fn each_scope_has_the_word_of_the_command_line_that_goes_with_it() {
        // Measurement 0063's amendment of 2026-12-30: under scope 1 the
        // tracer alone forces a write through `/proc/<pid>/mem`, under
        // scope 2 nobody.
        assert_eq!(
            PtraceScope::Descendants.forced_writes(),
            "proc_mem.force_override=ptrace"
        );
        assert_eq!(
            PtraceScope::Administrators.forced_writes(),
            "proc_mem.force_override=never"
        );
    }
}
