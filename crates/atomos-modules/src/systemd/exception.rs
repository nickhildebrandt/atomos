// SPDX-License-Identifier: Apache-2.0

//! The closed list of cases a unit is excepted from the baseline by
//! ([`Exception`]): what each lifts, narrows and allows, and the reason the
//! unit says for it.

use super::{Service, User};

/// A unit that cannot run under the baseline, named one by one.
///
/// [§12] says hardening is not switchable and [§5a] says a shared standard is
/// not a parameter. Both are kept by this being a **closed list of cases**
/// rather than a list of directives: a caller cannot ask for
/// `ProtectKernelTunables` to be lifted, it can only be one of the things this
/// project has decided cannot work without it. Adding a case is a diff in this
/// file — one place, reviewed once, visible to everyone — which is exactly
/// what §5a says an exception looks like.
///
/// The unit file says so too: what was lifted and why is written into it, so
/// somebody reading the image finds the exception rather than wondering why
/// one unit is shorter than the others.
///
/// [§12]: ../../../../CONTRIBUTING.md
/// [§5a]: ../../../../CONTRIBUTING.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exception {
    /// A web browser (Q-109). It compiles the pages' scripts while it runs,
    /// which `MemoryDenyWriteExecute` exists to stop, reads what processor and
    /// memory the
    /// machine has from `/proc`, and confines every page it shows in
    /// namespaces of its own, behind a root of nothing: so
    /// `MemoryDenyWriteExecute` and `ProcSubset` are lifted, `RestrictNamespaces`
    /// is narrowed to the three its sandbox is made of rather than lifted, and
    /// `chroot` is the one system call it makes beyond the baseline's set.
    /// Each was measured: Chromium does not start without any of them, nor
    /// with fewer namespaces.
    Browser,
    /// What loads a packet filter into the kernel and attaches it to the
    /// machine's interfaces (decision 0086): `bpf` is the one call that does
    /// both, and it is in systemd's `@privileged`, never in
    /// `@system-service`. Nothing of the baseline is lifted.
    PacketFilter,
    /// What tells a loaded packet filter, through the one table of it the
    /// file system hands its group, what it is to know -- the clients that
    /// hold a lease (decision 0086): with no capability at all, by the same
    /// `bpf` call, which opens a pinned table and writes it as the table's
    /// file mode allows and nothing else. Nothing of the baseline is lifted.
    PacketFilterTable,
    /// The grant of realtime scheduling to another user's thread (decision
    /// 0253): `RestrictRealtime=` refuses a realtime policy in every
    /// `sched_setscheduler(2)` of the unit's, whoever's thread it names, and
    /// setting one is the service's work; and the caller's
    /// `/proc/<pid>/limits` and `/proc/<pid>/task`, which say that it
    /// bounded its realtime time and that the thread is its own, are
    /// hidden by `ProtectProc=invisible`, as every other user's process is.
    /// Both are lifted, `ProcSubset=pid` kept; nothing else.
    RealtimeGrant,
    /// k3s, the container host of a member of a site's cluster (decision
    /// 0148, Q-550). It makes every container's namespaces, mounts, control
    /// groups, interfaces and rules, loads the kernel's modules for them
    /// and sets what the kubelet asks of the kernel, and runs what each
    /// container is: no directive of the baseline is one a container's
    /// runtime lives under, so every one is lifted -- the confinement is the
    /// containers' own, each in namespaces, a control group and a system
    /// call filter of the runtime's, and held to Kubernetes's restricted
    /// standard but where a namespace is labelled otherwise. `NoNewPrivileges`
    /// too: every process the unit starts inherits it, and `KubeVirt`'s
    /// components need what it takes away -- a privileged handler, a
    /// launcher's file capabilities (decision 0148, granted under Q-550).
    /// And systemd is told that the unit's control groups are
    /// k3s's to divide (`Delegate=yes`), that what it started outlives a
    /// restart of it (`KillMode=process`), that its start waits as long as
    /// its cluster takes to answer (`TimeoutStartSec=infinity`), and how
    /// much it may open and start. The case k3s's own unit is written for,
    /// as k3s ships it.
    ContainerHost,
    /// What makes the places of the home of the account it runs as, as that
    /// account, holding no right (D-20261226-1659: a person's places are
    /// made by the person): it writes in that home, which `ProtectHome=yes`
    /// hides. So `ProtectHome` is narrowed to `tmpfs` -- every home, `/root`
    /// and `/run/user` an empty file system read-only -- and that one home
    /// bound in over it (`BindPaths=`), named by the unit writer from the
    /// account's name; no other home is seen, nothing else lifted. Said only
    /// of a unit of a named account ([`User::Fixed`]).
    OwnHome,
}

impl Exception {
    /// Whether one baseline directive is lifted for this case.
    pub(super) fn lifts(self, directive: &str) -> bool {
        match self {
            // It compiles while it runs, and it reads what processor and how
            // much memory the machine has, which /proc says beside the
            // processes.
            Self::Browser => matches!(directive, "MemoryDenyWriteExecute" | "ProcSubset"),
            // The realtime policies it sets, and the other users' processes
            // it reads of.
            Self::RealtimeGrant => matches!(directive, "RestrictRealtime" | "ProtectProc"),
            Self::PacketFilter | Self::PacketFilterTable | Self::OwnHome => false,
            // Every one, `NoNewPrivileges` with them: each container is
            // held to it by its own admission (`allowPrivilegeEscalation:
            // false` under the restricted standard), not by its host.
            Self::ContainerHost => true,
        }
    }

    /// System calls beyond the baseline's set this case makes.
    pub(super) fn calls(self) -> &'static [&'static str] {
        match self {
            // Its sandbox shuts each page's process out of the file system by
            // changing its root to an empty directory.
            Self::Browser => &["chroot"],
            Self::RealtimeGrant | Self::ContainerHost | Self::OwnHome => &[],
            // A program loaded, its maps made and written, and the program
            // attached; or a pinned table opened, read and written: each is
            // a command of the one call.
            Self::PacketFilter | Self::PacketFilterTable => &["bpf"],
        }
    }

    /// What a baseline directive says instead for this case, if it is
    /// narrowed rather than kept or lifted.
    pub(super) fn narrows(self, directive: &str) -> Option<&'static str> {
        match (self, directive) {
            // A user namespace to drop its rights in, and a process and a
            // network namespace of a page's own: what Chromium's sandbox is
            // made of. The others stay closed.
            (Self::Browser, "RestrictNamespaces") => Some("user pid net"),
            // Every home hidden, its own bound in over the empty one.
            (Self::OwnHome, "ProtectHome") => Some("tmpfs"),
            _ => None,
        }
    }

    /// What is lifted, in the unit, for whoever reads it there.
    pub(super) fn because(self) -> String {
        match self {
            Self::Browser => "runs a web browser and therefore has MemoryDenyWriteExecute \
                              lifted, because it compiles the scripts of the pages it shows; \
                              ProcSubset lifted, because it reads the processor and the memory \
                              the machine has from /proc; RestrictNamespaces narrowed to user, \
                              pid and net, which its sandbox confines each page in; and chroot \
                              allowed, which it shuts each page out of the file system with"
                .to_owned(),
            Self::PacketFilter => "loads the XDP program that drops what the ruleset drops anyway \
                                   before the network stack, and attaches it to the machine's \
                                   interfaces (decision 0086), and therefore makes the bpf \
                                   system call, which @system-service leaves out"
                .to_owned(),
            Self::PacketFilterTable => "tells the XDP program the clients that hold a lease, \
                                        through the one table of it the file system hands its \
                                        group (decision 0086), with no capability, and therefore \
                                        makes the bpf system call, which @system-service leaves \
                                        out"
            .to_owned(),
            Self::RealtimeGrant => "grants realtime scheduling to a thread of the compositor's or \
                                    the sound server's of the person at the screen (decision \
                                    0253), and therefore has RestrictRealtime lifted, because \
                                    setting another user's thread's realtime policy is what it \
                                    does; and ProtectProc lifted, because it reads the caller's \
                                    /proc/<pid>/limits and /proc/<pid>/task, which another \
                                    user's process hides; ProcSubset=pid stays"
                .to_owned(),
            Self::ContainerHost => "is k3s, the container host of a member of the site's \
                                    cluster (decision 0148), under the exception granted under \
                                    Q-550 (CONTRIBUTING §15.17), and therefore has every \
                                    directive of the baseline lifted, `NoNewPrivileges` too: it \
                                    makes each container's namespaces, mounts, control groups, \
                                    interfaces and rules and runs what the container is, which \
                                    is confined by its own namespaces, control group and system \
                                    call filter and held to Kubernetes's restricted standard \
                                    where its namespace is not labelled otherwise"
                .to_owned(),
            Self::OwnHome => "makes the places of the home of the account it runs as, as \
                              that account, holding no right (D-20261226-1659), and therefore \
                              has ProtectHome narrowed to tmpfs, every home hidden, and that \
                              one home bound in over it (BindPaths=), the one place of /home \
                              it sees and writes"
                .to_owned(),
        }
    }
}

/// The home a unit excepted as [`Exception::OwnHome`] writes in, bound in
/// over the empty `/home`: the home of the account it runs as, named from
/// that account's name, never by the caller.
pub(super) fn own_home(service: &Service) -> Option<String> {
    match (&service.user, service.exception) {
        (User::Fixed(name), Some(Exception::OwnHome)) => Some(atomos_config::schema::home_of(name)),
        _ => None,
    }
}
