// SPDX-License-Identifier: Apache-2.0

//! The machine's table of mounts every machine is asked against. What
//! outlives a start is a pool's dataset, asked among the storage claims:
//! `mounts` is no key any more (D-20261229-1348).
//!
//! **The machine's table of mounts** ([`MACHINE_MOUNTS`]) says of every
//! mount a machine has what it is mounted with and why: `/home`, a mount of
//! its own that atomos-init binds over the root, and every filesystem of
//! its own a person or a service writes -- a pool's datasets, `/run` and a
//! person's runtime directory -- honours no set-ID file
//! and no device node (decision 0325, amended 2026-12-30: no file of an
//! image raises a privilege, and nothing a person makes may either). The
//! root overlay is the one written place that honours both, left so by the
//! coordinator's ruling of 2026-12-30 to keep room for an `SELinux` policy,
//! under which an exec on a `nosuid` mount changes no domain: no module of
//! today's kernel needs it, which builds no `SELinux`, and nothing of the
//! image is set-ID. The test daemon reads the kernel's table against it, mount by
//! mount (`mounts:held`), and at each place the table says it is tried,
//! makes a set-user-ID and set-group-ID file of another account's and a
//! device node, and runs and opens them (`mounts:nothing_raised<place>`);
//! a person binds their home read-only in a namespace of their own, as a
//! container without root does (`mounts:own_namespace/<person>`).

use atomos_mounts::Reach;
use atomos_test_world::claim::{Argv, MountHeld};

use crate::expectations::{Breaker, Check, Expectation, Level, Origin, Outcome};
use crate::schema::{Config, HOMES};

/// No set-user-ID or set-group-ID file runs as its owner or group: the
/// mount's own option, as the kernel's table writes it.
const NOSUID: &str = "nosuid";

/// No device node opens.
const NODEV: &str = "nodev";

/// Nothing runs.
const NOEXEC: &str = "noexec";

/// What everything a person or a service writes is mounted with.
const WRITTEN: &[&str] = &[NOSUID, NODEV];

/// What a filesystem of the kernel's own interfaces is mounted with:
/// nothing to run and no device.
const INERT: &[&str] = &[NOSUID, NODEV, NOEXEC];

/// Where containerd, as k3s runs it, mounts the root of each container of
/// a cluster member's: below it, a directory of each container's
/// with its `rootfs` (decision 0148).
const CONTAINER_ROOTS: &str = "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io";

/// Where the network plugin k3s runs holds each pod's network namespace
/// open, a file of `nsfs` each (`cni-<id>`).
const POD_NETWORKS: &str = "/run/netns";

/// Where the kubelet k3s runs keeps each pod's volumes: below it, the
/// pod's own directory, and its volumes of memory there.
const POD_VOLUMES: &str = "/var/lib/kubelet/pods";

/// One row of the machine's table of mounts: the mounts it holds for, what
/// each is mounted with, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// The place.
    pub place: &'static str,
    /// The mount at the place alone, or every mount at it and below it.
    pub reach: Reach,
    /// The file system's type the row holds for, as the kernel's table
    /// names it; `None` for any.
    pub kind: Option<&'static str>,
    /// The mount's own options each such mount has: `nosuid`, `nodev`.
    pub options: &'static [&'static str],
    /// Where a set-ID file and a device node are made and tried, where the
    /// row's place is one a person or a service writes.
    pub tried: Option<&'static str>,
    /// Why.
    pub why: &'static str,
}

impl Held {
    /// The row as its claim carries it ([`Check::MountsHeld`]): its place,
    /// its reach, its type and its options, the reasons left behind.
    #[must_use]
    pub fn claimed(&self) -> MountHeld {
        MountHeld {
            place: self.place.to_owned(),
            reach: self.reach,
            kind: self.kind.map(str::to_owned),
            options: self
                .options
                .iter()
                .map(|option| (*option).to_owned())
                .collect(),
        }
    }
}

/// The machine's table of mounts: each mount of a running machine is held
/// to the first row that holds for it, by its place and its type. The last
/// row holds for every mount, so that none is unaccounted for.
pub const MACHINE_MOUNTS: &[Held] = &[
    Held {
        place: "/dev",
        reach: Reach::At,
        kind: Some("devtmpfs"),
        options: &[NOSUID],
        tried: None,
        why: "the kernel's device nodes, which is what /dev is for; nothing set-ID, as \
              atomos-init mounts it as systemd would",
    },
    Held {
        place: "/dev/pts",
        reach: Reach::At,
        kind: Some("devpts"),
        options: &[NOSUID, NOEXEC],
        tried: None,
        why: "a terminal's pseudo-devices, which are its device nodes; nothing set-ID and \
              nothing to run",
    },
    Held {
        place: "/dev/shm",
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: Some("/dev/shm"),
        why: "the memory processes share, which every account writes: a file system in memory \
              as /tmp is",
    },
    Held {
        place: "/proc",
        reach: Reach::At,
        kind: Some("proc"),
        options: INERT,
        tried: None,
        why: "the kernel's processes: nothing to run and no device",
    },
    Held {
        place: "/sys",
        reach: Reach::Beneath,
        kind: None,
        options: INERT,
        tried: None,
        why: "the kernel's interfaces -- its devices' attributes, the control groups, the \
              security modules, the firmware's variables, tracing: nothing to run and no device",
    },
    Held {
        place: "/",
        reach: Reach::Beneath,
        kind: Some("autofs"),
        options: &[],
        tried: None,
        why: "an automount's trigger, systemd's: a directory that holds no file until what \
              it mounts is mounted over it, which this table holds",
    },
    Held {
        place: "/",
        reach: Reach::At,
        kind: Some("overlay"),
        options: &[],
        tried: None,
        why: "the root: the image's verified system under the writable layer (atomos-init), \
              with set-ID files and devices honoured -- left so by the coordinator's ruling to \
              keep room for an SELinux policy, which no module of today's kernel needs; no file \
              of the image is set-ID",
    },
    Held {
        place: HOMES,
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: Some(HOMES),
        why: "the persons' homes: a mount of its own, a bind of the root's /home atomos-init \
              makes before anything runs, and a pool's dataset at a home or above it -- a set-ID file a person made would run as them for whoever starts it",
    },
    Held {
        place: "/srv",
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: None,
        why: "what the machine serves, which services write: a pool's dataset there; the \
              directory on the root is the root's",
    },
    Held {
        place: POD_VOLUMES,
        reach: Reach::Beneath,
        kind: Some("tmpfs"),
        options: &[],
        tried: None,
        why: "a pod's volumes the kubelet keeps in memory -- its secrets, its projected tokens, \
              an emptyDir of memory -- as k3s mounts them, without nosuid or nodev; root's and \
              the pod's alone, read by the container through its own namespaces; nosuid and \
              nodev here are roadmap M5.9's",
    },
    Held {
        place: "/var",
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: None,
        why: "what services keep: a pool's dataset there -- the journal's and the device \
              vault's run nothing besides; the directory on the root is the root's",
    },
    Held {
        place: "/tmp",
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: None,
        why: "temporary files: a login's own, in memory, runs nothing besides; the machine's \
              own on the root is the root's",
    },
    Held {
        place: CONTAINER_ROOTS,
        reach: Reach::Beneath,
        kind: Some("overlay"),
        options: &[],
        tried: None,
        why: "the root of each of a cluster member's containers, containerd's overlay of its \
              image as k3s mounts it, its set-ID files and devices as the image gives them -- \
              held by the container's own namespaces, its system call filter and Kubernetes's \
              restricted standard (decision 0148); nosuid and nodev here are roadmap M5.9's",
    },
    Held {
        place: POD_NETWORKS,
        reach: Reach::Beneath,
        kind: Some("nsfs"),
        options: &[],
        tried: None,
        why: "a pod's network namespace, held open by the network plugin k3s runs: a handle of \
              the kernel's, which holds no file to run and no device",
    },
    Held {
        place: "/run",
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: Some("/run"),
        why: "the running system's state -- a person's runtime directory, the credentials \
              systemd hands a service, a person's media -- each a mount of its own or on \
              systemd's",
    },
    Held {
        place: "/efi",
        reach: Reach::At,
        kind: Some("vfat"),
        options: INERT,
        tried: None,
        why: "the ESP, root's alone: nothing on it runs on the machine, and FAT holds no owner \
              a set-ID bit could name",
    },
    Held {
        place: "/",
        reach: Reach::Beneath,
        kind: None,
        options: WRITTEN,
        tried: None,
        why: "every other mount: a pool's dataset, a place of a service's",
    },
];

/// The claims every machine makes of its mounts: each mount held to its
/// row of [`MACHINE_MOUNTS`]; at each place a row tries -- `/home`, and the
/// memory every account shares and the running state, each a mount of its
/// own -- nothing made there raising a privilege or opening a device, and
/// so in the first home a filesystem of its own holds, which `/home`'s try
/// does not reach; and
/// where a person has a home, their home bound read-only in a namespace of
/// their own.
pub(in crate::expectations) fn derive(config: &Config) -> Vec<Expectation> {
    let origin = Origin::defaulted("mounts");
    let mut out = vec![Expectation {
        breaker: Breaker::OfItsKind,
        id: "mounts:held".to_owned(),
        level: Level::Three,
        origin: origin.clone(),
        check: Check::MountsHeld {
            rows: MACHINE_MOUNTS.iter().map(Held::claimed).collect(),
        },
    }];
    let held_home = config.held_homes().first().and_then(|person| person.home());
    out.extend(
        MACHINE_MOUNTS
            .iter()
            .filter_map(|row| row.tried.map(str::to_owned))
            .chain(held_home)
            .map(|place| Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("mounts:nothing_raised{place}"),
                level: Level::Three,
                origin: origin.clone(),
                check: Check::NothingRaised { place },
            }),
    );
    out.extend(
        config
            .users
            .iter()
            .find_map(|user| Some((user, user.home()?)))
            .map(|(person, home)| own_namespace(&person.name.value, &home, origin)),
    );
    out
}

/// The claim that `person` binds `home` read-only in a user and mount
/// namespace of their own, mapped to root there, as a container without
/// root binds a volume (REQ-STORAGE-351): that what the machine's table
/// asks of the home takes nothing from them. The home's mount is `nosuid`
/// and `nodev`, which the kernel locks in a copy made in a namespace a
/// person owns, so a remount that left either out would be refused; the
/// bind keeps both, as `mount(8)` sets read-only alone. A claim that a
/// workspace still works, not of the flags themselves, which the table's
/// claims hold. Broken by taking user namespaces away from the machine.
fn own_namespace(person: &str, home: &str, origin: Origin) -> Expectation {
    let saved = "/run/atomos-broken-namespaces";
    let limit = "/proc/sys/user/max_user_namespaces";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("cat {limit} > {saved} && echo 0 > {limit}"),
            mends: format!("cat {saved} > {limit} && rm {saved}"),
            outcome: Outcome::Otherwise,
        },
        id: format!("mounts:own_namespace/{person}"),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "setpriv".to_owned(),
                [
                    format!("--reuid={person}").as_str(),
                    &format!("--regid={person}"),
                    "--init-groups",
                    "--",
                    "unshare",
                    "--user",
                    "--map-root-user",
                    "--mount",
                    "--",
                    "mount",
                    "--bind",
                    "-o",
                    "ro",
                    home,
                    home,
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ),
        },
    }
}
