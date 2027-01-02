// SPDX-License-Identifier: Apache-2.0

//! What a program may reach: the network, capabilities, devices and system
//! calls, each a positive grant of a closed list, and the cases excepted from
//! the baseline.

use atomos_ip_address::Prefix;
use atomos_unit_file::written::Line;

use crate::addresses::Group;
use crate::facts::SLOT_LINKS;

/// An address family a program may open a socket in, as the kernel numbers
/// it (`socket(2)`, `linux/socket.h`): the one list the unit's
/// `RestrictAddressFamilies=` and every seccomp filter that holds a socket
/// to it are written from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressFamily {
    /// `AF_UNIX`: a local socket, bound to a path.
    Unix,
    /// `AF_INET`: IPv4.
    Inet,
    /// `AF_INET6`: IPv6.
    Inet6,
    /// `AF_NETLINK`: the kernel's own sockets -- addresses, routes and
    /// udev's announcements.
    Netlink,
    /// `AF_PACKET`: an interface's frames.
    Packet,
    /// `AF_PPPOX`: a PPP session over Ethernet, what a dial-up link is.
    Pppox,
    /// `AF_ALG`: the kernel's ciphers, asked over a socket.
    Alg,
}

impl AddressFamily {
    /// Every family atomos names, in the kernel's order.
    pub const ALL: [Self; 7] = [
        Self::Unix,
        Self::Inet,
        Self::Inet6,
        Self::Netlink,
        Self::Packet,
        Self::Pppox,
        Self::Alg,
    ];

    /// Its word, as systemd and the kernel's headers write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unix => "AF_UNIX",
            Self::Inet => "AF_INET",
            Self::Inet6 => "AF_INET6",
            Self::Netlink => "AF_NETLINK",
            Self::Packet => "AF_PACKET",
            Self::Pppox => "AF_PPPOX",
            Self::Alg => "AF_ALG",
        }
    }

    /// Its number, the first argument of `socket(2)`.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Unix => 1,
            Self::Inet => 2,
            Self::Inet6 => 10,
            Self::Netlink => 16,
            Self::Packet => 17,
            Self::Pppox => 24,
            Self::Alg => 38,
        }
    }

    /// The family `name` names, as [`Self::word`] writes it; `None` for
    /// one atomos does not name.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|family| family.word() == name)
    }
}

/// What a service may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Nothing. A network namespace of its own with nothing in it.
    None,
    /// Local sockets only: a network namespace of its own, and the sockets
    /// bound to paths, which are reached across it.
    Unix,
    /// The network.
    Internet,
    /// The machine's interfaces and no socket at all: the machine's own
    /// network namespace, whose interfaces a program is attached to, and
    /// no address family -- what loading a packet filter is (decision
    /// 0086). A link that attaches it is made by the `bpf` call; netlink's
    /// way, which outlives the process, is closed.
    Interfaces,
    /// The kernel's own view of the network, and nothing of the network
    /// itself: the machine's network namespace, and netlink alone -- what
    /// changing the firewall's sets is, with no socket a packet leaves by.
    Kernel,
    /// The kernel's own view of the network and local sockets: the
    /// machine's network namespace, netlink, and the sockets bound to paths
    /// -- what a service is that watches the kernel's tables and tells
    /// systemd and the journal what it found, each over a local socket
    /// (`atomos-node observe-isolation`). No socket a packet leaves by.
    KernelAndUnix,
    /// The kernel's own view of the network, local sockets and the links'
    /// frames: the machine's network namespace, netlink, the sockets bound
    /// to paths, and packet sockets, and nothing over IP -- what the atomos
    /// Network Manager's reconciler is, which writes the machine's links,
    /// addresses and routes over netlink, answers whoever asks about them
    /// over a local socket (decision 0121), and makes the packet socket of
    /// each link it hands that link's engine, which reads the link's frames
    /// confined (decision 0139; roadmap M21.6). A packet can leave by such
    /// a socket, which is why it is this one service's network alone.
    KernelUnixAndFrames,
    /// The machine's interfaces down to their frames, over IPv4: the
    /// machine's network namespace, local sockets, IPv4's, and packet
    /// sockets -- what a DHCP server is, which answers a client that has no
    /// address yet on the interface it asked on. No IPv6.
    Link,
    /// The network over IPv4 alone: the machine's network namespace, local
    /// sockets and IPv4's -- what a service of the networks atomos serves
    /// reaches, which are IPv4 alone (Q-570), and what a resolver is, which
    /// asks and answers over IPv4. No IPv6, and no packet socket.
    Ipv4,
    /// This machine's own loopback alone, over IPv4: the machine's network
    /// namespace, local sockets and IPv4's, every address but the
    /// loopback's held by the kernel (`IPAddressDeny=any`,
    /// `IPAddressAllow=127.0.0.0/8`) -- what a client of a service the
    /// machine serves itself on 127.0.0.1 alone is: the updater's
    /// admission of a restart, which asks the cluster's etcd on the server
    /// (roadmap M5.244). No other address, no IPv6, and no packet socket.
    Loopback,
    /// The local networks alone, over IPv4 and IPv6: the machine's network
    /// namespace, local sockets and IP's, every address held by the kernel
    /// to `networks` and `groups` (`IPAddressDeny=any`, `IPAddressAllow=`
    /// both, systemd.resource-control(5)) -- what a client of the devices
    /// on the machine's own networks is, which a browse by multicast finds:
    /// the scan service (decision 0224). Never the internet, and never
    /// this machine's own loopback.
    Local {
        /// The local networks it may reach, each a prefix, which the unit
        /// builder refuses unless systemd reads it as it is written: a
        /// network with no bit set past its prefix, `192.168.0.0/16`.
        networks: &'static [Prefix],
        /// The multicast groups it sends to: those a browse asks at,
        /// `224.0.0.251`.
        groups: &'static [Group],
    },
}

/// A capability a service was granted.
///
/// A closed list, because a capability nobody thought about is a capability
/// nobody reviewed. Each is the smallest thing that does the job it is there
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    /// Bind a port below 1024 without being root.
    BindPrivilegedPort,
    /// Configure interfaces, addresses and routes.
    ManageNetwork,
    /// Open a raw socket, which is what a DHCP client needs.
    RawSocket,
    /// Change the owner of a file.
    ChangeOwner,
    /// Become another user and group: what a daemon that starts as root needs
    /// to drop to its own account.
    SwitchUser,
    /// Set the clock: what keeping it is. Its unit is written without
    /// `ProtectClock=`, which would take it away again, and with the calls
    /// that set the clock (`@clock`), which `@system-service` leaves out;
    /// the real-time clock's device stays closed to it.
    SetClock,
    /// Read and write files whatever their permissions say, as root does.
    OverridePermissions,
    /// Send a signal to a process it did not start: what stopping the helpers
    /// it starts as somebody else needs.
    SignalOthers,
    /// Write to the audit log: what a daemon that logs a session in does.
    WriteAudit,
    /// Administer the system: what granting ZFS's powers, making a pool's
    /// datasets and asking a solid-state disk for its health take (Q-218).
    Administer,
    /// Speak to a device's hardware in its own commands: what asking a disk
    /// for its health through SCSI and ATA pass-through is (V5).
    ReachHardware,
    /// Read every file and search every directory, whatever their
    /// permissions say, and write nothing more: what backing up is (M19.6).
    ReadEverything,
    /// Make a file immutable, or take the mark away
    /// (`CAP_LINUX_IMMUTABLE`): what keeps a backup's moment marker beyond
    /// the reach of the account whose dataset holds it, which can neither
    /// rename nor replace an immutable directory.
    SetImmutable,
    /// Load a BPF program and make its maps: what a packet filter before the
    /// network stack is loaded with (decision 0086), beside
    /// [`Capability::ManageNetwork`], which attaches it.
    LoadPrograms,
    /// Set any thread's scheduling, a realtime policy among it, whoever's
    /// it is: what the grant of realtime scheduling holds, and nothing else
    /// (decision 0253).
    RaisePriority,
    /// Set a timer that wakes the machine from suspend
    /// (`CLOCK_BOOTTIME_ALARM`): what the broker of a person's alarm holds,
    /// and nothing else (decision 0138). Its unit is written without
    /// `ProtectClock=`, which would take it away again; the clock stays
    /// closed to it by the system calls and devices it is given.
    WakeAlarm,
    /// Load and replace the kernel's confinement policy: what loading a
    /// system service's `AppArmor` profile before the service starts is
    /// (roadmap M4.9), and nothing else.
    LoadConfinement,
}

/// A device a service may reach.
///
/// A **positive grant**, like a capability, and for the same reason (§12): a
/// service says what it needs, that appears in its unit, and a reviewer can
/// see at a glance which services touch hardware at all. The alternative —
/// taking every device away and handing some back — is a blanket the caller
/// then fights, and the fight ends with somebody turning the blanket off.
///
/// A closed list, because a device nobody thought about is a device nobody
/// reviewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Device {
    /// `/dev/net/tun`: what a VPN sends its packets through.
    Tunnel,
    /// `/dev/kvm`: what a virtual machine runs on.
    Virtualisation,
    /// `/dev/tpmrm0`: the resource manager in front of the TPM, which is what
    /// a program should talk to rather than the chip itself.
    Tpm,
    /// `/dev/dri/renderD128`: a graphics card, for something that computes on
    /// one rather than draws with it.
    GraphicsCompute,
    /// `/dev/zfs`: what ZFS's programs ask its module through (decision
    /// 0054).
    Zfs,
    /// The machine's disks, to read and to write: SCSI and SATA disks,
    /// virtio's, `NVMe`'s with every partition past a disk's fifteenth
    /// (`blkext`), and eMMC's and SD cards' (`mmc`) -- what a pool is looked
    /// for on, and what ZFS opens to
    /// write as it imports one, which the kernel holds to the device policy
    /// of the process that asks.
    Disks,
    /// The PTP hardware clocks, to read: on a virtual machine whose
    /// hypervisor is KVM, the host's clock, `/dev/ptp_kvm` -- granted by
    /// its class, as udev names the device only once its driver loaded,
    /// after systemd read a path it would have been granted by.
    PtpClocks,
    /// One update slot of the disk the machine started from, by the name
    /// udev links it under ([`SLOT_LINKS`]):
    /// its root's partition and its verity's, and nothing else of the disk
    /// -- not the other slot, nor the disk's table, which no update writes
    /// (decision 0098).
    Slot(&'static str),
    /// `/dev/ttyS0`: the first serial line, which a passphrase is asked on
    /// beside the console.
    SerialLine,
    /// The first framebuffer, `/dev/fb0`, to write: the virtual consoles
    /// are put back on it (decision 0269) -- the one call asked of it,
    /// `FBIOPUT_CON2FBMAP`, needs no more of it. Granted by its number,
    /// `29:0` (`/dev/char/29:0`, the kernel's
    /// Documentation/admin-guide/devices.txt), which systemd reads off the
    /// path: a GPU's driver takes the screen from the firmware's
    /// framebuffer seconds into a start, and between the one's going and
    /// the other's coming there is no `/dev/fb0`, so a unit granted it by
    /// its path that started then found no path to resolve, was granted
    /// nothing and was refused the device once it came (`EPERM`) -- a
    /// failure's consoles left on no screen. The number mends that
    /// refusal alone: a program that opens the framebuffer inside that
    /// window finds none, and a mapping made on the firmware's framebuffer
    /// goes with it as the driver takes over; following the driver's
    /// framebuffer as it comes waits in the consoles' mend of roadmap
    /// M24.93.
    Framebuffer,
    /// The device-mapper's devices, to read and nothing else -- among them
    /// `atomos-init`'s `root`, whose number the kernel gives only at the
    /// start, and which no udev rule links by name: the system the machine
    /// started, through the kernel's verity, which atomos Setup installs
    /// from (roadmap M8.29).
    VerifiedSystem,
    /// What a word of the one device vocabulary admits that no named
    /// device holds, a line of `DeviceAllow=` each, as its row in the
    /// vocabulary's one table says them (Q-193,
    /// `atomos_config::schema::devices`): the sound cards, the cameras,
    /// the serial lines but the first, the GPIO controllers. A word whose
    /// files a named device opens is that device in the table -- `gpu` is
    /// [`Device::GraphicsCompute`], `kvm` [`Device::Virtualisation`] -- and
    /// no word's line names a file or a class one of [`Device::NAMED`]
    /// holds: each device is defined once. The table is the
    /// configuration's, which reviewed each word; this manifest, a leaf
    /// below it, carries its lines alone.
    Word(&'static [&'static str]),
}

impl Device {
    /// Every device named here by a fixed node, its number or its class,
    /// whoever is granted it: all but a slot, which is named by its link
    /// ([`Device::Slot`]), and a word's own lines ([`Device::Word`]).
    pub const NAMED: [Self; 9] = [
        Self::Tunnel,
        Self::Virtualisation,
        Self::Tpm,
        Self::GraphicsCompute,
        Self::Zfs,
        Self::Disks,
        Self::PtpClocks,
        Self::SerialLine,
        Self::Framebuffer,
    ];

    /// What the unit says, path and access: a line of `DeviceAllow=` each.
    #[must_use]
    pub fn directives(self) -> Vec<String> {
        let fixed: &[&str] = match self {
            Self::Tunnel => &["/dev/net/tun rw"],
            Self::Virtualisation => &["/dev/kvm rw"],
            Self::Tpm => &["/dev/tpmrm0 rw"],
            Self::GraphicsCompute => &["/dev/dri/renderD128 rw"],
            Self::Zfs => &["/dev/zfs rw"],
            Self::Disks => &[
                "block-sd rw",
                "block-virtblk rw",
                "block-blkext rw",
                "block-mmc rw",
            ],
            Self::PtpClocks => &["char-ptp r"],
            Self::SerialLine => &["/dev/ttyS0 rw"],
            Self::Framebuffer => &["/dev/char/29:0 w"],
            Self::VerifiedSystem => &["block-device-mapper r"],
            Self::Word(allows) => allows,
            Self::Slot(slot) => {
                let links = SLOT_LINKS;
                return vec![
                    format!("{links}/{slot} rw"),
                    format!("{links}/{slot}-verity rw"),
                ];
            }
        };
        fixed.iter().map(|line| (*line).to_owned()).collect()
    }
}

/// What a program may do with the kernel's discipline of the clock --
/// whether the clock is synchronised, its maximum error, its frequency
/// correction -- short of setting it, which is [`Capability::SetClock`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockAccess {
    /// Nothing: the baseline's `ProtectClock=yes`, which refuses every call
    /// of `@clock`, a reading among them.
    Closed,
    /// Read it: `adjtimex(2)` asked to change nothing, a call of `@clock`,
    /// which `@system-service` leaves out and `ProtectClock=` refuses
    /// whatever it asks. Its unit allows the calls and is written without
    /// `ProtectClock=`; with no `CAP_SYS_TIME` in its bounding set the
    /// kernel refuses every change it could ask. A positive act, as a
    /// capability is.
    Read,
}

/// A group of system calls a service is refused by name.
///
/// The baseline's `@system-service` is a list of what a service may make;
/// refusing a group by name says so in the unit -- one beyond the list, as
/// `@mount` is, beyond doubt, and one in it taken out -- a line a drop-in
/// that grants it has to come after. A closed list, as devices are (§12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SystemCalls {
    /// `@mount`: mounting a filesystem and taking it away again. Refused to
    /// the backup's units that reach the network, though a receive takes
    /// ZFS's delegated power to mount (Q-454).
    Mount,
    /// `@privileged`: what needs a capability -- changing users or groups,
    /// the clock, the swap, loading a module, `bpf` -- refused to a service
    /// that was granted none: the keyring's, a service of root's that holds
    /// keys, and the reflector of multicast DNS and SSDP, which parses what
    /// every client of a network sends (network-isolation research section
    /// 5.2), so that no such call is even made; and to the unit that reads
    /// the device vault's record, whose one capability ZFS asks on the
    /// ioctls of `/dev/zfs`, which are none of these.
    Privileged,
    /// `@resources`: changing what the kernel grants a process -- its
    /// limits, its priority, its memory's placement -- refused likewise.
    Resources,
}

impl SystemCalls {
    /// The group, as systemd names it.
    #[must_use]
    pub fn group(self) -> &'static str {
        match self {
            Self::Mount => "@mount",
            Self::Privileged => "@privileged",
            Self::Resources => "@resources",
        }
    }
}

/// Where the code a program runs may come from: every file it maps to
/// execute, its program, the libraries it loads and whatever it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executes {
    /// From any path it may read, as the kernel and the file's mode allow:
    /// atomos's own units, whose programs the image lays, and which do not
    /// say yet where their code lies.
    AnyPathItMayRead,
    /// Native code from the image alone (the foreign-software report's
    /// D-30): `/usr` and `/opt`, which the image lays and nothing on the
    /// machine writes, and from no other path (`ExecPaths=`,
    /// `NoExecPaths=/`, systemd.exec(5)) -- what a program a project brings
    /// is held to, so that a binary of itself it fetched, a shared object
    /// it unpacked or a native plugin it downloaded under `/var`, `/home`,
    /// `/srv`, `/tmp`, `/run` or a pool is refused by the kernel as it is
    /// executed or mapped to execute. What an interpreter the image lays
    /// reads as data -- a script, a jar -- is outside it, as is code a
    /// just-in-time compiler writes into anonymous memory.
    TheImage,
}

impl Executes {
    /// The trees the image lays a program's code in, which
    /// [`Executes::TheImage`] runs code from and from nothing else.
    pub const IMAGE: [&str; 2] = ["/usr", "/opt"];

    /// What its unit says, a line each: nothing for
    /// [`Executes::AnyPathItMayRead`].
    #[must_use]
    pub fn directives(self) -> Vec<Line> {
        match self {
            Self::AnyPathItMayRead => Vec::new(),
            // The more specific path wins: `/` is mounted without exec, and
            // the image's trees with it again -- each but `/usr` marked `-`,
            // left out where the image lays none, as systemd would fail the
            // unit's namespace over a path that is not there.
            Self::TheImage => vec![
                Line::directive(
                    "ExecPaths",
                    Self::IMAGE
                        .iter()
                        .map(|tree| {
                            if *tree == "/usr" {
                                (*tree).to_owned()
                            } else {
                                format!("-{tree}")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                Line::directive("NoExecPaths", "/"),
            ],
        }
    }

    /// Whether `path`, absolute, lies in a tree code may come from.
    #[must_use]
    pub fn admits(self, path: &str) -> bool {
        match self {
            Self::AnyPathItMayRead => true,
            Self::TheImage => Self::IMAGE.iter().any(|tree| {
                path.strip_prefix(tree)
                    .is_some_and(|rest| rest.starts_with('/'))
            }),
        }
    }
}

/// Whether a program mounts a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mounting {
    /// It mounts nothing.
    Never,
    /// In a mount namespace of its own (`PrivateMounts=yes`), so that nothing
    /// it mounts is the machine's, with `@mount` added to the calls the
    /// baseline allows: for a check that reads a snapshot whole (Q-454),
    /// root's alone: a service of any other account that mounts is refused
    /// as it is installed. Each of its mount points is a directory
    /// directly beneath `beneath` -- the check's own temporary directory
    /// under its `/tmp` --, which its `AppArmor` profile holds it to: the
    /// namespace holds systemd's walls too (`ProtectSystem=strict`'s
    /// read-only binds), which a mount anywhere else could cover.
    OwnNamespace {
        /// The directory its mount points lie directly beneath, absolute.
        beneath: &'static str,
    },
}

/// How a unit of a named exception to the [`crate::BASELINE`] departs from it
/// in one directive: what the unit writer writes, and what a claim reads
/// back from `systemctl show` -- one row, so that the two cannot name
/// different departures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Departure {
    /// Left out of the unit, so that systemd keeps its own default, which
    /// it shows as `shown`.
    Lifted {
        /// The directive, as systemd names it.
        directive: &'static str,
        /// What systemd shows for it once it is left out.
        shown: &'static str,
    },
    /// Written with a value of its own, narrower than lifting it, which
    /// systemd shows as written.
    Narrowed {
        /// The directive, as systemd names it.
        directive: &'static str,
        /// What the unit says instead of the baseline's value.
        value: &'static str,
    },
}

impl Departure {
    /// The directive it departs in.
    #[must_use]
    pub const fn directive(self) -> &'static str {
        match self {
            Self::Lifted { directive, .. } | Self::Narrowed { directive, .. } => directive,
        }
    }

    /// What systemd shows for the directive in a unit that departs so.
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Lifted { shown, .. } => shown,
            Self::Narrowed { value, .. } => value,
        }
    }
}

/// A web browser's departures from the baseline ([`Exception::Browser`],
/// Q-109): it compiles the pages' scripts while it runs, which
/// `MemoryDenyWriteExecute` exists to stop; reads what processor and memory
/// the machine has from `/proc` beyond the processes; and confines every
/// page it shows in namespaces of its own -- a user namespace to drop its
/// rights in, and a process and a network namespace of each page's -- so
/// `RestrictNamespaces` is narrowed to those three rather than lifted. Each
/// was measured: Chromium does not start without any of them, nor with
/// fewer namespaces. The three are written in systemd's own order of them,
/// which is the order it shows them in. The unit writer writes the
/// browser's unit from this table, and the kiosk's claim reads
/// `systemctl show` against it.
pub const A_BROWSER: &[Departure] = &[
    Departure::Lifted {
        directive: "MemoryDenyWriteExecute",
        shown: "no",
    },
    Departure::Lifted {
        directive: "ProcSubset",
        shown: "all",
    },
    Departure::Narrowed {
        directive: "RestrictNamespaces",
        value: "net pid user",
    },
];

/// The browser's program, as a refusal's record names it: its executable.
pub const BROWSER_PROGRAM: &str = "/usr/lib/chromium/chromium";

/// A refusal a program's unit is made to give and the program goes on
/// without: what its walls refuse by design, which a test of the machine
/// therefore holds no failure -- declared here, beside the walls that
/// refuse it, and nowhere else (roadmap M4.283). Each names the program
/// the record names, the enforcer and its answer, and the call; another
/// program's same call, the same program's other call, or another answer
/// to it stays a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Borne {
    /// The program refused, as the record names it: its executable.
    pub program: &'static str,
    /// The enforcer that refuses, by its word: `seccomp`.
    pub enforcer: &'static str,
    /// Its answer, as the record says it: `errno`.
    pub wall: &'static str,
    /// The call refused.
    pub call: &'static str,
    /// Why the program bears it.
    pub because: &'static str,
}

/// The refusals the browser bears ([`Exception::Browser`]): its unit's
/// filter answers each with an error, and the browser goes on without it.
pub const A_BROWSER_BEARS: &[Borne] = &[
    Borne {
        program: BROWSER_PROGRAM,
        enforcer: "seccomp",
        wall: "errno",
        call: "mincore",
        because: "two callers ask it, and @system-service leaves mincore out: the \
                  renderer's memory measurement (base::trace_event::ProcessMemoryDump::\
                  CountResidentBytes), which counts nothing then and goes on; and Mesa's EGL, \
                  which the browser's drawing loads, as for every program that draws with it \
                  (AN_EGL_PROGRAM_BEARS). Read from the source, not traced in the browser: \
                  a run under weston of the browser on Wayland asked none",
    },
    Borne {
        program: BROWSER_PROGRAM,
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "the browser asks for AF_NETLINK sockets: NETLINK_ROUTE for net's \
                  AddressTrackerLinux and the uevent netlink for libudev's UdevWatcher \
                  (udev_monitor_new_from_netlink, NETLINK_KOBJECT_UEVENT); \
                  RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 refuses them with \
                  EAFNOSUPPORT, and it goes on without either. The wall refuses every other \
                  family all the same, but the record of a refusal carries no argument of the \
                  call: a test cannot tell the families apart, and holds every socket the \
                  browser is refused as this one",
    },
];

/// Mesa's EGL asks `mincore(2)` whether a pointer it is handed may be read
/// as it detects the display it draws on (`_eglPointerIsDereferenceable`,
/// `src/egl/main/eglglobals.c`), and takes a failure for no: what every
/// program that starts EGL under a filter leaving the call out --
/// `@system-service` leaves it out -- is refused, and goes on without,
/// whatever unit it runs in. Declared program by program, each one
/// measured to start EGL where its unit refuses the call, and no other:
/// the call is Mesa's, but the record names the program, never the library.
pub const AN_EGL_PROGRAM_BEARS: &[Borne] = &[Borne {
    program: "/usr/bin/zenity",
    enforcer: "seccomp",
    wall: "errno",
    call: "mincore",
    because: "GTK 4 draws its window with Mesa's EGL (gsk_renderer_render), and EGL asks \
              mincore whether the display it detects may be read (_eglPointerIsDereferenceable, \
              src/egl/main/eglglobals.c:156 of Mesa 25.0.7), taking a failure for no; the \
              filter refuses it with an error, and zenity draws all the same -- in any unit \
              that starts it, the kiosk's program among them. Measured by strace -k of zenity \
              4.1.90 with the kiosk's GALLIUM_DRIVER=softpipe under weston: mincore(NULL, \
              4096) once a window, which unrefused fails with ENOMEM, the same no",
}];

/// glibc's name service asks the name service cache daemon first, over an
/// `AF_UNIX` socket (`__nscd_open_socket`, `__nscd_get_mapping`), at every
/// look-up of an account by number or name, and reads the files when that
/// socket is refused: what a program a unit gives no address family
/// (`RestrictAddressFamilies=none`, [`Network::None`],
/// [`Network::Interfaces`]) is refused once or twice in each run that looks
/// up an account, and goes on without -- and, by the same wall, systemd's
/// executor, whose log's `AF_UNIX` socket is opened again once the unit's
/// walls are laid.
pub const AN_ACCOUNT_LOOK_UP_BEARS: &[Borne] = &[
    Borne {
        program: "/usr/bin/bash",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "bash looks its own account up as it starts (getpwuid in \
                  initialize_shell_variables), and glibc asks nscd first over AF_UNIX \
                  (__nscd_getpwuid_r, open_socket); a unit with no address family refuses it \
                  with EAFNOSUPPORT, and glibc reads /etc/passwd instead. Measured by strace -k \
                  of bash 5.2.37 on Debian 13. The wall refuses every other family all the \
                  same, but the record of a refusal carries no argument of the call: a test \
                  cannot tell the families apart, and holds every socket bash is refused as \
                  this one",
    },
    Borne {
        program: "/usr/bin/ssh-keygen",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "ssh-keygen looks its own account up in main (getpwuid), the backup's \
                  signature among its uses, and glibc asks nscd first over AF_UNIX \
                  (__nscd_getpwuid_r, open_socket); a unit with no address family refuses it \
                  with EAFNOSUPPORT, and glibc reads /etc/passwd instead. Measured by strace -k \
                  of OpenSSH 10.0p1 on Debian 13. The wall refuses every other family all the \
                  same, but the record of a refusal carries no argument of the call: a test \
                  cannot tell the families apart, and holds every socket ssh-keygen is refused \
                  as this one",
    },
    Borne {
        program: "/usr/bin/systemd-tmpfiles",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "systemd-tmpfiles looks the owner of each line up by name as it reads its \
                  rules (get_user_creds, getpwnam) -- a person's places, made as the person \
                  by atomos-session-places-<person>.service --, and glibc asks nscd first \
                  over AF_UNIX (__nscd_getpwnam_r, open_socket); a unit with no address family refuses it \
                  with EAFNOSUPPORT, and glibc reads /etc/passwd instead. Measured by strace -k \
                  of systemd 257.13 on Debian 13. The wall refuses every other family all the \
                  same, but the record of a refusal carries no argument of the call: a test \
                  cannot tell the families apart, and holds every socket systemd-tmpfiles is \
                  refused as this one",
    },
    Borne {
        program: "/usr/lib/systemd/systemd-executor",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "systemd's executor lays a unit's RestrictAddressFamilies= before the last \
                  of its own steps (src/core/exec-invoke.c of systemd 257.13: \
                  apply_address_families, then the other filters and the command line \
                  said), having closed its log's sockets; in a unit with no address family \
                  -- atomos-search-feed@, whose executor runs as its account -- a line it \
                  logs then opens the journal's socket again, AF_UNIX (src/basic/log.c, \
                  log_open_journal), and is refused with EAFNOSUPPORT, the line lost and the \
                  command started. Read from the source and the record, not traced: twice at \
                  each of two moments of each start, as two lines; which lines is not named. \
                  The wall refuses every other family all the same, but the record of a \
                  refusal carries no argument of the call: a test cannot tell the families \
                  apart, and holds every socket the executor is refused as this one",
    },
    Borne {
        program: "/usr/sbin/zfs",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "zfs looks accounts up -- getpwuid, getpwnam, getgrgid and getgrnam are its \
                  imports, getpwnam_r and getgrnam_r libzfs's (OpenZFS 2.3.9) --, and glibc \
                  asks nscd first over AF_UNIX (__nscd_open_socket); a unit with no address \
                  family refuses it with EAFNOSUPPORT, and glibc reads /etc/passwd and \
                  /etc/group instead. Read from the record, not traced: each run is refused \
                  twice, as glibc's nscd client asks at one look-up, and in units with no \
                  family alone, and zfs's imports look accounts up and open no socket of \
                  their own; zfs itself runs nowhere without its module to be traced. The wall refuses every other \
                  family all the same, but the record of a refusal carries no argument of the \
                  call: a test cannot tell the families apart, and holds every socket zfs is \
                  refused as this one",
    },
];

/// glibc's `getaddrinfo(3)`, asked with `AI_ADDRCONFIG`, reads which
/// families the machine has an address in over a `NETLINK_ROUTE` socket
/// (`__check_pf`), and takes both as there when that socket is refused:
/// what OpenSSH's server is refused under a unit that reaches the network
/// by IP alone ([`Network::Internet`]'s `AF_UNIX AF_INET AF_INET6`), the
/// backup's endpoint -- the listener as it starts, each connection's
/// session and its authentication once each -- and goes on without.
pub const AN_SSH_SERVER_BEARS: &[Borne] = &[
    an_ssh_server_bears("/usr/sbin/sshd"),
    an_ssh_server_bears("/usr/lib/openssh/sshd-session"),
    an_ssh_server_bears("/usr/lib/openssh/sshd-auth"),
];

/// The one refusal of OpenSSH's server's `program` ([`AN_SSH_SERVER_BEARS`]).
const fn an_ssh_server_bears(program: &'static str) -> Borne {
    Borne {
        program,
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "OpenSSH's server resolves addresses with getaddrinfo and AI_ADDRCONFIG -- \
                  the listener its ListenAddress, each connection's sshd-session and sshd-auth \
                  their peer's --, and glibc reads the families the machine has an address in \
                  over AF_NETLINK, NETLINK_ROUTE (__check_pf); RestrictAddressFamilies=AF_UNIX \
                  AF_INET AF_INET6 refuses it with EAFNOSUPPORT, and glibc takes IPv4 and IPv6 \
                  both as there. Measured by strace -k of OpenSSH 10.0p1 on Debian 13. The wall \
                  refuses every other family all the same, but the record of a refusal carries \
                  no argument of the call: a test cannot tell the families apart, and holds \
                  every socket the server is refused as this one",
    }
}

/// Linux-PAM records to the kernel's audit over an `AF_NETLINK` socket
/// (`NETLINK_AUDIT`, libaudit's `audit_open`), and goes on without the
/// record where that socket is refused, as on a kernel without audit: what
/// the login daemon is refused under its unit, whose one family is
/// `AF_UNIX` and which holds no `CAP_AUDIT_WRITE` to record with -- in its
/// own process, and in `pam_unix`'s helper, which it starts ([`RUNS`]).
/// The daemon says each attempt in the journal itself.
pub const THE_LOGIN_DAEMON_BEARS: &[Borne] = &[
    Borne {
        program: "/usr/lib/atomos/atomos-login",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "the login daemon authenticates through Linux-PAM in its own process, and \
                  libpam records each authentication and each check of the account to the \
                  kernel's audit (libpam/pam_audit.c, _pam_auditlog) over an AF_NETLINK \
                  socket, NETLINK_AUDIT (libaudit's audit_open); RestrictAddressFamilies=AF_UNIX \
                  refuses it with EAFNOSUPPORT, which libpam takes for a kernel without audit, \
                  and it goes on without the record. Read from Linux-PAM's source and the \
                  record, not traced. The wall refuses every other family all the same, but \
                  the record of a refusal carries no argument of the call: a test cannot tell \
                  the families apart, and holds every socket the daemon is refused as this one",
    },
    Borne {
        program: "/usr/sbin/unix_chkpwd",
        enforcer: "seccomp",
        wall: "errno",
        call: "socket",
        because: "pam_unix checks a password in a process that is not root's by its helper, \
                  whatever the process's groups (modules/pam_unix/passverify.c, \
                  PAM_UNIX_RUN_HELPER), so the login daemon starts unix_chkpwd under its own \
                  unit's walls; the helper records a check to the kernel's audit \
                  (modules/pam_unix/unix_chkpwd.c, _audit_log) over an AF_NETLINK socket, \
                  NETLINK_AUDIT (libaudit's audit_open), RestrictAddressFamilies=AF_UNIX \
                  refuses it with EAFNOSUPPORT, which the helper takes for a kernel without \
                  audit, and it answers the daemon all the same. Read from Linux-PAM's source \
                  and the record, not traced. The wall refuses every other family all the \
                  same, but the record of a refusal carries no argument of the call: a test \
                  cannot tell the families apart, and holds every socket the helper is \
                  refused as this one",
    },
];

/// The programs a program starts of its own, each by the path its
/// process's executable is: what a unit whose command it is runs beside it,
/// as a record of a refusal names the program it refused (row d5f9030a48;
/// the coordinator's ruling of 2027-01-01). A refusal the kernel recorded
/// while a breaker held a unit broken is that unit's own where its
/// executable is one the unit runs -- its command's, or one of these --,
/// the call is one the unit's filter refuses, and no other unit of the
/// image runs the program under a filter that refuses the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runs {
    /// The program, as a unit's command names it.
    pub program: &'static str,
    /// What it starts, each by its executable's path.
    pub runs: &'static [&'static str],
    /// How it is known to.
    pub because: &'static str,
}

/// Every program that starts programs of its own a refusal may name.
pub const RUNS: &[Runs] = &[
    Runs {
        program: "/usr/sbin/sshd",
        runs: &[
            "/usr/lib/openssh/sshd-session",
            "/usr/lib/openssh/sshd-auth",
        ],
        because: "OpenSSH 10's server starts sshd-session for each connection, and that starts \
                  sshd-auth to authenticate it (OpenSSH 10.0p1 on Debian 13; \
                  [`AN_SSH_SERVER_BEARS`] names the three alike)",
    },
    Runs {
        program: "/usr/lib/atomos/atomos-login",
        runs: &["/usr/sbin/unix_chkpwd"],
        because: "the login daemon authenticates through pam_unix as its own account, and \
                  pam_unix checks a password in a process that is not root's by its helper \
                  unix_chkpwd (Linux-PAM's modules/pam_unix/passverify.c, PAM_UNIX_RUN_HELPER; \
                  [`THE_LOGIN_DAEMON_BEARS`] names the two alike)",
    },
];

/// The programs a unit whose command is `program` runs: it, and what it
/// starts of its own ([`RUNS`]).
pub fn run_by(program: &str) -> impl Iterator<Item = &str> {
    std::iter::once(program).chain(
        RUNS.iter()
            .filter(move |runs| runs.program == program)
            .flat_map(|runs| runs.runs.iter().copied()),
    )
}

/// Node.js's program, as a refusal's record names it: its executable, which
/// `/usr/bin/nodejs` links to.
pub const NODE_PROGRAM: &str = "/usr/bin/node";

/// V8 takes a memory protection key as it starts, whatever it is told, and
/// puts it only on the pages of the code WebAssembly compiles: what a
/// Node.js service is refused by `@system-service`, which leaves systemd's
/// `@pkey` out, and goes on without. Borne only where the key would guard
/// nothing: every unit whose filter refuses the call keeps
/// `MemoryDenyWriteExecute`, under which V8 compiles nothing and runs no
/// WebAssembly -- a case that lets its program compile grants `@pkey`
/// ([`Exception::Browser`]) or lifts the filter with the directive
/// ([`Exception::ContainerHost`]), and a package's daemon freed of the
/// directive is refused by the writer of its drop-in unless it keeps the
/// baseline's filter and is granted `@pkey` beside it.
pub const A_NODE_SERVICE_BEARS: &[Borne] = &[Borne {
    program: NODE_PROGRAM,
    enforcer: "seccomp",
    wall: "errno",
    call: "pkey_alloc",
    because: "V8 takes a memory protection key as it starts (v8::internal::V8::Initialize, \
              RwxMemoryWriteScope::InitializeMemoryProtectionKey: pkey_alloc(0, \
              PKEY_DISABLE_ACCESS)), reading no flag -- the same with --jitless and with \
              --no-wasm-memory-protection-keys --, and puts it only on the pages of the code \
              WebAssembly compiles (wasm::WasmCodeManager::Commit); under \
              MemoryDenyWriteExecute V8 compiles nothing -- Node.js without --jitless ends as \
              it starts -- and --jitless takes WebAssembly away, so the key would guard \
              nothing. The filter refuses it with EPERM, and V8 goes on without a key. \
              Measured by strace -k, by objdump of libnode.so.115 and by runs under the \
              directive, of Node.js 20.19.2 (V8 11.3) on Debian 13",
}];

/// Every refusal a program bears by design, each list beside the walls that
/// refuse it: the one declaration the test daemon's claim and the serial
/// line's judge read alike. A refusal no list names fails them.
pub const BORNE: &[&[Borne]] = &[
    A_BROWSER_BEARS,
    AN_EGL_PROGRAM_BEARS,
    AN_ACCOUNT_LOOK_UP_BEARS,
    AN_SSH_SERVER_BEARS,
    A_NODE_SERVICE_BEARS,
    THE_LOGIN_DAEMON_BEARS,
];

/// Every refusal of [`BORNE`]'s lists, one after the other.
pub fn borne() -> impl Iterator<Item = &'static Borne> {
    BORNE.iter().flat_map(|bears| bears.iter())
}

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
/// One directive leaves a unit by what its program is rather than by a
/// case: `RestrictSUIDSGID=`, for a program that opens files beneath a
/// directory with `openat2(2)` ([`crate::ProgramManifest::opens_beneath`],
/// its row of the table of programs, held to its crates' calls), where
/// that costs no protection ([`crate::Walls::beneath_unlifted`]). It is no
/// caller's ask either: the program's own code decides it, and the unit
/// says why beside it.
///
/// [§12]: ../../../CONTRIBUTING.md
/// [§5a]: ../../../CONTRIBUTING.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exception {
    /// A web browser (Q-109). It compiles the pages' scripts while it runs,
    /// which `MemoryDenyWriteExecute` exists to stop, reads what processor and
    /// memory the
    /// machine has from `/proc`, and confines every page it shows in
    /// namespaces of its own, behind a root of nothing: so
    /// `MemoryDenyWriteExecute` and `ProcSubset` are lifted, `RestrictNamespaces`
    /// is narrowed to the three its sandbox is made of rather than lifted, and
    /// `chroot` and systemd's `@pkey` are the system calls it makes beyond the
    /// baseline's set: V8 takes a memory protection key for the code it
    /// compiles, which it writes under that key alone. What its walls refuse
    /// it and it goes on without is [`A_BROWSER_BEARS`].
    /// Each was measured: Chromium does not start without any of them, nor
    /// with fewer namespaces. What is lifted and narrowed is one table,
    /// [`A_BROWSER`], which the kiosk's claim reads `systemctl show` against.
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
    /// atomos's own polkit, the authority (decision 0297 point 4): it
    /// decides a check for the process its caller and its subject are,
    /// read through the kernel -- `/proc/<pid>/stat`, `status` and
    /// `cgroup` of a process of any user's, which `ProtectProc=invisible`
    /// hides. That one is lifted, `ProcSubset=pid` kept; nothing else.
    Authority,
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
    /// k3s's to divide, the kubelet's controllers delegated by name
    /// (`Delegate=cpu cpuset memory pids`), its own processes in a subgroup
    /// (`DelegateSubgroup=`) and the pods beside it, written by k3s alone
    /// with the control-group file system's driver, which it chooses where
    /// it is not handed `INVOCATION_ID` (`UnsetEnvironment=`; roadmap
    /// M11.22, measurement 0408), that what it started outlives a
    /// restart of it (`KillMode=process`), that its start waits as long as
    /// its cluster takes to answer (`TimeoutStartSec=infinity`), and how
    /// much it may open and start. The case k3s's own unit is written for,
    /// as k3s ships it but for the driver of its control groups.
    ContainerHost,
    /// What feeds a person's search service the changes of their home
    /// (decision 0205 point 6): it marks the home's whole file system for
    /// them, by `fanotify_init` and `fanotify_mark`, which systemd's
    /// `@privileged` holds and `@system-service` leaves out; it opens
    /// each mount point the mount table names beneath `/home`, so
    /// `ProtectHome` is narrowed to `read-only` rather than lifted -- every
    /// home there, and nothing of it writable. That it opens them with
    /// `openat2(2)`, beneath a directory and following no link, is no part
    /// of the case: it is the program's, which its unit's walls read from
    /// the table of programs as every program's
    /// ([`crate::ProgramManifest::opens_beneath`]).
    ChangeFeed,
    /// What makes the places of the home of the account it runs as, as that
    /// account, holding no right (D-20261226-1659: a person's places are
    /// made by the person): it writes in that home, which `ProtectHome=yes`
    /// hides. So `ProtectHome` is narrowed to `tmpfs` -- every home, `/root`
    /// and `/run/user` an empty file system read-only -- and that one home
    /// bound in over it (`BindPaths=`), named by the unit writer from the
    /// account's name; no other home is seen, nothing else lifted. Said only
    /// of a unit of a named account ([`crate::User::Fixed`]).
    OwnHome,
}

// The cases [`Exception::ALL`] holds stand in the enum's order, each at
// the place this `match` without a wildcard gives it, each place once, and
// every case of the enum has a place here. The check reaches only the cases
// the list holds: a case added to the enum is added to `ALL` by hand, its
// length written with it, as [`AddressFamily::ALL`]'s is.
const _: () = {
    let mut at = 0;
    while at < Exception::ALL.len() {
        let place = match Exception::ALL[at] {
            Exception::Browser => 0,
            Exception::PacketFilter => 1,
            Exception::PacketFilterTable => 2,
            Exception::RealtimeGrant => 3,
            Exception::Authority => 4,
            Exception::ContainerHost => 5,
            Exception::ChangeFeed => 6,
            Exception::OwnHome => 7,
        };
        assert!(place == at);
        at += 1;
    }
};

impl Exception {
    /// Every case of the closed list, in the order the enum declares them;
    /// a case added to the enum is added here by hand.
    pub const ALL: [Self; 8] = [
        Self::Browser,
        Self::PacketFilter,
        Self::PacketFilterTable,
        Self::RealtimeGrant,
        Self::Authority,
        Self::ContainerHost,
        Self::ChangeFeed,
        Self::OwnHome,
    ];

    /// Whether one baseline directive is lifted for this case.
    #[must_use]
    pub fn lifts(self, directive: &str) -> bool {
        match self {
            // It compiles while it runs, and it reads what processor and how
            // much memory the machine has, which /proc says beside the
            // processes: the table the kiosk's claim reads too.
            Self::Browser => A_BROWSER.iter().any(|departure| {
                matches!(departure, Departure::Lifted { directive: lifted, .. } if *lifted == directive)
            }),
            // The realtime policies it sets, and the other users' processes
            // it reads of.
            Self::RealtimeGrant => matches!(directive, "RestrictRealtime" | "ProtectProc"),
            // The other users' processes it decides for.
            Self::Authority => directive == "ProtectProc",
            Self::ChangeFeed | Self::PacketFilter | Self::PacketFilterTable | Self::OwnHome => {
                false
            }
            // Every one, `NoNewPrivileges` with them: each container is
            // held to it by its own admission (`allowPrivilegeEscalation:
            // false` under the restricted standard), not by its host.
            Self::ContainerHost => true,
        }
    }

    /// System calls beyond the baseline's set this case makes.
    #[must_use]
    pub fn calls(self) -> &'static [&'static str] {
        match self {
            // Its sandbox shuts each page's process out of the file system by
            // changing its root to an empty directory.
            // And V8 guards the code it compiles with a memory protection
            // key of its own (`pkey_alloc`, `pkey_mprotect`, `pkey_free`:
            // systemd's `@pkey`), which only its writer's thread may write.
            Self::Browser => &["chroot", "@pkey"],
            Self::RealtimeGrant | Self::Authority | Self::ContainerHost | Self::OwnHome => &[],
            // A program loaded, its maps made and written, and the program
            // attached; or a pinned table opened, read and written: each is
            // a command of the one call.
            Self::PacketFilter | Self::PacketFilterTable => &["bpf"],
            // A notification group made, and a home's file system marked in
            // it whole.
            Self::ChangeFeed => &["fanotify_init", "fanotify_mark"],
        }
    }

    /// The refusals its walls give it by design, which it goes on without
    /// ([`Borne`]): the browser's alone.
    #[must_use]
    pub const fn bears(self) -> &'static [Borne] {
        match self {
            Self::Browser => A_BROWSER_BEARS,
            Self::PacketFilter
            | Self::PacketFilterTable
            | Self::RealtimeGrant
            | Self::ContainerHost
            | Self::ChangeFeed
            | Self::OwnHome
            | Self::Authority => &[],
        }
    }

    /// What a baseline directive says instead for this case, if it is
    /// narrowed rather than kept or lifted.
    #[must_use]
    pub fn narrows(self, directive: &str) -> Option<&'static str> {
        match (self, directive) {
            // A user namespace to drop its rights in, and a process and a
            // network namespace of a page's own: what Chromium's sandbox is
            // made of. The others stay closed.
            (Self::Browser, _) => A_BROWSER.iter().find_map(|departure| match departure {
                Departure::Narrowed {
                    directive: narrowed,
                    value,
                } if *narrowed == directive => Some(*value),
                _ => None,
            }),
            // The homes' mount points there to be opened, none written.
            (Self::ChangeFeed, "ProtectHome") => Some("read-only"),
            // Every home hidden, its own bound in over the empty one.
            (Self::OwnHome, "ProtectHome") => Some("tmpfs"),
            _ => None,
        }
    }

    /// What is lifted, in the unit, for whoever reads it there.
    #[must_use]
    pub fn because(self) -> String {
        match self {
            Self::Browser => "runs a web browser and therefore has MemoryDenyWriteExecute \
                              lifted, because it compiles the scripts of the pages it shows; \
                              ProcSubset lifted, because it reads the processor and the memory \
                              the machine has from /proc; RestrictNamespaces narrowed to net, \
                              pid and user, which its sandbox confines each page in; chroot \
                              allowed, which it shuts each page out of the file system with; \
                              and @pkey allowed, the memory protection keys V8 guards the code \
                              it compiles with"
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
            Self::Authority => "is atomos's own polkit, which decides a check for the process \
                                its caller and its subject are (decision 0297 point 4), and \
                                therefore has ProtectProc lifted, because it reads the stat, \
                                status and cgroup of a process of any user's, which another \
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
            Self::ChangeFeed => "feeds a person's search service the changes of their home's \
                                 file system (decision 0205), and therefore makes the \
                                 fanotify_init and fanotify_mark system calls, which \
                                 @system-service leaves out; has ProtectHome narrowed to \
                                 read-only, as it opens each home's mount point where the mount \
                                 table names it, and writes none of it"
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

impl Capability {
    /// The name the kernel and systemd use.
    #[must_use]
    pub fn directive(self) -> &'static str {
        match self {
            Self::BindPrivilegedPort => "CAP_NET_BIND_SERVICE",
            Self::ManageNetwork => "CAP_NET_ADMIN",
            Self::RawSocket => "CAP_NET_RAW",
            Self::ChangeOwner => "CAP_CHOWN",
            Self::SwitchUser => "CAP_SETUID CAP_SETGID",
            Self::SetClock => "CAP_SYS_TIME",
            Self::OverridePermissions => "CAP_DAC_OVERRIDE",
            Self::SignalOthers => "CAP_KILL",
            Self::WriteAudit => "CAP_AUDIT_WRITE",
            Self::Administer => "CAP_SYS_ADMIN",
            Self::ReachHardware => "CAP_SYS_RAWIO",
            Self::ReadEverything => "CAP_DAC_READ_SEARCH",
            Self::SetImmutable => "CAP_LINUX_IMMUTABLE",
            Self::LoadPrograms => "CAP_BPF",
            Self::WakeAlarm => "CAP_WAKE_ALARM",
            Self::RaisePriority => "CAP_SYS_NICE",
            Self::LoadConfinement => "CAP_MAC_ADMIN",
        }
    }
}

impl Network {
    /// Whether it reaches anything over IP.
    #[must_use]
    pub fn reaches_ip(self) -> bool {
        matches!(
            self,
            Self::Internet | Self::Link | Self::Ipv4 | Self::Loopback | Self::Local { .. }
        )
    }

    /// The address families a service may open a socket in: none at all
    /// for one that reaches no network or only the machine's interfaces.
    #[must_use]
    pub fn families(self) -> &'static [AddressFamily] {
        match self {
            Self::None | Self::Interfaces => &[],
            Self::Unix => &[AddressFamily::Unix],
            Self::Internet | Self::Local { .. } => &[
                AddressFamily::Unix,
                AddressFamily::Inet,
                AddressFamily::Inet6,
            ],
            Self::Kernel => &[AddressFamily::Netlink],
            Self::KernelAndUnix => &[AddressFamily::Unix, AddressFamily::Netlink],
            Self::KernelUnixAndFrames => &[
                AddressFamily::Unix,
                AddressFamily::Netlink,
                AddressFamily::Packet,
            ],
            Self::Link => &[
                AddressFamily::Unix,
                AddressFamily::Inet,
                AddressFamily::Packet,
            ],
            Self::Ipv4 | Self::Loopback => &[AddressFamily::Unix, AddressFamily::Inet],
        }
    }

    /// Whether it runs in a network namespace of its own, with nothing in
    /// it: one that reaches no network, or local sockets alone, which are
    /// reached across it.
    #[must_use]
    pub fn namespaced(self) -> bool {
        matches!(self, Self::None | Self::Unix)
    }
}
