// SPDX-License-Identifier: Apache-2.0

//! Who a program runs as: a user of the moment, an account of its own, or
//! root for one of a closed list of cases.

use crate::Network;

/// Who a service runs as.
///
/// `root` is not a name a caller may give. Running as `root` is the decision
/// that makes every other hardening decision smaller, so it is a **closed
/// list of cases** ([`Root`]), each argued once in this file, as
/// [`crate::Exception`] is ([§12b]: never as `root` unless there is no other way) --
/// and never with the network, and with a local socket only where its case
/// says why (the unit writer refuses any other): systemd and D-Bus take any
/// process of root's for an administrator, whatever its capabilities.
///
/// A user of the moment, [`User::Dynamic`], **leaves nothing behind**: its
/// uid is handed to the next service that starts once it stops, so anything
/// it left would be that service's. One that reaches ZFS, or may write a
/// path beside the directories systemd makes and hands to it, says so
/// positively, as [`crate::ProgramManifest::leaves_nothing`]; the unit writer refuses one that
/// does not, and one that makes a dataset whatever it says.
///
/// [§12b]: ../../../CONTRIBUTING.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum User {
    /// A user systemd makes up for the life of the service and takes away
    /// afterwards. Nothing in `/etc/passwd`, nothing to clean up, and nothing
    /// for a later service to inherit.
    Dynamic,
    /// A named account, for a service that has to own files between boots,
    /// or whose lines a reader takes as its own by its number, which
    /// outlasts it in the journal (decision 0295, amended 2026-12-26).
    /// The account is another module's business; this only runs as it.
    /// Never `root`, which is [`User::Root`]'s.
    Fixed(String),
    /// `root`, for one of the cases that cannot be done as anybody else --
    /// with only the capabilities the service is granted, under the whole
    /// baseline, and no network.
    Root(Root),
}

/// Why a service runs as `root`: a closed list of cases, each one where a
/// user of the moment would leave what it makes to whoever is given its uid
/// next, and a named account would be the wrong owner.
///
/// What `root` adds to a confined service is ownership: what it makes is
/// root's. Its powers stay the capabilities it is granted -- the bounding
/// set is the grant, as for every other unit -- `ProtectSystem=strict` still
/// makes everything but its own paths read-only, and it opens no socket of
/// any family -- root reaching `/run/systemd/private` or D-Bus is root --
/// but a local one where its case answers or asks over one -- and, for
/// the USB admission service, the kernel's device announcements on netlink
/// beside its local ones, in a network namespace of its own; for the power
/// service, netlink beside its local socket, where it hears the kernel's
/// announcements of a power supply -- and never the network
/// (`Root::sockets`, `Root::hears_the_kernel`). Such a case sees a `/run`
/// of its own, in which the manager's private socket and its Varlink
/// services are not, and the bus only where its case says why it acts on
/// the manager (`Root::acts_on_the_manager`).
///
/// And it signals nobody: each process it runs is the first of a PID
/// namespace of its own (`PrivatePIDs=yes`, systemd 257). `kill(2)` lets a
/// process signal every one whose real or saved uid is its own, capability
/// or none -- for root, the keyring, journald and PID 1, which takes
/// `SIGINT` for the console's three keys and reboots. In its own namespace
/// `kill(-1)` reaches nothing and no other process has a number. A user of
/// the moment and a service account of its own share their uid with nobody,
/// so against `kill(-1)` the namespace is root's alone -- an account's unit
/// has one where it is asked for what else it hides ([`Pids::Own`]): as the
/// first of one, a program is given
/// no signal it has no handler for but `SIGKILL`, which would change how a
/// service that keeps running is stopped -- so root runs only what runs to
/// its end, but the cases whose program answers its stop
/// (`Root::answers_its_stop`); what runs to its end is stopped by `SIGKILL`
/// ([`crate::Stopped::AsAnything`]), as a halt or a shutdown stops it mid-run. The
/// cases that tell who asks them by the asking process's number -- the
/// keyring and systemd's password agent -- cannot see the machine's
/// processes from a namespace of their own: they run among them, keep
/// running, and say why in their unit (`Root::shares_processes`), which
/// the build's audit reads; a case that keeps running in a namespace of its
/// own handles the signal systemd stops it with, is stopped by it, and says
/// why in its unit (`Root::answers_its_stop`), which the build's audit
/// reads too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    /// What makes a pool or a dataset (decision 0054, Q-370). ZFS gives the
    /// root directory of a filesystem it makes to the user that made it, and
    /// mounts nothing for a user but `root`: made by a user of the moment,
    /// `/srv/home` or the device vault's directory would belong to a uid
    /// systemd hands to the next service it starts.
    Storage,
    /// What removes the journal's files once `retention.security_evidence` has passed by
    /// the clock the time service set (decision 0295): journald's
    /// directories are root's, which systemd's own rule of `tmpfiles.d`
    /// gives them, and a file is removed only by who may write its
    /// directory -- a user of the moment could not, and one granted that
    /// would be the uid the next service is given.
    JournalRetention,
    /// What keeps a machine's SSH host key sealed to its TPM on the ESP --
    /// its directory made, the key opened and sealed (decision 0065): the key
    /// and its sealed copy are root's; `systemd-creds` works as root alone.
    HostKey,
    /// The keyring, which opens the vault at boot and holds it (Q-115,
    /// decision 0031): the vault's keys are root's, and NetworkManager,
    /// which asks it for two of them, is root (Q-120). It keeps running, and
    /// it tells who asks it by the unit the asking process runs in, read
    /// from `/proc/<pid>`, the process the kernel names by its pidfd (decision
    /// 0216): so it runs among
    /// the machine's processes, said in its unit, and opens local sockets
    /// alone -- the one it answers on, and the system bus.
    Vault,
    /// The vault's gate, which looks whether the keyring holds the vault
    /// open (Q-499, roadmap M7.34): whether its socket that gives secrets is
    /// there, in a directory root's alone, as the vault is. It opens no
    /// socket, and reaches nothing.
    VaultOpened,
    /// The keyring's early half, which derives the key of the first pool's
    /// encrypted datasets before the local filesystems are mounted (Q-399):
    /// as [`Root::Vault`], it holds a key and tells who asks it by
    /// `/proc/<pid>`.
    EarlyKey,
    /// systemd's own agent that asks for a passphrase on the serial line
    /// beside the console (Q-115): it answers the question of a unit of
    /// root's -- the keyring's -- on the socket the question names, and asks
    /// whether the process behind a question is still there by the number
    /// the question gives.
    PasswordAgent,
    /// The updater's units of root's (decisions 0067, 0078, 0097, 0098):
    /// what writes a pushed version into the free slot's partitions and the
    /// ESP, which are root's, says the machine's report from them, keeps the
    /// minimum version and the velocity brake's anchor in the TPM, reads the
    /// firmware's variables, and starts the machine again. Each runs to its
    /// end and opens no socket of its case's: the machine started again
    /// systemd does as one succeeds, the boot loader's variables it reads in
    /// its sandbox, and a connection systemd accepted for it is handed in.
    /// Of `/run` the writer and the reporter see an empty one of their own;
    /// so do the minimum's units, which ask the time service's interface
    /// over a local socket (D-20261224-1329-4) and are shown its socket
    /// alone -- the one case of root's that opens a local socket its case
    /// does not argue (§12b).
    Update,
    /// What puts every virtual console back on the screen of a desktop
    /// machine, whose kernel line keeps them off it until the compositor
    /// shows the session (decision 0269), where a failure would leave the
    /// firmware's logo standing: emergency and rescue mode, and a session
    /// failed for good. The framebuffer's device is root's until udev
    /// gives it to the video group, and emergency mode runs where the boot
    /// failed -- before udev did, it may be --, where no user of the moment
    /// opens it. The one call it makes asks no capability, and it runs to
    /// its end.
    Consoles,
    /// What holds a compositor's session's virtual console for the
    /// session's life (decision 0293, rule 2): the leader of a session of its
    /// own whose controlling terminal the console is, so that no process of
    /// the person's -- whose file logind makes the console, and to whom the
    /// kernel hands a console no session holds -- ever takes it and switches
    /// the consoles from it. In root's name, because a process in the
    /// person's name, as the compositor is, is one the person can end, and
    /// with it its hold. It holds the one descriptor and nothing else: no
    /// device, no capability, no socket, no answer to anyone.
    ConsoleHolder,
    /// The power service (decision 0202, roadmap M12.50, M22.73), the one
    /// writer of the power profiles' knobs: the processors' and the
    /// firmware's settings under `/sys` are root's files, which a user of
    /// the moment cannot write without `CAP_DAC_OVERRIDE` -- which would
    /// let it write every file -- and systemd's manager takes the empty
    /// battery's power-off over the system bus from root at once, where it
    /// would ask polkit of any other user, and no atomos image runs polkit.
    /// It holds no capability, answers on its socket, asks systemd's
    /// manager over the bus (`Root::acts_on_the_manager`), and hears the
    /// kernel's announcements of a power supply over netlink, whose groups
    /// a process without privilege may join. It keeps running, among no
    /// other process but its own: `SIGTERM`, read from a descriptor of its
    /// own, ends it.
    Power,
    /// What gives the kernel at every start a parameter only the running
    /// machine knows -- the ARC's most, a share of its memory, and its host
    /// ID, of its machine ID (decision 0054); the connection table and the
    /// SYN proxy's thresholds, of its memory (measurement 0097): OpenZFS's
    /// parameter is a file of root's, as are the host ID's file OpenZFS reads
    /// and the files of the image's that `systemd-sysctl` and the ruleset
    /// read, each written in place. None asks a capability of root -- the
    /// file is the kernel's grant, root's to write -- so the unit holds none,
    /// and may write those files and nothing else.
    KernelParameters,
    /// What lays a site's cluster's authorities down where k3s finds them
    /// (decision 0148): k3s, which is root, reads them beside the data it
    /// keeps, and nobody else may -- made by a user of the moment they
    /// would belong to a uid systemd hands the next service, which could
    /// then sign a certificate the API server takes for any of its users.
    ClusterAuthorities,
    /// k3s, the container host of a member of a site's cluster (decision
    /// 0148, Q-550): the one case of root that keeps running, reaches the
    /// network and shares the machine's process numbers -- the kubelet and
    /// containerd start every container's processes, and signal and wait
    /// for them, by them -- held to [`crate::Exception::ContainerHost`], and
    /// refused without it.
    ContainerHost,
    /// The self-test of the disks atomos holds whole (roadmap M7.92): it reads
    /// the list of the pools' members and the record of the partitions laid
    /// out on the ESP, whose files are root's (`umask=0077`), the variable
    /// in efivarfs that names the partition the machine started from, and
    /// opens the disks' nodes, which are root's and
    /// their group's, to hand them their self-test -- with the capabilities
    /// passing a command through takes, never the right to override
    /// permissions. It runs to its end and opens no socket.
    DiskSelfTest,
    /// The USB admission service, `atomos-hotplug serve` (decision 0310;
    /// the coordinator, 2026-12-24 03:21): the kernel's switches of which
    /// USB device and interface gets a driver -- each device's and
    /// interface's `authorized`, each controller's defaults, the bus's
    /// `drivers_probe` -- are files of root's, mode 0644 or 0200, which the
    /// kernel checks by owner and no capability. So it runs as root with
    /// no capability at all and no device: ownership is the one thing it
    /// needs root for. It hears the kernel announce a device on the
    /// uevent netlink socket, received only, which is the kernel's and no
    /// network, and whether a person is present from logind on the system
    /// bus: `AF_NETLINK` and `AF_UNIX`, in a network namespace of its own,
    /// which the kernel's announcements reach since Linux 4.18 (the
    /// coordinator, 2026-12-24 10:05). It keeps running as the
    /// first of a PID namespace of its own, because it handles `SIGTERM`
    /// itself, read from a signalfd (`Root::answers_its_stop`). Of
    /// `/sys` it may write `/sys/devices` and the probe, which its unit
    /// cannot name more narrowly before the machine's controllers are
    /// known; the program confines itself further, by Landlock, to the
    /// controllers it finds, the probe and its runtime directory
    /// (`Root::calls`). Below a controller that grants what drivers make
    /// below a USB device as well, which Landlock cannot narrow below a
    /// directory: a SCSI device's `delete`, `rescan` and `state`, a block
    /// device's `queue/*`, an input device's `inhibited`, an LED's
    /// `brightness` and `trigger` -- more than `authorized` gives, each
    /// named in decision 0310's table of what stays writable.
    Peripherals,
    /// What opens every USB gate where the admission service could not run,
    /// `atomos-hotplug open` (decision 0310, "What opens the gates"),
    /// started by systemd once the service failed for good: it writes the
    /// same switches of root's, and `usbcore`'s default for devices to come,
    /// with no capability, no socket and no device, confined as the
    /// service is, and runs to its end.
    PeripheralsOpening,
    /// atomos Setup's install program (roadmap M8.29): what writes the
    /// disks its settings name, which are root's, every one's ESP and the
    /// firmware's boot entries, from the system the machine started, read
    /// through its verity. It runs once to its end in Setup, where nothing
    /// else of the image's does, and opens no socket.
    Install,
}

impl Root {
    /// Why it needs the machine's process numbers -- no PID namespace of its
    /// own -- said in its unit as `X-AtomosMachinePIDs=`, which the build's
    /// audit reads; `None` for a case that runs each process the first of a
    /// namespace of its own.
    #[must_use]
    pub fn shares_processes(self) -> Option<&'static str> {
        match self {
            Self::Vault => Some(
                "it reads which unit asks it from /proc/<pid>, the process the kernel names by \
                 its pidfd",
            ),
            Self::EarlyKey => Some(
                "it reads which unit asks it for the early key from /proc/<pid>, the process \
                 the kernel names by its pidfd",
            ),
            Self::PasswordAgent => Some(
                "it asks whether the process behind a question is still there, by the number \
                 the question gives",
            ),
            Self::ContainerHost => Some(
                "it starts every container's processes, and signals and waits for them by their \
                 numbers",
            ),
            Self::ConsoleHolder => Some(
                "it leads the session whose controlling terminal the console is itself, the \
                 process its unit's stop ends: never one of a PID namespace's that systemd's \
                 process outside it would lead. It reads no process but its own",
            ),
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Update
            | Self::Consoles
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::Power
            | Self::DiskSelfTest
            | Self::Peripherals
            | Self::PeripheralsOpening
            | Self::Install
            | Self::VaultOpened => None,
        }
    }

    /// What it may reach beside nothing: local sockets alone (`AF_UNIX`),
    /// for a case that answers or asks over one, the power service's among
    /// them; the kernel's announcements and local sockets, for the admission
    /// service. Never the network.
    ///
    /// Such a case sees a `/run` of its own whatever its caller says
    /// ([`crate::ProgramManifest::own_run`]): systemd takes any process of
    /// root's that reaches `/run/systemd/private` for an administrator and
    /// starts what it asks outside every confinement, and so it does over
    /// each of its Varlink services that acts. What it is shown of the
    /// machine's `/run` is named; what a later systemd adds there is not.
    #[must_use]
    pub fn sockets(self) -> Option<Network> {
        match self {
            Self::Vault | Self::EarlyKey | Self::PasswordAgent | Self::Power => Some(Network::Unix),
            Self::Peripherals => Some(Network::KernelAndUnix),
            // The container host reaches the network by its exception, and
            // by nothing of its case (Q-550).
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Update
            | Self::Consoles
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::DiskSelfTest
            | Self::ConsoleHolder
            | Self::PeripheralsOpening
            | Self::Install
            | Self::VaultOpened => None,
        }
    }

    /// Whether it reads the kernel's module tables under `/usr/lib/modules`,
    /// which `ProtectKernelModules=` would hide: the admission service, which
    /// tells by them which driver's family would take an interface.
    #[must_use]
    pub fn reads_the_module_tables(self) -> bool {
        matches!(self, Self::Peripherals)
    }

    /// Whether it holds no capability and no device: what its case argues
    /// it needs root for is ownership alone.
    #[must_use]
    pub fn holds_nothing(self) -> bool {
        matches!(self, Self::Peripherals | Self::PeripheralsOpening)
    }

    /// The system calls beyond the baseline's set it makes: the three of
    /// Landlock, which narrow what the program may write below what its
    /// unit can name, and lift nothing (`@sandbox`'s, without `seccomp`).
    #[must_use]
    pub fn calls(self) -> &'static [&'static str] {
        match self {
            Self::Peripherals | Self::PeripheralsOpening => &[
                "landlock_create_ruleset",
                "landlock_add_rule",
                "landlock_restrict_self",
            ],
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Vault
            | Self::EarlyKey
            | Self::PasswordAgent
            | Self::Update
            | Self::VaultOpened
            | Self::Consoles
            | Self::ConsoleHolder
            | Self::Power
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::DiskSelfTest
            | Self::Install => &[],
        }
    }

    /// Whether it opens netlink beside the local sockets of its
    /// [`Self::sockets`], to hear the kernel's announcements: the power
    /// service, of a power supply's coming and going, argued above. (The
    /// admission service's netlink is its network's,
    /// [`Network::KernelAndUnix`].)
    #[must_use]
    pub fn hears_the_kernel(self) -> bool {
        self == Self::Power
    }

    /// Why it reaches systemd's manager over the system bus, where systemd
    /// takes a process of root's for an administrator whatever its
    /// capabilities: said in its unit as `X-AtomosManagerByBus=`
    /// (`atomos_config::accounts::MANAGER_BY_BUS`), which the claim
    /// `hardening:manager_out_of_reach` reads, and the bus's directory
    /// shown to it ([`crate::BUS_DIRECTORY`]). `None` for a case shown no
    /// bus.
    #[must_use]
    pub fn acts_on_the_manager(self) -> Option<&'static str> {
        match self {
            Self::Vault => Some(
                "it restarts a unit whose credential it renewed (TryRestartUnit), and answers \
                 NetworkManager, over the system bus",
            ),
            Self::Power => Some(
                "it starts poweroff.target (StartUnit, replace-irreversibly) at an empty \
                 battery, over the system bus",
            ),
            Self::Peripherals => Some(
                "it asks logind over the system bus whether a person is present, the screen \
                 locked and the machine about to sleep (decision 0310), and calls nothing of \
                 the manager's",
            ),
            Self::EarlyKey
            | Self::PasswordAgent
            | Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Update
            | Self::Consoles
            | Self::ConsoleHolder
            | Self::KernelParameters
            | Self::PeripheralsOpening
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::DiskSelfTest
            | Self::Install
            | Self::VaultOpened => None,
        }
    }

    /// Why its program ends at `SIGTERM`, which it handles -- the signal
    /// systemd stops a unit with, and the one a first process of a PID
    /// namespace is given only where it has a handler for it
    /// (`pid_namespaces(7)`) -- so that it may keep running in a namespace
    /// of its own, and is stopped by `SIGTERM` there rather than by
    /// `SIGKILL`: none where it does not. Said in the unit
    /// (`X-AtomosStopAnswered=`), where the build's audit reads it. The
    /// power service's, whose test is `atomos-power`'s `tests/stop.rs`; the
    /// admission service's, whose tests are `atomos-hotplug`'s
    /// `tests/terminated.rs` (`SIGTERM` sent, read once from the
    /// descriptor its run waits on) and `tests/program.rs` (a run asked to
    /// stop ends as stopped, with status 0).
    #[must_use]
    pub fn answers_its_stop(self) -> Option<&'static str> {
        match self {
            Self::Power => Some(
                "atomos-power blocks SIGTERM and reads it from a signal descriptor of its own \
                 (signalfd(2)), which the kernel lets reach the first process of a PID \
                 namespace, and ends at it with status 0",
            ),
            Self::Peripherals => Some(
                "atomos-hotplug blocks SIGTERM and reads it from a signal descriptor of its own \
                 (signalfd(2)), which the kernel lets reach the first process of a PID \
                 namespace, and ends at it with status 0",
            ),
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Vault
            | Self::EarlyKey
            | Self::PasswordAgent
            | Self::Update
            | Self::VaultOpened
            | Self::Consoles
            | Self::ConsoleHolder
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::DiskSelfTest
            | Self::PeripheralsOpening
            | Self::Install => None,
        }
    }

    /// Why, in the unit, for whoever reads it there.
    #[must_use]
    pub fn because(self) -> &'static str {
        match self {
            Self::Vault => {
                "opens the machine's vault and holds its keys, which are root's, and answers \
                 NetworkManager, which is root"
            }
            Self::VaultOpened => {
                "looks whether the keyring holds the vault open, by its socket in a directory \
                 root's alone"
            }
            Self::EarlyKey => {
                "derives the early key of the first pool's encrypted datasets, which is root's, \
                 before the local filesystems are mounted"
            }
            Self::PasswordAgent => {
                "answers a question for a passphrase of a unit of root's, on the socket the \
                 question names"
            }
            Self::DiskSelfTest => {
                "gives the disks atomos holds whole their self-test: the list of the pools' members and \
                 the record of the partitions laid out, on the ESP, and the disks' nodes are root's"
            }
            Self::Install => {
                "installs the machine onto its disks in atomos Setup: the disks, their ESPs and \
                 the firmware's variables are root's"
            }
            Self::Update => {
                "keeps the machine's versions: the slots' partitions, the ESP, the TPM and the \
                 firmware's variables are root's"
            }
            Self::Storage => {
                "makes pools and datasets, whose root directories ZFS gives to the user that \
                 makes them: they are root's, never a user's of the moment, whose uid the next \
                 service is given"
            }
            Self::JournalRetention => {
                "removes the journal's files once the security evidence's period has passed, from journald's \
                 directories, which are root's: never a user's of the moment, whose uid the next \
                 service is given"
            }
            Self::HostKey => {
                "keeps the machine's SSH host key sealed to its TPM, on the ESP: the key and its \
                 sealed copy are root's, never a user's of the moment, whose uid the next service \
                 is given"
            }
            Self::Consoles => {
                "puts the consoles back on the screen where a failure would leave the \
                 firmware's logo there: the framebuffer's device is root's until udev gives it \
                 to its group, which a failed boot may not have reached"
            }
            Self::ConsoleHolder => {
                "holds the session's console as the leader of its own session, which no \
                 process of the person's may end: a process in the person's name, as the \
                 compositor is, would let the console go to the person's processes as it ended \
                 (decision 0293)"
            }
            Self::KernelParameters => {
                "gives the kernel a parameter only the running machine knows: what it writes -- \
                 a module's parameter, or files OpenZFS, systemd-sysctl and the ruleset read -- \
                 is root's, and none asks a capability"
            }
            Self::Power => {
                "writes the power profiles to the processors' and the firmware's settings, root's \
                 files under /sys, and asks systemd's manager over the system bus, which takes a \
                 power-off from root without asking polkit, to power the machine off at an empty \
                 battery"
            }
            Self::ClusterAuthorities => {
                "lays the cluster's authorities down, which k3s reads and nobody else may: \
                 root's, never a user's of the moment, whose uid the next service is given"
            }
            Self::ContainerHost => {
                "is k3s, which starts every container of the machine's and is root to make \
                 each one's namespaces, mounts and control groups (Q-550)"
            }
            Self::Peripherals => {
                "decides which USB device and interface gets a driver: the kernel's switches \
                 are files of root's, which it writes with no capability; it hears the kernel \
                 announce devices on netlink, received only, and logind on the system bus, and \
                 handles its own stop; below the USB controllers it may also write what drivers \
                 make there -- a USB disk's delete, rescan and state, a block device's queue, an \
                 input device's inhibited, an LED's brightness and trigger"
            }
            Self::PeripheralsOpening => {
                "opens every USB gate where the admission service could not run: the kernel's \
                 switches are files of root's, which it writes with no capability"
            }
        }
    }
}

/// Whose PID namespace a service account's processes run in
/// ([`crate::ProgramManifest::pids`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pids {
    /// The machine's.
    Machine,
    /// Each process the first of one of its own (`PrivatePIDs=yes`), for a
    /// service of an account whose instances -- one for each connection --
    /// must not signal one another: one taken over cannot signal another's
    /// away; and for a program a person stands in front of and could lead
    /// astray -- a kiosk's -- which then sees no process but its own, and
    /// has no number to signal another by. It keeps running only where it
    /// handles `SIGTERM`, which no other signal than `SIGKILL` reaches it as
    /// the first of one.
    Own,
    /// The machine's, and the processes of other accounts that ask it read
    /// by number -- which unit asks, from `/proc/<pid>` of the process its
    /// socket names -- for the reason given: `ProtectProc=invisible`, which
    /// hides from it every process of another uid (`hidepid=`, proc(5)), is
    /// left out, its `/proc` still the processes alone (`ProcSubset=pid`),
    /// and the reason said in its unit as `X-AtomosMachinePIDs=`, as root's
    /// cases say theirs.
    Callers(&'static str),
}

/// The slice a service's control group is in
/// ([`crate::ProgramManifest::slice`]): what the kernel counts its memory
/// with, and what bounds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slice {
    /// Its layer's -- the layer its unit stands in, the base's or the
    /// workload's (decision 0152) --, among the machine's services.
    Layer,
    /// The slice of the account of this id that it runs as,
    /// `user-<uid>.slice` under `user.slice` (`systemd.special(7)`): a
    /// program a seat session runs as its account -- a kiosk's -- or a
    /// unit of a person's session run by the system manager -- the session
    /// manager's --, which is that account's work, counted and bounded with
    /// everything else of it, as a person's programs live in the person's
    /// user slice (D-20261223-0720-3). Where that bound kills a process of it, the
    /// kernel kills every other process of it in the same act
    /// (`OOMPolicy=kill`, the unit's `memory.oom.group`): a program of many
    /// processes -- a browser's -- otherwise allocates on with its remains
    /// while the killed one's memory is still being given back, and the
    /// bound, which every login shares, kills again among the others' -- a
    /// service manager first, by its `OOMScoreAdjust=100`. Only for a
    /// service of a fixed account, and never beside a session, whose leader
    /// logind moves into a scope of its own.
    Account(u32),
    /// The session slice of the account of this id,
    /// `user-<uid>-session.slice` inside that account's own slice
    /// (`atomos_peer::unit::session_slice`): a program of a person's
    /// session the system's manager starts as the person -- the shell's
    /// parts -- held as the person's work with the rest of it
    /// (D-20261223-0720-3, D-20261223-0822).
    Session(u32),
}
