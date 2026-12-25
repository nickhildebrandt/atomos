// SPDX-License-Identifier: Apache-2.0

//! Who a program runs as: a user of the moment, an account of its own, or
//! root for one of a closed list of cases.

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
/// but a local one where its case answers or asks over one, netlink beside
/// it where its case hears the kernel's announcements, and never the
/// network (`Root::local_sockets`, `Root::hears_the_kernel`). Such a case
/// sees a `/run` of its own, in which the manager's private socket and its
/// Varlink services are not, and the bus only where its case says why it
/// acts on the manager (`Root::acts_on_the_manager`).
///
/// Four cases are a package's daemon's ([`Root::packaged`]): run as root by
/// its package's unit, said in the drop-in atomos lays over it, and never a
/// case of a unit atomos writes. Of those, NetworkManager reaches the
/// network until atomos's own network manager takes its place
/// ([`Root::reaches_the_network`]).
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
/// its end, and what runs to its end is stopped by `SIGKILL`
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
    /// What keeps an imported pool (attack-r35-1, roadmap M19.76): its
    /// scrub, its trim, the check of its devices' health and of its room,
    /// and the room it reserves for what atomos keeps on it. Each acts
    /// through `/dev/zfs`, which atomos keeps root's alone -- every account
    /// the device opened to could use a delegation stored on a dataset,
    /// which whoever holds the disk plants without its key -- and makes nothing:
    /// it holds the right to administer where its act asks for it (a scrub,
    /// a trim, a reservation) and none where it reads, opens no socket of
    /// any family, and runs to its end.
    PoolUpkeep,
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
    /// The barrier before the pools (roadmap M4.60, decision 0065 as amended
    /// 2026-12-29): it asks systemd's own measuring service,
    /// `systemd-pcrextend`'s Varlink service ([`crate::PCR_EXTENSION`]), to
    /// measure a phase word into PCR 11 and to append it to systemd's record
    /// of its measurements -- a service that answers root alone
    /// (`SD_VARLINK_SERVER_ROOT_ONLY`), over a socket that is root's alone.
    /// It reaches the TPM through it and no other way, opens nothing and
    /// runs to its end.
    Barrier,
    /// What has journald write the journal to the pool again once the
    /// journal's mount is back, and leave it before the mount goes
    /// (ESC-57): journald's Varlink service (`crate::JOURNAL_CONTROL`)
    /// answers root alone, over a socket that is root's alone. It opens
    /// nothing else and runs to its end.
    JournalBack,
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
    /// The device vault's gate (D-20261225-0413-3), which asks whether it
    /// is kept at this start: once, over the keyring's socket in a
    /// directory root's alone, by which the keyring tells the unit that
    /// asks; it holds no key, reads no pool and no process but its own, and
    /// runs to its end.
    DeviceVault,
    /// What reads the device vault's entry in its pool's record of what was
    /// made and tells the keyring -- `make` where it is planned, `lost`
    /// where it says made or is absent -- recording it made once the
    /// keyring holds it (decision 0033 as amended 2026-12-27; the
    /// coordinator's rulings of 2026-12-29). The record is a user property
    /// of the pool's root, which ZFS answers and sets for root in the
    /// machine's user namespace alone ([`Root::machine_users`]); it asks
    /// over the keyring's socket in a directory root's alone, by which the
    /// keyring tells the unit that asks. It holds no key, reads no process
    /// but its own, and runs to its end.
    DeviceVaultRecord,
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
    /// end and opens no socket: the machine started again systemd does as
    /// one succeeds, the boot loader's variables it reads in its sandbox,
    /// and a connection
    /// systemd accepted for it is handed in. Of `/run` the writer and the
    /// reporter see an empty one of their own.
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
    /// and the files `systemd-sysctl` and the ruleset read, written under
    /// `/run` in directories of root's that systemd makes it. None asks a
    /// capability of root -- the file is the kernel's grant, root's to write
    /// -- so the unit holds none, and may write those files and nothing else.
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
    /// atomos Setup's install program (roadmap M8.29): what writes the
    /// disks its settings name, which are root's, every one's ESP and the
    /// firmware's boot entries, from the system the machine started, read
    /// through its verity. It runs once in Setup, where nothing else of
    /// the image's does, and opens no socket; a stop ends it at once, as a
    /// power cut would ([`Self::answers_its_stop`]).
    Install,
    /// NetworkManager, a package's daemon (§12a), which brings up every
    /// network the machine is on until atomos's own network manager takes
    /// its place (the M21 switch, roadmap M21.27): it configures
    /// interfaces, addresses and routes and starts its helpers -- the
    /// `PPPoE` session's `pppd` among them -- as other users, and stops
    /// them. The one case that reaches the network but the container
    /// host's, laid over its package's unit ([`Root::packaged`]) and ended
    /// with that switch.
    NetworkManager,
    /// smartd, a package's daemon (§12a), which asks every disk for its
    /// health: it passes ATA, SCSI and `NVMe` commands through to the disks'
    /// devices, root's, with the two capabilities those commands take.
    /// Whether an account of its own with the disks' access does the same is
    /// measured before it moves off root (the architecture review's round
    /// 22, roadmap M4.116); until then, this case.
    DiskHealth,
    /// zed, OpenZFS's event daemon, a package's (§12a): it reads the pools'
    /// events from `/dev/zfs`, root's, with the capability that takes, and
    /// hears udev of a disk that comes or goes. As for
    /// [`Root::DiskHealth`], an account of its own is measured first.
    PoolEvents,
    /// sshd-keygen, OpenSSH's unit (§12a), which makes the machine's host
    /// key in `/etc/ssh` on a boot that has none: the key is root's, as
    /// sshd, which reads it, is, and the keyring is handed it over its
    /// socket. No capability.
    HostKeyMaking,
    /// What loads the enforced system services' `AppArmor` profiles into
    /// the kernel before any of them starts (roadmap M4.9): `AppArmor`'s
    /// parser, run once over every one of them, which compiles them for the
    /// running kernel and hands them to the kernel's policy, which takes
    /// them from a process holding `CAP_MAC_ADMIN` alone. It runs once to
    /// its end at every start, holds that one capability and opens no
    /// socket.
    Policy,
    /// The USB admission service, `atomos-hotplug serve` (decision 0310;
    /// the coordinator, 2026-12-24 03:21): the kernel's switches of which
    /// USB device and interface gets a driver -- each device's and
    /// interface's `authorized`, each controller's defaults, the bus's
    /// `drivers_probe` -- are files of root's, mode 0644 or 0200, which the
    /// kernel checks by owner and no capability. So it runs as root with
    /// no capability at all and no device ([`Root::holds_nothing`]):
    /// ownership is the one thing it needs root for. It hears the kernel
    /// announce a device on the uevent netlink socket, received only,
    /// which is the kernel's and no network ([`Root::hears_the_kernel`]),
    /// and whether a person is present from logind on the system bus
    /// ([`Root::acts_on_the_manager`] says why the bus is in its reach):
    /// netlink and local sockets, in a network namespace of its own, which
    /// the kernel's announcements reach since Linux 4.18 (the coordinator,
    /// 2026-12-24 10:05). It reads the kernel's module tables
    /// ([`Root::reads_the_module_tables`]). It keeps running as the first of
    /// a PID namespace of its own, because it handles `SIGTERM` itself,
    /// read from a signalfd ([`Root::answers_its_stop`]). Of `/sys` it may
    /// write `/sys/devices` and the probe, which its unit cannot name more
    /// narrowly before the machine's controllers are known; the program
    /// confines itself further, by Landlock, to the controllers it finds,
    /// the probe and its runtime directory ([`Root::calls`]). Below a
    /// controller that grants what drivers make below a USB device as well,
    /// which Landlock cannot narrow below a directory: a SCSI device's
    /// `delete`, `rescan` and `state`, a block device's `queue/*`, an input
    /// device's `inhibited`, an LED's `brightness` and `trigger` -- more
    /// than `authorized` gives, each named in decision 0310's table of what
    /// stays writable.
    Peripherals,
    /// What opens every USB gate where the admission service could not run,
    /// `atomos-hotplug open` (decision 0310, "What opens the gates"),
    /// started by systemd once the service failed for good: it writes the
    /// same switches of root's, and `usbcore`'s default for devices to come,
    /// with no capability, no socket and no device, confined as the
    /// service is, and runs to its end.
    PeripheralsOpening,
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
                "it reads which unit asks it for the early key or the unlock key from \
                 /proc/<pid>, the process the kernel names by its pidfd",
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
            Self::NetworkManager | Self::DiskHealth | Self::PoolEvents | Self::HostKeyMaking => {
                Some(
                    "a package's daemon, which runs among the machine's processes as its \
                     package's unit runs it",
                )
            }
            Self::Storage
            | Self::PoolUpkeep
            | Self::JournalRetention
            | Self::HostKey
            | Self::Barrier
            | Self::JournalBack
            | Self::Update
            | Self::Consoles
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::Power
            | Self::Install
            | Self::VaultOpened
            | Self::DeviceVault
            | Self::DeviceVaultRecord
            | Self::Policy
            | Self::Peripherals
            | Self::PeripheralsOpening => None,
        }
    }

    /// Whether it is the case of a daemon a package ships, run as root by
    /// its package's unit and hardened by a drop-in of atomos's over it
    /// (`systemd::harden` of the unit module): never one a unit atomos
    /// writes runs as, which the unit writer refuses, and the only cases
    /// such a drop-in leaves root to.
    #[must_use]
    pub fn packaged(self) -> bool {
        matches!(
            self,
            Self::NetworkManager | Self::DiskHealth | Self::PoolEvents | Self::HostKeyMaking
        )
    }

    /// Whether it reaches the network -- a socket of a family beside the
    /// local ones and netlink: the container host, by its exception
    /// (Q-550), and NetworkManager until atomos's own network manager
    /// takes its place (M21.27). No other case of root does.
    #[must_use]
    pub fn reaches_the_network(self) -> bool {
        matches!(self, Self::ContainerHost | Self::NetworkManager)
    }

    /// Whether it may open local sockets (`AF_UNIX`) and no other: a case
    /// that answers or asks over one, argued above. Never the network.
    ///
    /// Such a case sees a `/run` of its own whatever its caller says
    /// ([`crate::ProgramManifest::own_run`]): systemd takes any process of
    /// root's that reaches `/run/systemd/private` for an administrator and
    /// starts what it asks outside every confinement, and so it does over
    /// each of its Varlink services that acts. What it is shown of the
    /// machine's `/run` is named; what a later systemd adds there is not.
    #[must_use]
    pub fn local_sockets(self) -> bool {
        match self {
            Self::Vault
            | Self::EarlyKey
            | Self::PasswordAgent
            | Self::Power
            | Self::NetworkManager
            | Self::DiskHealth
            | Self::PoolEvents
            | Self::DeviceVault
            | Self::DeviceVaultRecord
            | Self::HostKeyMaking
            | Self::Barrier
            | Self::JournalBack
            | Self::Peripherals => true,
            // The container host reaches the network by its exception, and
            // by nothing of its case (Q-550).
            Self::Storage
            | Self::PoolUpkeep
            | Self::JournalRetention
            | Self::HostKey
            | Self::Update
            | Self::Consoles
            | Self::ConsoleHolder
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::Install
            | Self::VaultOpened
            | Self::Policy
            | Self::PeripheralsOpening => false,
        }
    }

    /// Whether it asks systemd's measuring service to measure into a PCR
    /// ([`crate::PCR_EXTENSION`]), the one Varlink service of systemd's in
    /// `/run/systemd` a case is shown: the barrier before the pools, argued
    /// above. That service extends a PCR by what it is sent and nothing
    /// else -- it starts nothing, and a PCR is only ever extended, never set
    /// -- so the case asks for no more than its own measurement.
    #[must_use]
    pub fn asks_for_a_measurement(self) -> bool {
        self == Self::Barrier
    }

    /// Whether it asks journald over its Varlink service
    /// ([`crate::JOURNAL_CONTROL`]) to flush the journal to the pool, to
    /// synchronise, and to leave the pool: what has the journal written
    /// there again once its mount is back (ESC-57), argued above. That
    /// service moves where journald writes and nothing else -- it starts
    /// nothing and reads no entry out -- so the case asks for no more than
    /// where the journal is.
    #[must_use]
    pub fn asks_journald(self) -> bool {
        self == Self::JournalBack
    }

    /// Why it runs in the machine's user namespace though it may open a
    /// local socket, which every other such case runs in one of its own
    /// (decision 0327, point 4): `None` for every case but one. ZFS answers
    /// a process in the machine's user namespace alone -- in one of its own
    /// it shows no pool -- and the device vault's record is a property of
    /// its pool's root (decision 0327 as amended 2026-12-29). Its PID
    /// namespace is its own and its `/run` shows the keyring's one socket,
    /// so no other process's root, nor the manager's socket, opens to it.
    #[must_use]
    pub fn machine_users(self) -> Option<&'static str> {
        (self == Self::DeviceVaultRecord).then_some(
            "it reads and writes its pool's record of what was made, which ZFS answers in the \
             machine's user namespace alone",
        )
    }

    /// Whether it hears the kernel's announcements over netlink beside its
    /// local sockets: the power service, of a power supply's coming and
    /// going, argued above; zed, of a disk's from udev; NetworkManager, of
    /// the links' and the routes'; the USB admission service, of a device's.
    #[must_use]
    pub fn hears_the_kernel(self) -> bool {
        matches!(
            self,
            Self::Power | Self::PoolEvents | Self::NetworkManager | Self::Peripherals
        )
    }

    /// Whether it reads the kernel's module tables under
    /// `/usr/lib/modules`, which `ProtectKernelModules=` would hide: the
    /// USB admission service, which tells by them which driver's family
    /// would take an interface (decision 0310). Loading a module stays
    /// closed to it: `CAP_SYS_MODULE` is outside its bounding set, the
    /// module calls outside `@system-service`, and `/usr` read-only.
    #[must_use]
    pub fn reads_the_module_tables(self) -> bool {
        self == Self::Peripherals
    }

    /// Whether it holds no capability and no device, and sees a `/dev` of
    /// its own: what its case argues it needs root for is ownership alone
    /// -- the USB admission service and its opening (decision 0310).
    #[must_use]
    pub fn holds_nothing(self) -> bool {
        matches!(self, Self::Peripherals | Self::PeripheralsOpening)
    }

    /// The system calls beyond the baseline's set it makes: the three of
    /// Landlock, which narrow what the program may write below what its
    /// unit can name, and lift nothing (`@sandbox`'s, without `seccomp`),
    /// for the USB admission service and its opening (decision 0310); none
    /// for any other case.
    #[must_use]
    pub fn calls(self) -> &'static [&'static str] {
        if self.holds_nothing() {
            &[
                "landlock_create_ruleset",
                "landlock_add_rule",
                "landlock_restrict_self",
            ]
        } else {
            &[]
        }
    }

    /// Why its program ends at `SIGTERM`, which it handles -- the signal
    /// systemd stops a unit with, and the one a first process of a PID
    /// namespace is given only where it has a handler for it
    /// (`pid_namespaces(7)`) -- so that it may keep running in a namespace
    /// of its own, and is stopped by `SIGTERM` there rather than by
    /// `SIGKILL`: none where it does not. Said in the unit
    /// (`X-AtomosStopAnswered=`), where the build's audit reads it.
    #[must_use]
    pub fn answers_its_stop(self) -> Option<&'static str> {
        match self {
            Self::Power => Some(
                "atomos-power blocks SIGTERM and reads it from a signal descriptor of its own \
                 (signalfd(2)), which the kernel lets reach the first process of a PID \
                 namespace, and ends at it with status 0",
            ),
            // A stop while it writes ends it as a power cut would: what was
            // written stands and no mark of an installation is left, and
            // its next start reads each disk again (roadmap M8.50).
            Self::Install => Some(
                "atomos-setup blocks SIGTERM and reads it from a signal descriptor of its own \
                 (signalfd(2)), which the kernel lets reach the first process of a PID \
                 namespace, and ends at it at once with status 1, saying how far it came",
            ),
            Self::Peripherals => Some(
                "atomos-hotplug blocks SIGTERM and reads it from a signal descriptor of its own \
                 (signalfd(2)), which the kernel lets reach the first process of a PID \
                 namespace, and ends at it with status 0",
            ),
            Self::Storage
            | Self::PoolUpkeep
            | Self::JournalRetention
            | Self::HostKey
            | Self::Vault
            | Self::VaultOpened
            | Self::EarlyKey
            | Self::PasswordAgent
            | Self::Update
            | Self::Consoles
            | Self::ConsoleHolder
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::NetworkManager
            | Self::DiskHealth
            | Self::PoolEvents
            | Self::HostKeyMaking
            | Self::DeviceVault
            | Self::DeviceVaultRecord
            | Self::Barrier
            | Self::JournalBack
            | Self::Policy
            | Self::PeripheralsOpening => None,
        }
    }

    /// Why it reaches systemd's manager over the system bus, where systemd
    /// takes a process of root's for an administrator whatever its
    /// capabilities: said in its unit as `X-AtomosManagerByBus=`
    /// (`atomos_config::accounts::MANAGER_BY_BUS`), which the claim
    /// `hardening:manager_out_of_reach` reads, and the bus's directory
    /// shown to it ([`crate::BUS_DIRECTORY`]). `None` for a case shown no
    /// bus, and for a package's daemon ([`Root::packaged`]), whose unit
    /// atomos does not write.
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
            // It asks logind alone, never the manager; but root with the
            // bus in reach is an administrator whatever it asks, which is
            // why no shipped image starts it until presence is relayed by a
            // process that is not root (decision 0310, "The unit"; roadmap
            // M4.176).
            Self::Peripherals => Some(
                "it hears logind say whether a person is present, over the system bus, until a \
                 process that is not root relays that to it (M4.176); it asks the manager \
                 nothing",
            ),
            Self::EarlyKey
            | Self::PasswordAgent
            | Self::Storage
            | Self::PoolUpkeep
            | Self::JournalRetention
            | Self::HostKey
            | Self::Barrier
            | Self::JournalBack
            | Self::Update
            | Self::Consoles
            | Self::ConsoleHolder
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::Install
            | Self::VaultOpened
            | Self::NetworkManager
            | Self::DiskHealth
            | Self::PoolEvents
            | Self::HostKeyMaking
            | Self::DeviceVault
            | Self::DeviceVaultRecord
            | Self::Policy
            | Self::PeripheralsOpening => None,
        }
    }

    /// Why, in the unit, for whoever reads it there.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "a table: one sentence for each case of root, each its own arm"
    )]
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
            Self::DeviceVault => {
                "asks the keyring whether this machine's device vault is kept, over its socket \
                 in a directory root's alone"
            }
            Self::DeviceVaultRecord => {
                "reads and writes the device vault's entry in its pool's record, which ZFS \
                 answers to root alone, and tells the keyring over its socket in a directory \
                 root's alone"
            }
            Self::EarlyKey => {
                "opens the vault's unlock key, and derives from it the early key of the first \
                 pool's encrypted datasets where it has any, both root's, before the local \
                 filesystems are mounted"
            }
            Self::PasswordAgent => {
                "answers a question for a passphrase of a unit of root's, on the socket the \
                 question names"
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
            Self::PoolUpkeep => {
                "scrubs, trims, checks and reserves room on a pool through /dev/zfs, which atomos \
                 keeps root's alone: an account the device opened to could use a delegation \
                 planted on a dataset without its key"
            }
            Self::JournalRetention => {
                "removes the journal's files once the security evidence's period has passed, from journald's \
                 directories, which are root's: never a user's of the moment, whose uid the next \
                 service is given"
            }
            Self::JournalBack => {
                "asks journald over its Varlink socket, which answers root alone and is root's \
                 alone, to write the journal to the pool again, and to leave it before its mount \
                 goes"
            }
            Self::Barrier => {
                "asks systemd's measuring service to measure a phase word into PCR 11, which \
                 answers root alone, over a socket that is root's alone"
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
            Self::NetworkManager => {
                "is NetworkManager, which configures every network the machine is on and starts \
                 its helpers as other users, until atomos's own network manager takes its place \
                 (M21.27)"
            }
            Self::DiskHealth => {
                "is smartd, which passes commands through to the disks' devices, root's, until \
                 an account of its own is measured to do the same"
            }
            Self::PoolEvents => {
                "is zed, which reads the pools' events from /dev/zfs, root's, until an account \
                 of its own is measured to do the same"
            }
            Self::HostKeyMaking => {
                "makes the machine's SSH host key in /etc/ssh, which is root's, as sshd, which \
                 reads it, is"
            }
            Self::Policy => {
                "loads the enforced services' AppArmor profiles into the kernel's policy, \
                 root's alone to write with CAP_MAC_ADMIN, before the services start under them"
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
    /// program a seat session runs as its account -- a kiosk's --, which is
    /// that account's work, counted and bounded with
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
    /// parts, the session manager, the sound stack -- held as the person's
    /// work with the rest of it (D-20261223-0720-3, D-20261223-0822).
    Session(u32),
}
