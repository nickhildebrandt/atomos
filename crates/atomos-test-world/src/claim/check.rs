// SPDX-License-Identifier: Apache-2.0

//! What a claim asks: how much it proves, and the kind of check with what
//! the kind needs, as the build derives it and the daemon answers it.

use std::num::NonZeroU16;

use atomos_ip_address::Prefix;
use atomos_port::Port;

use super::wires::Declared;
use crate::answer::Takes;

/// How much a check proves (§7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The mechanism works. Never proof on its own.
    One,
    /// The operating system adopted the setting.
    Two,
    /// The setting is effective: the service behaves that way.
    Three,
    /// The whole stack does what it should, in the running VM.
    Four,
}

impl Level {
    /// Its digit, as a claim's line writes it.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::One => "1",
            Self::Two => "2",
            Self::Three => "3",
            Self::Four => "4",
        }
    }

    /// The level `digit` writes, where it writes one.
    #[must_use]
    pub fn read(digit: &str) -> Option<Self> {
        Some(match digit {
            "1" => Self::One,
            "2" => Self::Two,
            "3" => Self::Three,
            "4" => Self::Four,
            _ => return None,
        })
    }
}

/// What to verify against the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// The file exists and its trimmed contents equal this value.
    FileEquals {
        /// Absolute path inside the image.
        path: String,
        /// The exact expected contents, trimmed of surrounding whitespace.
        content: String,
    },
    /// The memory the kernel estimates it can give without swapping
    /// (`MemAvailable`) is at least, or -- not `at_least` -- less than,
    /// this many bytes: an operator's `memory` test, compared and answered
    /// with the bytes found.
    MemoryAvailable {
        /// The bytes.
        bytes: u64,
        /// Whether it holds at the bytes or more, else below them.
        at_least: bool,
    },
    /// The space free to an unprivileged writer on the file system `path`
    /// is on is at least, or -- not `at_least` -- less than, this many
    /// bytes: an operator's `disk` test, compared and answered with the
    /// bytes found.
    SpaceAvailable {
        /// A path on the file system, inside the image.
        path: String,
        /// The bytes.
        bytes: u64,
        /// Whether it holds at the bytes or more, else below them.
        at_least: bool,
    },
    /// OpenZFS's ARC took the most `atomos-pools arc` derived for it: the
    /// adaptive cache's `c_max` in `/proc/spl/kstat/zfs/arcstats` is
    /// `share` per cent of `MemTotal` in whole bytes, and its `c_min` the
    /// least OpenZFS 2.4.5 derives beside that most (decision 0054). Read
    /// from the cache's own statistics, never from the module's parameter,
    /// which still shows a number OpenZFS ignored -- one below its floor of
    /// 64 MiB or not below all the memory (`arc.c`, `arc_init`).
    ArcLimits {
        /// The file cache's share of the memory, in per cent.
        share: u8,
    },
    /// What `of` takes, as a share of the memory the kernel says the machine
    /// has (`MemTotal` in `/proc/meminfo`) in whole percent rounded down,
    /// is at least `least` and at most `most`: compared by the daemon with
    /// both values, never by a script's arithmetic over a program's words
    /// (archreview-r26 R26-6: `awk` leaves the image with Debian).
    MemoryShare {
        /// What is measured.
        of: Shared,
        /// The least share it may be, in percent.
        least: u8,
        /// The most it may be, in percent.
        most: u8,
    },
    /// Every capability set of `unit`'s main process -- inheritable,
    /// permitted, effective, bounding and ambient, as the kernel keeps them
    /// in `/proc/<pid>/status` -- is `held`, a bit for each capability
    /// (capabilities(7)); and the unit runs a process. Read by the daemon,
    /// not by a script's `awk` (archreview-r26 R26-6).
    UnitCapabilities {
        /// The unit, by its name.
        unit: String,
        /// The capabilities each set is to be, bit `n` for capability `n`.
        held: u64,
    },
    /// The machine's name -- the kernel's host name -- resolves on the
    /// machine itself to `<name>.<domain>` as its canonical name, compared
    /// whole: what `hostname -f` asks, getaddrinfo(3) with `AI_CANONNAME`,
    /// asked by the daemon through `getent ahosts` (archreview-r26 R26-6:
    /// `hostname` is no program of the image).
    FullyNamed {
        /// The name the machine is to have.
        name: MachineName,
        /// The domain it is under.
        domain: String,
    },
    /// sshd's own reading of its configuration, `sshd -T`, has for each
    /// keyword `read` names exactly the values given with it, in order: a
    /// keyword given once is read once. Asked by the daemon, not by a
    /// script's `awk` (archreview-r26 R26-6).
    SshdReads {
        /// Each keyword, as `sshd -T` prints it in lower case, and a value.
        read: Vec<(String, String)>,
    },
    /// The time service, asked by the daemon over its interface (decision
    /// 0207), lists the source `name`, whole, answering: agreeing,
    /// outvoted or unsynchronised, not unreached. Asked by the interface's
    /// one client, not by a script's `awk` (archreview-r26 R26-6).
    TimeSourceAnswers {
        /// The source, by the name the service asks it by.
        name: String,
    },
    /// A network the machine only joined is served by no Kea of the
    /// machine's: the kernel has `interface`, some network's Kea holds a
    /// packet socket, and none holds one on `interface` -- read from the
    /// kernel's account of each Kea's sockets (`/proc/net/packet`), not by
    /// `ip`, `ss` and `awk` (archreview-r26 R26-6).
    KeaServesNot {
        /// The joined network's interface.
        interface: String,
    },
    /// The kernel setting `name` holds `value` -- or, not `held`, holds
    /// another -- as the test daemon reads it under `/proc/sys` itself, no
    /// program asked.
    ///
    /// `name` is spelled as `sysctl.d(5)` spells it: its parts separated by
    /// `.`, a dot within a part -- a VLAN's interface, `eth0.10` -- written
    /// `/`; or, its first separator a `/`, the path under `/proc/sys`
    /// itself, where a dot is a dot (`net/ipv4/conf/eth0.10/rp_filter`). A
    /// `*` within a part stands for any run of characters there, so that one
    /// claim holds every interface to a setting
    /// (`net.ipv4.conf.*.accept_redirects`); a name that matches no setting
    /// fails the claim, never holds it. A value is compared word by word,
    /// as the kernel prints a setting of several (`32768\t60999`).
    KernelSetting {
        /// The setting, or every setting a `*` matches.
        name: String,
        /// The value.
        value: String,
        /// Whether every setting matched holds the value, else another.
        held: bool,
    },
    /// The file exists and contains this substring.
    FileContains {
        /// Absolute path inside the image.
        path: String,
        /// The substring that must appear.
        needle: String,
    },
    /// The path is there, and of this kind.
    ///
    /// Asked of the filesystem rather than of a command: `test -e` prints
    /// nothing whether the path is there or not, and a claim judged by what a
    /// command prints could not have failed.
    PathIs {
        /// Absolute path inside the image.
        path: String,
        /// What it has to be.
        kind: PathKind,
    },
    /// The path is a symlink whose target ends with this suffix.
    SymlinkTargetEndsWith {
        /// Absolute path inside the image.
        path: String,
        /// The suffix the target must end with.
        suffix: String,
    },
    /// Running this command yields output containing this substring,
    /// whatever its exit status: `systemctl is-enabled` answers `disabled`
    /// and exits 1, and that answer is the one asked for. So the needle has
    /// to be the whole answer -- `ActiveState=active`, not `active`, which
    /// "inactive" holds too.
    CommandOutputContains {
        /// Argument vector, without a shell.
        argv: Argv,
        /// The substring the output must contain.
        needle: String,
    },
    /// Running this command works, and its output does **not** contain this
    /// substring. The negative half of a claim is a check like any other --
    /// and one only a command that worked can answer: a failed command
    /// prints its error, and an error that lacks the needle says nothing.
    CommandOutputExcludes {
        /// Argument vector, without a shell.
        argv: Argv,
        /// The substring the output must not contain.
        needle: String,
    },
    /// Running this command exits with status 0.
    ///
    /// For the claims whose answer is yes or no -- a line that is exactly
    /// there, an element that is not in a set -- which a substring of the
    /// output answers only approximately: `allowusers bob` is in
    /// `allowusers bobby`.
    CommandSucceeds {
        /// Argument vector, without a shell.
        argv: Argv,
    },
    /// An attack (decision 0152): running this command, which freezes,
    /// kills or starves the workload -- or a part of the machine standing
    /// above its base -- to prove the rest keeps serving, exits with status
    /// 0. A kind of test of its own, asked only in the attack round, after
    /// every other claim of a start that asks for it, each attack once the
    /// machine is back as it was before the last.
    Attack {
        /// What it takes besides: on a member of a site's cluster, this
        /// server's voter, as k3s is the workload's (decision 0148).
        takes: Takes,
        /// Argument vector, without a shell.
        argv: Argv,
    },
    /// Running this command exits with status 0, and the report it wrote of
    /// a person's suite -- JUnit's XML, CTRF or TAP, by what the file is --
    /// is read and holds no failed case: each case said as a result of its
    /// own, `<id>/<case>` (decision 0277 §5). The test daemon removes a
    /// report left at the place before it runs the command, so that what it
    /// reads is this run's.
    CommandReports {
        /// Argument vector, without a shell.
        argv: Argv,
        /// The report's absolute path on the machine.
        report: String,
    },
    /// Running this command fails, and what it complained of -- its standard
    /// error, never its output -- contains this substring.
    ///
    /// For the claims whose answer is a refusal, which a command says where
    /// it says an error: the system bus refusing a caller, as `busctl` says
    /// it (`Access denied`). A command that worked was refused nothing, and
    /// one that failed for another reason -- a program missing, a service
    /// gone -- says something else, so the needle is the refusal's own
    /// words.
    CommandRefused {
        /// Argument vector, without a shell.
        argv: Argv,
        /// The substring its complaint must contain.
        needle: String,
    },
    /// `AppArmor` refused nothing in this boot, as the kernel's own audit
    /// records in the journal say -- none forged by a process counted, none
    /// a breaker declared counted while it was broken -- and the kernel lost
    /// none of its records (roadmap M4.97): the test daemon's own reading,
    /// never a script's.
    NothingDenied,
    /// A port answers when approached from this network.
    ///
    /// Checked from outside the guest, on the simulated network, because
    /// asking the host whether it is listening is not the same question.
    PortReachableFrom {
        /// The logical network to approach from.
        network: String,
        /// The network whose address of this machine is approached. Not
        /// always the one approached from: a resolver serving one network and
        /// closed to another is the same port on two addresses, and a claim
        /// that did not say which would contradict its sibling.
        on: String,
        /// The port, with its protocol: a resolver and a clock answer on UDP,
        /// and a TCP connection to either says nothing about them.
        port: Port,
    },
    /// A port does **not** answer when approached from this network.
    ///
    /// Every service produces one of these for every network it was *not*
    /// declared reachable from. These are the checks that catch an opening
    /// nobody asked for, and there are more of them than positive ones.
    PortNotReachableFrom {
        /// The logical network to approach from.
        network: String,
        /// The network whose address of this machine is approached.
        on: String,
        /// The port, with its protocol.
        port: Port,
    },
    /// The file exists with exactly these permission bits.
    FileMode {
        /// Absolute path inside the image.
        path: String,
        /// Permission bits, normalised from whatever notation was written.
        bits: u32,
    },
    /// The path's access control list holds this entry, as `getfacl` writes
    /// it: `group:adm:r-x`.
    FileAcl {
        /// Absolute path inside the image.
        path: String,
        /// The entry.
        entry: String,
    },
    /// The file's permission bits are the ones its source gives it: `0755`
    /// where the source's owner may execute it, `0644` otherwise.
    ///
    /// Derived when no mode was declared, because which of the two it is
    /// depends on the source, which the derivation does not read (§13). Like
    /// [`Check::FileMatchesSource`] it needs the build tree, and reports as
    /// not run without it rather than as passed.
    FileModeFromSource {
        /// Absolute path inside the image.
        path: String,
        /// Source path, as written in the configuration.
        source: String,
    },
    /// The file exists and is owned by this user.
    FileOwner {
        /// Absolute path inside the image.
        path: String,
        /// Owning user name.
        owner: String,
    },
    /// The file exists and belongs to this group.
    FileGroup {
        /// Absolute path inside the image.
        path: String,
        /// Owning group name.
        group: String,
    },
    /// No password opens the account: its entry in `/etc/shadow` holds a
    /// password field that begins with `!` or `*`, which no hash `crypt(3)`
    /// writes -- what `passwd -S` called locked, read from the file by the
    /// test daemon itself, since no image carries `passwd` (decision 0325).
    /// An empty field, which lets a login with no password in, a hash and
    /// an account the file has no entry for fail it.
    PasswordLocked {
        /// The account's name.
        account: String,
    },
    /// A directory's contents match the tree it was declared to be copied
    /// from, with the dot-file answer that was given.
    ///
    /// One claim for a whole tree rather than one per file, because the
    /// derivation cannot read a tree without making the expectation set depend
    /// on the machine that derived it (§13). Like [`Check::FileMatchesSource`]
    /// it needs the build tree, and reports as not run without it.
    TreeMatchesSource {
        /// Absolute path inside the image.
        path: String,
        /// Source path, as written in the configuration.
        source: String,
        /// Whether names beginning with a dot were copied.
        dot_files: bool,
    },
    /// The file's contents match the source it was declared to be copied from.
    ///
    /// This is the only check that needs something outside the image: the
    /// build tree the configuration came with. Running `atomos test` against
    /// an image on a machine that does not have that tree reports it as not
    /// run, in the same sense as a skipped pipeline stage — never as passed.
    FileMatchesSource {
        /// Absolute path inside the image.
        path: String,
        /// Source path, as written in the configuration.
        source: String,
    },
    /// A time request sent to this address gets the clock's answer to it.
    ///
    /// Answered, not synchronised: a clock that has nobody to ask yet still
    /// answers, saying it is not synchronised, and whether it is is a question
    /// about the networks it asks rather than about this machine (Q-091).
    ClockAnswers {
        /// The address, as this machine has it on the network it serves.
        address: String,
    },
    /// This machine's clock, asked from `network` over NTS (RFC 8915) as a
    /// client there asks, is served authenticated and true.
    ///
    /// A key exchange on `port` of this machine's address on `network`,
    /// naming `name`, under a certificate the instance's root vouches for, as
    /// [`Check::Certified`] asks; then a time request with one of its
    /// cookies. It holds where the answer is authenticated -- the request's
    /// unique identifier back, its authenticator opened under the
    /// server-to-client key -- its leap indicator not the alarm (3), its
    /// stratum 1 to 15 (RFC 5905: 1 is a server synchronised to a reference
    /// clock, as a virtual machine on its hypervisor's), its root distance
    /// -- half its root delay and its root dispersion -- within `MAXDIST`,
    /// 1 s (RFC 5905 section 7.2), and its time within that root distance,
    /// and the measurement's own bound, of the prober's true clock. A server
    /// whose clock keeps no time answers with the alarm and fails it.
    NtsServed {
        /// The network it is asked from, at this machine's address there.
        network: String,
        /// The name the key exchange is to be served a certificate for.
        name: String,
        /// The port its keys are agreed on, never 0.
        port: NonZeroU16,
    },
    /// Traffic sent from one network reaches the other, through this host.
    ///
    /// Exercised from the simulated networks rather than by reading the
    /// ruleset: a chain that looks right and a packet that arrives are
    /// different claims, and only the second one matters.
    RoutesFrom {
        /// The source network.
        from: String,
        /// The destination network.
        to: String,
    },
    /// A port of a host on one network answers from the other, through this
    /// host: what a route narrowed to ports lets through.
    ///
    /// Not [`Check::PortReachableFrom`] on the destination network's name,
    /// which approaches this machine's own address there and asks its input
    /// chain: what a route allows is forwarded to somebody else.
    ForwardsPort {
        /// The source network.
        from: String,
        /// The network the answering host is on.
        to: String,
        /// The port.
        port: Port,
    },
    /// This machine's address on a network answers an echo sent from it --
    /// or, where not `answered`, does not (Q-255).
    ///
    /// Asked as a client there asks it, by the prober: what the kernel would
    /// answer and what the ruleset lets reach it are two questions, and only
    /// the second is this one.
    EchoAnswered {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// Whether it is to be answered.
        answered: bool,
    },
    /// An echo sent from one network to a host on the other is answered,
    /// through this host -- or, where not `answered`, is not.
    ///
    /// Asked as a host on the network pings, because what crosses for a
    /// connection and what crosses for an echo are two rules, and a route
    /// that carries one need not carry the other.
    Echoed {
        /// The network the echo is sent from.
        from: String,
        /// The network the answering host is on.
        to: String,
        /// Whether it is to be answered.
        answered: bool,
    },
    /// Under a flood of SYNs from forged sources at this TCP port of this
    /// machine's address on a network the internet reaches into, the SYN
    /// proxy answers them -- its SYN-ACK offers the one byte of window the
    /// firewall writes (atomos-config's `filtering::PROXIED_WINDOW`), where a
    /// listening socket's offers its receive window, and the window scale
    /// `scale` -- and keeps no client of the prober's own out.
    Synproxied {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// The port.
        port: Port,
        /// The window scale the proxy announces.
        scale: WindowScale,
    },
    /// A SYN under no flood, at this TCP port of this machine's address on a
    /// network the internet reaches into, is answered by the listening
    /// socket itself -- its SYN-ACK offers a window -- with the window scale
    /// `scale`: the one the SYN proxy announces in its stead under a flood,
    /// and does not rewrite.
    WindowScaled {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// The port.
        port: Port,
        /// The window scale the listener is to announce.
        scale: WindowScale,
    },
    /// A SYN sent from a network, to this machine's address there at the
    /// port, whose source is the prober's address on another network of the
    /// machine's, is dropped as it arrives: no answer reaches that other
    /// network -- where an honest SYN there is answered.
    Unspoofed {
        /// The network it is sent from.
        network: String,
        /// The network whose address it is forged as.
        forged: String,
        /// A TCP port this machine answers on `network`.
        port: Port,
    },
    /// A handshake from a bogon, 192.0.2.66, to this machine's address on a
    /// network the internet reaches into, which the internet routes to, is
    /// refused -- where one from the prober's own address is answered.
    BogonRefused {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// A TCP port this machine answers there.
        port: Port,
    },
    /// The kernel, running the image's own XDP ingress program on frames
    /// the daemon makes (decision 0086), gives each the verdict the program
    /// is for: drops a martian source and TCP flags no stack sends, as the
    /// ruleset's early chain does; holds a client's DHCP messages to their
    /// budget per source and a flood of newcomers to theirs per port; lets
    /// a frame with a VLAN tag and an ordinary one through; lets an owner
    /// whose address a flood borrowed through again within one of its
    /// budget's intervals and a second time within two -- and says what a
    /// frame costs it and when each owner was let through.
    IngressVerdicts,
    /// The XDP program the kernel runs on the port of `interface` -- the
    /// interface itself, or the one a VLAN's is on -- is the image's ingress
    /// program: its tag is the tag the kernel gives the image's object.
    IngressAttached {
        /// The interface, a network's.
        interface: String,
    },
    /// The live XDP ingress program judges a frame tagged with `vlan` that
    /// arrives on each interface the frames of `interface`'s network are
    /// judged on -- its port, or each card of the bond it is on -- as the
    /// network's, numbered `number`: a DHCP discovery from a made-up source
    /// leaves a newcomer's record under that number (decision 0086).
    IngressJudged {
        /// The interface, a network's that arrives tagged.
        interface: String,
        /// The network's number, as its attachment carries it.
        number: u32,
        /// The VLAN it arrives tagged with.
        vlan: u16,
    },
    /// The Kea of `interface`'s network serves it as the ingress program
    /// protects it (decision 0086): where the kernel has it, the Kea of the
    /// network runs, started after the network's unit attached the
    /// program, holds a packet socket on it, and the network's statement
    /// names the port the program judges it on; where the kernel has it
    /// not, its Kea does not run, and the boot's assessment said the
    /// interface missing as a fault of the hardware, critically.
    IngressServed {
        /// The interface, a network's that Kea serves.
        interface: String,
    },
    /// Every network's Kea holds packet sockets on its own network's
    /// interface alone; then the state in which Kea 2.6.3 took another
    /// network's interface is made (keavlan): the VLAN `interface` taken
    /// down, the Kea of `beside` started with its DHCP port held by the
    /// daemon, so that it cannot open it and keeps trying, the VLAN brought
    /// up once that Kea has tried -- an interface made after it started --,
    /// and the Kea of `interface` stopped for longer than a Kea waits
    /// between tries. Meanwhile no Kea holds a socket on `interface`. Then
    /// both are put back, whether it held or not: the port let go, the Kea
    /// of `beside` started again, the Kea of `interface` started again;
    /// each holds its socket on its own interface alone, and every other
    /// network's ran on undisturbed.
    DhcpRestarted {
        /// The interface, a VLAN's that Kea serves beside another network.
        interface: String,
        /// The script, run by `sh -c` as root, that takes the VLAN down.
        taking_down: String,
        /// The script that brings it up again: another interface.
        bringing_up: String,
        /// The script that stops its Kea.
        stopping: String,
        /// The script that starts it again.
        starting: String,
        /// The other network, whose Kea is kept trying its sockets.
        beside: Beside,
    },
    /// The card `interface` is on taken off its bus and found again, as a
    /// card plugged in while the machine runs: while it is gone, the Kea of
    /// each of `networks` -- those that arrive on the card -- stops, and
    /// every other network's runs on undisturbed; once it is back, the
    /// program runs on its new port, and each of those networks' Kea,
    /// started again after its network's unit attached the program, holds a
    /// packet socket on its interface (decision 0086).
    IngressLatePort {
        /// The interface, a network's that Kea serves on a card of its own.
        interface: String,
        /// Every network Kea serves that arrives on the card, `interface`'s
        /// own among them.
        networks: Vec<String>,
    },
    /// The VLAN `interface` taken down and made again by NetworkManager, its
    /// port staying: another interface, at another index. The network's
    /// unit starts again once it is there, and the network's Kea, started
    /// again after it, holds a packet socket on the new interface, which
    /// the program still judges on its port (decision 0086).
    IngressVlanRemade {
        /// The interface, a VLAN's that Kea serves.
        interface: String,
        /// The script, run by `sh -c` as root, that has NetworkManager take
        /// it down and make it again.
        remaking: String,
    },
    /// Once the machine has settled, no process of atomos's units but the
    /// daemon's own holds `CAP_BPF`, and the units that load and attach the
    /// ingress program have no process left (decision 0086).
    IngressPrivilegeUnheld,
    /// The interface `interface` is there with its link `layer` says --
    /// its carrier up, or a PPP session's -- and holds the addresses
    /// `address` says: as the kernel's route netlink tells the daemon
    /// (rtnetlink(7), decision 0312), asked of the kernel and not of a
    /// program that prints it (archreview-r27 R27-4: iproute2 leaves the
    /// image with Debian).
    LinkHeld {
        /// The interface, by its name.
        interface: String,
        /// What its link is to be.
        layer: LinkLayer,
        /// What it is to be addressed with.
        address: Addressed,
    },
    /// The route the kernel takes to `destination` -- asked of it as one
    /// packet's (`RTM_GETROUTE`), not read from its tables -- leaves by
    /// `interface`, through `gateway` where one is named: a second default
    /// route of a worse metric is not the way the kernel takes.
    RouteTaken {
        /// The address the route is asked to, one that is nobody's, so that
        /// asking sends nothing.
        destination: String,
        /// The interface the route is to leave by.
        interface: String,
        /// The router it is to leave through, where one is named.
        gateway: Option<String>,
    },
    /// The reader of the machine's hardware, `unit`, started again -- a
    /// oneshot, which ends before it is asked -- ends well, and its record
    /// at `record` is what the same reader reads of the machine outside the
    /// unit's confinement, line for line (decision 0099): the confinement
    /// hides nothing the reader needs, whatever version of the machine's is
    /// proven or not, and the unit holds the machine to the floor its image
    /// carries (decision 0099 as amended 2026-12-26).
    HardwareSeen {
        /// The reader's unit.
        unit: String,
        /// Where it records what it read.
        record: String,
    },
    /// The memory the service `unit` has taken at its most since it
    /// started -- its control group's `memory.peak`, every process of it
    /// counted, or its `subgroup`'s where it delegates its group and its own
    /// processes run there -- is no more than `most` bytes: what the image's
    /// hardware requirements say it needs at the least (Q-505), answered
    /// with the peak, measured (decision 0148).
    MemoryPeak {
        /// The service, as systemd names its unit.
        unit: String,
        /// The subgroup of its group its own processes run in
        /// (`DelegateSubgroup=`), whose peak is asked: the groups it makes
        /// beside it for others -- a container host's pods -- not counted;
        /// none for the whole group.
        subgroup: Option<String>,
        /// The most bytes it may have taken.
        most: u64,
    },
    /// A flood of DHCP discoveries for made-up hardware addresses, sent on
    /// `network` as `flood` says, is answered within the newcomers' budgets,
    /// while a client asking at the same time gets its lease.
    DhcpFloodWithstood {
        /// The network the flood is sent on, which Kea serves.
        network: String,
        /// How its frames are sent.
        flood: Flood,
    },
    /// What a device on `announcer` announces of itself by `protocol`
    /// reaches the clients of `listener` through the machine's reflector
    /// (roadmap M5.68) only where they may reach what it announces: `seen`,
    /// announced there, is passed into `listener`, re-sent from the
    /// machine's address on it -- by multicast DNS with its service's SRV,
    /// TXT and the target's A record, by SSDP its announcement and its
    /// answer to a search asked from `listener` -- and `unseen`, announced
    /// beside it, is not; by SSDP an Internet Gateway Device announced at
    /// `seen`'s port is never passed either.
    ///
    /// Asked as devices on the two networks meet: what the reflector's
    /// table allows says only what it should pass.
    Reflected {
        /// The discovery protocol announced by.
        protocol: Discovery,
        /// The network the announcements are made on.
        announcer: String,
        /// The network whose clients listen, and search.
        listener: String,
        /// What is announced and is to be passed, if anything is.
        seen: Option<Announced>,
        /// What is announced and is not to be passed, if anything is.
        unseen: Option<Announced>,
    },
    /// A flood of multicast DNS announcements of `announced` from one
    /// device on `announcer` is passed into `listener` no more often than
    /// the reflector's budget for one sender lets through (roadmap M5.68),
    /// and at least once, while another device's announcement of it during
    /// the flood is still passed.
    ReflectedUnderFlood {
        /// The network the flood is sent on.
        announcer: String,
        /// The network the reflections are heard on.
        listener: String,
        /// What both devices announce, which the listener may reach.
        announced: Announced,
    },
    /// A handshake from afar -- an address of the internet's beyond the
    /// network, which the prober holds there for the while -- to this
    /// machine's address on one of its several ways out, is answered by
    /// that way out, whichever is first (Q-272): the reverse-path check asks
    /// that one's table, and the answer leaves by it.
    AnsweredAfar {
        /// The way out asked from, and the one whose address is asked.
        network: String,
        /// A TCP port this machine answers there.
        port: Port,
    },
    /// A name, asked from a network of this machine's resolver at its
    /// address on another or the same, is answered with an address -- or is
    /// not ([`NameFrom`]).
    ///
    /// Asked as a client on the network asks, of the world the prober
    /// serves: what a name comes to is what the resolver passes on, which
    /// its configuration only says it should.
    Resolves(NameFrom),
    /// A page, asked from a network as a browser there asks it, of this
    /// machine's address on another or the same, is answered with a status
    /// -- holding a text, where it says -- or is answered otherwise
    /// ([`PageFrom`]).
    ///
    /// Asked as a browser asks: what a page says is what the server sends,
    /// which nothing in its configuration does.
    Page(PageFrom),
    /// A site, asked from a network on its port as a client asks, is served
    /// with a certificate for its name that the world's root or the
    /// instance's trusts -- or with one neither does ([`CertFrom`]).
    ///
    /// Asked as a client meets the site: what a certificate is trusted by is
    /// the client's roots, which the machine does not hold.
    Certified(CertFrom),
    /// The unit logged a line, since the machine started, that is what
    /// [`LoggedBy`] says -- or, where not `logged`, none.
    ///
    /// Asked of the journal on the machine, as `journalctl` reads it: a line
    /// a unit wrote is in the journal once journald read it, which the
    /// machine settled has.
    Logged(LoggedBy),
    /// A test's steps (decision 0277 §3, roadmap M3.152), each by its
    /// role ([`crate::steps::Role`]): each a claim of its own,
    /// `<id>/<number>`, done and asked by
    /// `atomos test` one after the other in a world of the test's own, and
    /// never in a round of the daemon's -- the claim held where every step
    /// did.
    ///
    /// Asked by the run, which alone can start the machine's world again
    /// and do what a step does to it: the daemons say it is asked
    /// elsewhere.
    Steps(Vec<crate::steps::Role>),
    /// An act among a test's steps ([`Action`]), done by `atomos test` in
    /// the test's world -- done, and the machine settled again after it,
    /// where it holds.
    ///
    /// Done by the run, as a person would do it to the machine: the daemons
    /// say it is asked elsewhere.
    Act(Action),
    /// This machine's clock, at its address on `on`, answers a time request
    /// sent from `network` -- or, where not `answered`, does not.
    ///
    /// Asked as a client on the network asks, with a request of its own:
    /// a port that is open says nothing of what answers on it.
    Clocked {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// Whether it is to answer.
        answered: bool,
    },
    /// This class's device and another of its class on `network`, booted
    /// beside it, are answered there by the network's router as two: each
    /// address by a name, and not the same name (round 15, a class as a
    /// sample of two).
    ///
    /// Asked from the network, of both devices' addresses, as the router
    /// answers them: a name is one lease's, the first to ask for it while
    /// that lease lasts, and a second device of the same name is answered
    /// by none -- in whichever order they asked.
    Apart {
        /// The network the two are on.
        network: String,
    },
    /// What the atomos Network Manager's model holds of the link `link`'s
    /// neighbours (REQ-NET-809): whether a neighbour that describes itself
    /// as the prober on `network` -- the test world's LLDP agent on that
    /// network's wire (docs/boot/testd.md) -- is among them, as the model's
    /// `Subscribe` answers root. Told: the link's engine heard it on its
    /// card, and the reconciler took what the engine told; not told: what
    /// another card hears never reaches this link.
    NeighbourTold {
        /// The link whose neighbours are asked.
        link: String,
        /// The network whose prober the neighbour describes itself as.
        network: String,
        /// Whether it is to be among them.
        told: bool,
    },
    /// A client on `network` asking DHCP for the name `name` -- its first
    /// label, which the network qualifies -- is not given it: the
    /// network's resolver answers `name` with none of that client's
    /// addresses, whether `name` is the one the network qualifies the label
    /// to or another, such as a public name under the instance's domain.
    /// Where it has a `holder`, that client asked for it first, and keeps
    /// it while its lease lasts.
    ///
    /// Asked as a client asks, from hardware addresses of the prober's own
    /// (the configuration's `ASKING`), each lease given back after: what a
    /// client is named is what the router does, and nothing its files say.
    NameRefused {
        /// The network the client is on.
        network: String,
        /// The whole name asked of the resolver, whose first label the
        /// client asks DHCP for.
        name: String,
        /// The hardware address of the client that is not given it.
        asking: String,
        /// The hardware address of the client that holds it first, where
        /// another does.
        holder: Option<String>,
    },
    /// The resolver reloaded -- `systemctl reload` of its unit, as an
    /// operator reloads it -- still answers `name` once systemd's queue
    /// holds no job of the service that names the leases: the reload
    /// propagated to that service, which told the resolver every name
    /// again. `name` is a lease's: a client on `network`, of the prober's
    /// own hardware address `asking` (the configuration's `ASKING`), asks DHCP for its first
    /// label and keeps the lease, and holds once the router's resolver
    /// answers `name` with its address; then `atomos test` tells the
    /// machine `reloaded <name>`, which reloads the resolver and asks it
    /// again (decision 0076).
    ///
    /// Asked of both machines in turn: a lease is a client's, which only
    /// the prober is; a reload is the machine's.
    NamesReloaded {
        /// The network the client is on.
        network: String,
        /// The whole name, whose first label the client asks DHCP for.
        name: String,
        /// The hardware address of the client that keeps it.
        asking: String,
    },
    /// A client on `network` is handed an address there by this machine,
    /// within `within` -- `any`, or a run of addresses `first-last` -- or,
    /// where not `answered`, is handed none within it.
    ///
    /// Asked as a client asks, for an address of its own: what a client is
    /// handed is what the server does, and nothing its configuration says.
    Leased {
        /// The network the client is on.
        network: String,
        /// Where the address is to be.
        within: String,
        /// Whether it is to be handed one.
        answered: bool,
    },
    /// The ports that answer at this machine's address on `on`, asked from
    /// `network` -- every TCP port, the UDP ones a scanner can tell, and
    /// DHCP's, asked as a client asks where `network` is `on` -- are `ports`
    /// and no others; or, where not `answered`, none of them.
    ///
    /// Asked as the internet asks, by scanning: what answers is what a
    /// stranger finds, whatever the ruleset was meant to say.
    Exposed {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// The ports.
        ports: Vec<Port>,
        /// Whether they are to be the ones that answer -- else to be closed.
        answered: bool,
    },
    /// A TCP port at this machine's address on `on`, asked from `network`,
    /// speaks TLS -- whatever its certificate -- or, where not `answered`,
    /// answers in the clear.
    Encrypted {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// The port.
        port: Port,
        /// Whether it is to speak TLS.
        answered: bool,
    },
    /// An auditor run from `network` against this machine's address on `on`
    /// -- the prober's SSH auditor for `ssh`, the TLS checker for a server by
    /// its name -- finds nothing weak; or, where not `answered`, finds
    /// something.
    Audited {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// `ssh`, or a TLS server's name.
        target: String,
        /// Whether it is to find nothing.
        answered: bool,
    },
    /// The SSH server on this machine's address on `on`, audited from
    /// `network` by the prober's SSH auditor, offers nothing it counts weak:
    /// no key exchange, host key, cipher, MAC or compression outside the
    /// narrow list it holds a server to (Q-144; docs/boot/testd.md, "An SSH
    /// server, audited").
    ///
    /// Asked from outside, as a client asks: what a server offers is what it
    /// says to whoever connects, and its configuration file is only what it
    /// was told to say.
    SshAudited {
        /// The logical network to audit from.
        network: String,
        /// The network whose address of this machine is audited.
        on: String,
    },
    /// A TLS server of this machine's -- the keys of its clock -- at its
    /// address on `on`, asked from `network` as a client meets it, holds to
    /// atomos's narrow idea of safe (Q-249): TLS 1.3 agreed and nothing
    /// older; the key agreed in the post-quantum hybrid with a client that
    /// offers it, and X25519 with one that does not (decision 0066); no
    /// suite with a short tag, no group under 128 bits; a
    /// certificate for the name, within its lifetime, of a key strong
    /// enough, signed with neither SHA-1 nor MD5, and chained to the root
    /// its clients trust where the prober holds it -- for a server of the
    /// internal CA's, the instance's root, which a test is handed from the
    /// keys directory (Q-198) ([`TlsFrom`]).
    ///
    /// Asked from outside, as a client meets the server: what is served is
    /// what a client sees, not what a configuration says.
    TlsAudited(TlsFrom),
    /// A TCP port at this machine's address on `on`, asked from `network`,
    /// answers a connection `within` milliseconds -- the middle of five
    /// connections -- or, where not `answered`, takes longer (Q-256).
    ///
    /// Asked from outside, as a client waits: what the machine is quick at
    /// is what a client meets.
    Latency {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// The port.
        port: Port,
        /// How long a connection may take, in milliseconds.
        within: u64,
        /// Whether it is to answer within that -- else to take longer.
        answered: bool,
    },
    /// The device `peer` of the network `network`, as the prober stands
    /// where it does with the file the build handed it (Q-159): its
    /// handshake made with this machine, from the internet -- the machine
    /// took its key, and its file names the machine's -- or, where `out`,
    /// the world reached through the tunnel, this machine its way out
    /// (Q-197).
    ///
    /// Asked from outside, as the device: what it gets with its own file is
    /// what the machine lets in, and nothing the machine says of itself.
    JoinedAs {
        /// The network the device joins.
        network: String,
        /// The device, by its name.
        peer: String,
        /// Whether what is asked is the world, through the tunnel.
        out: bool,
    },
    /// The account `account` logs in over SSH from `network`, at this
    /// machine's address there, with the key the build made it (Q-159): its
    /// private half from the keys directory, as the operator logs in with it.
    ///
    /// Asked from outside, as the operator logs in: what sshd lets in is what
    /// a client gets, and nothing a file says.
    LogsIn {
        /// The network it is asked from.
        network: String,
        /// The account, by its name.
        account: String,
    },
    /// The record of `domain` at the provider it is kept with (Q-135): the
    /// machine's public address, as the world sees it -- put there by an
    /// update the provider took, which only the right secret makes.
    ///
    /// Asked of the provider, which the prober stands for in a test: what
    /// the world finds under the name is what it was told, and nothing the
    /// machine says it told it.
    Kept {
        /// The name kept: the instance's domain.
        domain: String,
    },
    /// Asked on a network's wire as a host there asks for a neighbour:
    /// whether this machine answers for `address` -- with the hardware
    /// address it answers for its own there -- or does not.
    ///
    /// Asked from the wire because the answer is what a host there gets, and
    /// what the machine's tables say is only what it was told to say.
    AnswersFor {
        /// The network whose wire it is asked on.
        network: String,
        /// The address asked for: not this machine's own.
        address: String,
        /// Whether this machine is to answer for it.
        answered: bool,
    },
    /// A `WireGuard` device answers on `port`, as the kernel holds it --
    /// read by the daemon over WireGuard's generic family (roadmap M21.10),
    /// never by `wg`, which no product image carries (the prober's alone,
    /// the test world's device). Broken by its kind: the device moved to
    /// `another` port, one no tunnel of the machine answers on, and back.
    WireguardListens {
        /// The device.
        device: String,
        /// The port it answers on.
        port: NonZeroU16,
        /// The port its breaking moves it to.
        another: NonZeroU16,
    },
    /// A `WireGuard` device holds a private key, as the kernel says by the
    /// public key beside it. Broken by its kind: the key taken away, and put
    /// back as the kernel held it -- in the daemon's memory alone, never
    /// written anywhere.
    WireguardKeyed {
        /// The device.
        device: String,
    },
    /// A `WireGuard` device lets a peer in from `allowed`: the peer of `key`,
    /// or any peer where none; `exactly` where it may send from those
    /// prefixes and no other, else from each of them among its own. Broken
    /// by its kind: the peer taken away, and put back as the kernel held it.
    WireguardPeer {
        /// The device.
        device: String,
        /// The peer's public key; none for any peer.
        key: Option<PeerKey>,
        /// Whether its prefixes are these and no other.
        exactly: bool,
        /// The prefixes, one at least: the reader refuses a claim of none.
        allowed: Vec<Prefix>,
    },
    /// A client of a network whose clients are kept apart reaches this
    /// machine's TCP port there and has what it sends acknowledged -- asked
    /// as a client that takes the latest answer to its question for a
    /// neighbour does, as Windows and macOS do where Linux keeps the first,
    /// and after a moment longer than a proxy's answer waits (Q-492, the
    /// coordinator's decision of 2026-12-22).
    ///
    /// Asked by the prober from the network, with the network's provider
    /// beside the machine: what a connection meets is the path, and a
    /// provider that answers for the machine's address sends the client one
    /// way through itself while the machine answers past it -- a handshake a
    /// scan sees completed, and data its tracking drops, which only bytes
    /// acknowledged tell.
    ReachedApart {
        /// The network asked from, and the one whose address of this
        /// machine is asked.
        network: String,
        /// The TCP port this machine opens there.
        port: Port,
    },
    /// Traffic sent from one network does **not** reach the other.
    ///
    /// Derived for every ordered pair of declared networks that no rule
    /// permits, which is most of them. Everything not written is denied, and
    /// this is what turns that sentence into something checkable.
    DoesNotRouteFrom {
        /// The source network.
        from: String,
        /// The destination network.
        to: String,
        /// The port it does not cross on, where an operator's test names
        /// one. Absent, nothing crosses at all.
        port: Option<Port>,
    },
    /// The build produced this artefact.
    ///
    /// Checked offline against what the build wrote, not inside the image:
    /// the running system cannot see which files came out of the build that
    /// made it.
    ArtefactExists {
        /// The artefact, as the build's record names its format: `uki`.
        kind: String,
    },
    /// The machine's own idea of local time is this zone's.
    ///
    /// Asked of the C library rather than of a daemon: `timedatectl` answers
    /// over D-Bus, which this project does not install, and the answer would be
    /// what `systemd-timedated` was told rather than what every program on the
    /// machine actually reads. The daemon answers this by asking for the time
    /// twice — once as the machine sees it, once with the zone named — and
    /// comparing, which is correct in every season and needs no table of zone
    /// abbreviations.
    TimeZoneIs {
        /// The zone, as `tzdata` names it: `Europe/Berlin`.
        zone: String,
    },

    /// The keymap the console has actually loaded is this layout's.
    ///
    /// Asked of the console rather than of whatever set it: the answer is the
    /// map the kernel is holding, and the question is whether it matches what
    /// the named layout compiles to. So it stays true whichever service
    /// applied it, and false when nothing did — which is the state this image
    /// was in until somebody looked.
    ConsoleKeymapIs {
        /// The layout, as the configuration writes it: `de`.
        layout: String,
    },

    /// The machine runs with the ID `atomos-init` kept on the ESP it booted
    /// from (Q-149).
    ///
    /// Asked of what `atomos-init` said, read back from the kernel's log,
    /// against the ID systemd runs with: the file under `/etc` alone would say
    /// the same whether the ID came from the ESP or was made for this boot.
    MachineIdKept,

    /// Every socket and bus name of the running machine has an owner by
    /// the inventory's rules (roadmap M3.170): the
    /// unit whose control group made it or whose processes hold it, the
    /// socket unit that listens there, the test harness, a closed
    /// connection, or -- a UDP socket the kernel holds at one of these
    /// ports -- the tunnel declared there.
    SocketsAttributed {
        /// Each `WireGuard` access and link the configuration declares:
        /// `wireguard/<network>` or `links/<name>`, and its port, which is
        /// UDP's: the one protocol `WireGuard` speaks.
        tunnels: Vec<(String, Port)>,
    },

    /// Every TCP listener of the running machine outside the test harness
    /// that listens on an address of a network it serves is at a port
    /// declared on a network it listens on (roadmap M3.170).
    ListenersDeclared {
        /// Each network the machine is on, by its name, what the machine is
        /// on it -- those it provides are the ones it serves -- and the TCP
        /// ports `openings` opens on it.
        networks: Vec<(String, NetworkRole, Vec<Port>)>,
    },

    /// The kernel mounts UDF, read-only (Q-636): a disc image laid out as
    /// Windows' installation media are -- UDF 1.02 behind an ISO 9660
    /// bridge, its partition read-only, a file past 4 GiB -- written by the
    /// daemon and mounted through a loop device, refused read and written
    /// and mounted read-only as `udf`, each of its files read back, nothing
    /// left mounted.
    UdfMountedReadOnly {
        /// Where the daemon writes the disc and mounts it: a directory
        /// in memory the machine has.
        directory: String,
    },

    /// Every frame and flow the machine sent on its wires is an encrypted
    /// or authenticated protocol, a row of the link's own protocols or of
    /// §12's exemptions, or what the configuration declares
    /// (atomos-config's `traffic::findings`; round 14's security scan).
    ///
    /// Verifies: STD-SEC-59
    /// Class: P.
    ///
    /// Asked by the run that captured every frame of the machine's cards, of
    /// the capture, once every round is over: neither daemon sees the wires.
    WiresEncrypted(Declared),

    /// No file under this directory matches the shape of private key
    /// material, but under the trees `own` names.
    NoPrivateKeyMaterial {
        /// Absolute path inside the image to search.
        root: String,
        /// Absolute paths, each passed over with everything under it: what
        /// a service keeps the machine's own keys in, made or laid down at
        /// its start on a pool and never in the image -- a cluster member's
        /// k3s's data (decision 0148).
        own: Vec<String>,
    },

    /// A claim about something the configuration says and nothing builds
    /// yet: asked like any other, and where it does not hold, said to be not
    /// built -- with why -- rather than failed. A person testing an image
    /// cannot be asked to know what is missing, and a claim that only ever
    /// fails for a known reason hides the one that fails for another.
    Unbuilt {
        /// What is not built, and where it is decided.
        why: String,
        /// The claim itself.
        claim: Bare,
    },

    /// What this start wrote beside the image lies where the state model
    /// says a start writes: every path the root's writable layer held when
    /// the test's daemon started in this boot, before it asked anything --
    /// a file, a link, a
    /// directory with nothing in it, a removal -- below `/var`
    /// (atomos-config's `state::WRITTEN`), at or below one of `declared`
    /// (its `state::BESIDE_VAR`), or one of a test image's own parts.
    ///
    /// Verifies: STD-STRUCT-27
    /// Class: P.
    WritesDeclared {
        /// Absolute paths, each declared with everything below it.
        declared: Vec<String>,
    },

    /// No regular file under this directory but the excused ones: nothing
    /// keeps a log of its own beside the journal.
    NoLogFiles {
        /// Absolute path inside the image to search.
        root: String,
        /// Absolute paths, each excused with everything under it.
        excused: Vec<String>,
    },

    /// The application a file of this media type opens in, on the machine,
    /// is this desktop entry, as GIO resolves it for `GtkUriLauncher`:
    /// the `mimeapps.list` files in their precedence, then the entries that
    /// declare the type, each of them only where its program is there.
    DefaultApplication {
        /// The media type, `text/html`.
        media_type: String,
        /// The desktop entry's ID, `chromium.desktop`; none where the
        /// project lays a list of its own, whose default -- any application
        /// installed on the machine -- the type is to open in (Q-528).
        entry: Option<String>,
    },

    /// A page of the atomos Manual in HTML is on the machine, whole: the
    /// page, every file of the machine's it loads or links to, and the
    /// search index it names -- what a browser needs to show it, and to
    /// search the manual from it, with no network.
    ManualPage {
        /// Absolute path inside the image.
        path: String,
    },

    /// The machine's fonts beneath a directory, as the PDF engine reads
    /// them for a font a document does not embed (`atomos-pdf-font`'s
    /// `SystemFonts`, decision 0254 section 5), give a face for every
    /// script the engine draws, and each Han script a face of its own
    /// region.
    FontScripts {
        /// The directory, `/usr/share/fonts`.
        directory: String,
    },
}

/// A TLS server, asked from a network as a client meets it: what
/// [`Check::TlsAudited`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFrom {
    /// The logical network to ask from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name its certificate is to be for, which the client names.
    pub name: String,
    /// The port it is asked on, never 0.
    pub port: NonZeroU16,
    /// What it speaks once the handshake is made.
    pub speaks: Speaks,
}

/// What a TLS server speaks once its handshake is made, which decides how a
/// client meets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaks {
    /// The keys of a clock: the NTS key exchange of `atomos-time serve`
    /// (RFC 8915), met by its handshake alone -- ALPN `ntske/1`, without
    /// which it answers no client -- its key agreed as every TLS server's of
    /// the machine's, in the hybrid where the client offers it (decision
    /// 0066).
    Nts,
}

impl Speaks {
    /// Every way a TLS server speaks.
    pub const ALL: [Self; 1] = [Self::Nts];

    /// How the wire writes it: `nts`.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Nts => "nts",
        }
    }

    /// The way `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|speaks| speaks.written() == word)
    }
}

/// The network whose Kea [`Check::DhcpRestarted`] keeps trying its sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    /// The network, and its interface.
    pub network: String,
    /// The machine's own address there, whose DHCP port the daemon holds.
    pub address: String,
    /// The script, run by `sh -c` as root, that stops its Kea.
    pub stopping: String,
    /// The script that starts it again.
    pub starting: String,
}

/// How the frames of a DHCP starvation are sent ([`Check::DhcpFloodWithstood`]):
/// each asks for a made-up hardware address (`chaddr`), and the manner says
/// what the frame around it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flood {
    /// From the made-up address itself, as a crowd of new clients sends.
    MadeUp,
    /// From the hardware address of a client that holds a lease, borrowed:
    /// the source is a known client's, the address asked for is not.
    SpoofedSource,
    /// On a VLAN's wire with a priority tag within the VLAN's own -- a tag
    /// within a tag, which the VLAN's interface strips once more and hands
    /// its packet taps as its own.
    DoubleTagged,
}

impl Flood {
    /// Every manner of flood.
    pub const ALL: [Self; 3] = [Self::MadeUp, Self::SpoofedSource, Self::DoubleTagged];

    /// How the wire writes it: `made-up`, `spoofed-source` or
    /// `double-tagged`.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::MadeUp => "made-up",
            Self::SpoofedSource => "spoofed-source",
            Self::DoubleTagged => "double-tagged",
        }
    }

    /// The manner `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|flood| flood.written() == word)
    }
}

/// A discovery protocol the reflector passes between networks
/// ([`Check::Reflected`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discovery {
    /// Multicast DNS with DNS-SD (RFC 6762, RFC 6763).
    Mdns,
    /// SSDP (`UPnP` Device Architecture 2.0, section 1).
    Ssdp,
}

impl Discovery {
    /// Every discovery protocol the reflector passes.
    pub const ALL: [Self; 2] = [Self::Mdns, Self::Ssdp];

    /// How the wire writes it: `mdns` or `ssdp`, as the reflector's
    /// instances are named.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }

    /// The protocol `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|discovery| discovery.written() == word)
    }
}

/// A service a device announces in a [`Check::Reflected`]: at `port`, and
/// at `host` -- a machine of the project's -- or, where `None`, at the
/// announcing device's own address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    /// The port it is announced at; by SSDP a TCP port, its `LOCATION`'s.
    pub port: Port,
    /// The address it is announced at, where it is not the announcer's
    /// own.
    pub host: Option<String>,
}

impl Announced {
    /// How the wire writes it: the port, `tcp/631`, and where it names a
    /// host, `@` and the address after it: `tcp/22@10.0.1.20`.
    #[must_use]
    pub fn written(&self) -> String {
        match &self.host {
            Some(host) => format!("{}@{host}", self.port.written()),
            None => self.port.written(),
        }
    }

    /// What `text` writes, as [`Announced::written`] writes it, where it
    /// writes one: a port, and after an `@` a host, which is never empty.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let (port, host) = match text.split_once('@') {
            Some((_, "")) => return None,
            Some((port, host)) => (port, Some(host.to_owned())),
            None => (text, None),
        };
        Some(Self {
            port: Port::read(port)?,
            host,
        })
    }
}

/// A name, asked from a network of this machine's resolver as a client
/// asks: what [`Check::Resolves`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name.
    pub name: String,
    /// An address it is to be answered with, among any others.
    pub address: Option<String>,
    /// Whether the answer is to be authenticated.
    pub dnssec: bool,
    /// Whether it is to resolve: answered with an address, or `address`
    /// among them -- else answered with no address, or not `address`.
    pub answered: bool,
}

/// A page, asked from a network as a browser asks it: what [`Check::Page`]
/// asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine its host is asked at.
    pub on: String,
    /// The page, by its URL.
    pub url: String,
    /// The method it is asked with (RFC 9110, section 9): `GET` where the
    /// test names none.
    pub method: String,
    /// The content its request carries, where it carries any.
    pub body: Option<Body>,
    /// The status it is to be answered with.
    pub status: u16,
    /// What its answer is to hold beside the status.
    pub holds: Holding,
    /// How long it is given, in seconds.
    pub seconds: u32,
    /// Whether it is to be answered so -- else answered, but with another
    /// status or without what it is to hold; or, asked of a node, answered
    /// with the status and a JSON document in which no node is so.
    pub answered: bool,
}

/// The content a page's request carries (a test's `body`): the file it is
/// read from, as the configuration writes it, and the media type the
/// request says it is. The bytes are no part of the claim, which an image
/// carries wherever it goes: `atomos test`, which has the configuration's
/// directory, reads them when it tests the machine, and hands them to the
/// prober alone (Q-146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// The file, as the configuration writes it.
    pub from: String,
    /// The media type its request says, from the file's name ([`media_type`]).
    pub media_type: &'static str,
    /// The file's bytes in base64 (RFC 4648, section 4), where `atomos test`
    /// filled them in for the prober: never in an image's claims, which say
    /// none.
    pub content: Option<String>,
}

/// The media type a request's content is said to be in, from the name of
/// the file it is read from: the registered type of the few formats an
/// application is sent -- JSON (RFC 8259), XML (RFC 7303), YAML (RFC 9512),
/// HTML, CSV (RFC 4180), text -- and `application/octet-stream` for any
/// other, the type of bytes nothing is said of (RFC 2046, section 4.5.1).
#[must_use]
pub fn media_type(from: &str) -> &'static str {
    let name = from.rsplit('/').next().unwrap_or(from);
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    match extension.as_deref() {
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("yaml" | "yml") => "application/yaml",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// What a page's answer is to hold beside its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holding {
    /// Nothing more: the status alone.
    Status,
    /// A text, somewhere in its content.
    Text(String),
    /// A node a JSONPath query (RFC 9535) selects in its content, read as
    /// JSON -- with `value`, a node that is that value: a string by its
    /// text, a number by its value, `true`, `false` or `null` by that word.
    Node {
        /// The query.
        path: String,
        /// The value a selected node is to be.
        value: Option<String>,
    },
}

/// A site, asked from a network on its port as a client asks: what
/// [`Check::Certified`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name the certificate is to be for.
    pub name: String,
    /// The port it is asked on, never 0.
    pub port: NonZeroU16,
    /// How long the certificate is to stay valid at least, in seconds, from
    /// the moment it is asked: its horizon, where the test names one.
    pub valid_for: Option<u64>,
    /// Whether the certificate is to be trusted -- else served, and
    /// trusted by neither root.
    pub answered: bool,
}

/// A unit's lines in the journal since the machine started, as
/// `journalctl --unit` reads them: what [`Check::Logged`] asks of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedBy {
    /// The unit.
    pub unit: String,
    /// A text the line holds.
    pub contains: Option<String>,
    /// The identifier the line carries in its `MESSAGE_ID` field.
    pub message_id: Option<String>,
    /// The severity the line is at, or more severe.
    pub severity: Option<Severity>,
    /// Whether such a line is to be there -- else none is.
    pub logged: bool,
}

/// How much a line matters, as syslog counts it (RFC 5424, section 6.2.1)
/// and `journalctl --priority` reads it by name: what a claim of a unit's
/// lines asks for. The claims' own, as [`NetworkRole`] is: the journal's
/// priority is a crate that sends on the product's sockets, which the CI's
/// driver, a reader of these claims, does not link (decision 0200); the
/// daemon converts it to the journal's at its edge, one arm each, and a
/// test of its holds the two to the same eight names in the same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// `emerg`: the system cannot be used.
    Emergency,
    /// `alert`: something has to be done at once.
    Alert,
    /// `crit`: something a person has to act on, now.
    Critical,
    /// `err`: something did not work.
    Error,
    /// `warning`: something did not work, and the program goes on.
    Warning,
    /// `notice`: something worth knowing, done of the program's own accord.
    Notice,
    /// `info`: what was done.
    Info,
    /// `debug`: what only whoever looks for a fault needs.
    Debug,
}

impl Severity {
    /// Every severity, from the most severe.
    pub const ALL: [Self; 8] = [
        Self::Emergency,
        Self::Alert,
        Self::Critical,
        Self::Error,
        Self::Warning,
        Self::Notice,
        Self::Info,
        Self::Debug,
    ];

    /// The name `journalctl --priority` gives it, one spelling each.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Emergency => "emerg",
            Self::Alert => "alert",
            Self::Critical => "crit",
            Self::Error => "err",
            Self::Warning => "warning",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    /// The severity of that [word](Self::word), or none: never `error`,
    /// `warn` or `panic`, which `journalctl` takes beside them.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|severity| severity.word() == word)
    }
}

/// What an act among a test's steps does (decision 0277 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// The unit restarted, as `systemctl restart` restarts it.
    Restart(String),
    /// One disturbance done to the machine, by its `--leave-out` word.
    Disturb(String),
    /// The machine or workload upgraded: atomos Migrations' rehearsal
    /// (decision 0277 §8, roadmap M3.158).
    Upgrade(String),
}

impl Check {
    /// That systemd holds `unit` active: the one way every claim of a
    /// running unit is asked. Its `ActiveState` whole, `ActiveState=active`,
    /// which no other state holds; `is-active` and the word "active" alone
    /// would pass on "inactive".
    #[must_use]
    pub fn unit_active(unit: &str) -> Self {
        Self::CommandOutputContains {
            argv: active_state(unit),
            needle: UNIT_ACTIVE.to_owned(),
        }
    }

    /// That systemd does not hold `unit` active -- stopped, failed, or never
    /// started: [`Check::unit_active`]'s answer, absent from what a
    /// `systemctl` that worked said.
    #[must_use]
    pub fn unit_not_active(unit: &str) -> Self {
        Self::CommandOutputExcludes {
            argv: active_state(unit),
            needle: UNIT_ACTIVE.to_owned(),
        }
    }

    /// `check`, said not built for `why` where it does not hold -- or, where
    /// it is one not built already, as it is: the first reason stands.
    #[must_use]
    pub fn unbuilt(why: String, check: Self) -> Self {
        match check {
            Self::Unbuilt { .. } => check,
            bare => Self::Unbuilt {
                why,
                claim: Bare(Box::new(bare)),
            },
        }
    }

    /// The file a claim is about, when it is about one file's contents or
    /// shape rather than about what a program says.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        match self {
            Self::FileEquals { path, .. }
            | Self::FileContains { path, .. }
            | Self::PathIs { path, .. }
            | Self::SymlinkTargetEndsWith { path, .. }
            | Self::ManualPage { path } => Some(path),
            _ => None,
        }
    }

    /// The request's content a page's claim sends, where it sends one --
    /// inside a claim not built as well: what a test of the configuration
    /// fills in from the file the request names ([`Body::content`]).
    pub fn body_mut(&mut self) -> Option<&mut Body> {
        match self {
            Self::Page(PageFrom {
                body: Some(body), ..
            }) => Some(body),
            Self::Unbuilt { claim, .. } => claim.0.body_mut(),
            _ => None,
        }
    }
}

/// What systemd says of a unit that is active, asked by [`active_state`].
const UNIT_ACTIVE: &str = "ActiveState=active";

/// systemd asked for `unit`'s state, as [`Check::unit_active`] asks it.
fn active_state(unit: &str) -> Argv {
    Argv::from(["systemctl", "show", "--property=ActiveState", unit])
}

/// What a [`Check::MemoryShare`] measures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shared {
    /// The bytes a file holds as a number: a block device's size, a
    /// control group's bound. Its path begins at the root, so that no path
    /// is the word of [`Shared::Upper`].
    File(Absolute),
    /// The writable layer the root lies under: `/` an overlay, by the
    /// magic number statfs(2) says, of the size the kernel answers for it
    /// -- its fragments times their size, statvfs(3).
    Upper,
}

impl Shared {
    /// The word the claim is written with: `upper`, or the file's path.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::File(path) => path.as_str(),
            Self::Upper => UPPER,
        }
    }

    /// What `word` names: the writable layer where it is `upper`, the file
    /// at the path where it begins at the root, else none.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        if word == UPPER {
            Some(Self::Upper)
        } else {
            Absolute::new(word).map(Self::File)
        }
    }
}

/// The word of [`Shared::Upper`].
const UPPER: &str = "upper";

/// A path that begins at the root: what a word that is no path cannot be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Absolute(String);

impl Absolute {
    /// `path`, where it begins at the root.
    #[must_use]
    pub fn new(path: &str) -> Option<Self> {
        path.starts_with('/').then(|| Self(path.to_owned()))
    }

    /// `path` from the root: as it is where it begins there, else with a
    /// `/` before it.
    #[must_use]
    pub fn rooted(path: &str) -> Self {
        if path.starts_with('/') {
            Self(path.to_owned())
        } else {
            Self(format!("/{path}"))
        }
    }

    /// The path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `WireGuard` public key as `wg` prints one: the 32 bytes of a
/// Curve25519 public key in base64 (RFC 4648, section 4), 43 characters
/// and the one `=` of padding, its last character's two unused bits clear
/// -- the one text of those bytes, so that a key is written as it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKey(String);

impl PeerKey {
    /// `text`, where it is such a key.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let alphabet = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/';
        let bytes = text.as_bytes();
        // The 43rd character holds the last four bits of the 32nd byte, and
        // two bits that are none: its value a multiple of four.
        let whole = bytes.len() == 44
            && bytes[..43].iter().all(|byte| alphabet(*byte))
            && b"AEIMQUYcgkosw048".contains(&bytes[42])
            && bytes[43] == b'=';
        whole.then(|| Self(text.to_owned()))
    }

    /// The key, as `wg` prints it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name a machine is to have, for a [`Check::FullyNamed`]: one of its
/// own, or a class's device's, which its machine ID completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineName {
    /// This name.
    Host(String),
    /// The class's name, `-` and the first eight digits of `/etc/machine-id`.
    Device(String),
}

impl MachineName {
    /// The words the claim is written with: `host` or `device`, and the
    /// name or the class.
    #[must_use]
    pub fn words(&self) -> [&str; 2] {
        match self {
            Self::Host(name) => [HOST, name],
            Self::Device(class) => [DEVICE, class],
        }
    }

    /// The name `kind` and `named` say, where `kind` is `host` or `device`.
    #[must_use]
    pub fn read(kind: &str, named: &str) -> Option<Self> {
        match kind {
            HOST => Some(Self::Host(named.to_owned())),
            DEVICE => Some(Self::Device(named.to_owned())),
            _ => None,
        }
    }
}

/// The word of [`MachineName::Host`].
const HOST: &str = "host";

/// The word of [`MachineName::Device`].
const DEVICE: &str = "device";

/// What a link is to be for a [`Check::LinkHeld`] to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkLayer {
    /// Its carrier up: the kernel's `IFF_LOWER_UP`.
    Carrier,
    /// A PPP session's: the kernel's link type `ARPHRD_PPP`.
    Session,
}

impl LinkLayer {
    /// Every link a claim names.
    pub const ALL: [Self; 2] = [Self::Carrier, Self::Session];

    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Carrier => "carrier",
            Self::Session => "session",
        }
    }

    /// The link `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|layer| layer.word() == word)
    }
}

/// What a link is to be addressed with for a [`Check::LinkHeld`] to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addressed {
    /// An IPv4 address of global scope, which only a server's answer or a
    /// session's gives a link that is configured by one: link-local and
    /// host addresses are none.
    Global,
    /// No address of either family at all.
    Nothing,
    /// This address with this prefix, as the schema writes it:
    /// `10.0.0.1/24`, which `10.0.0.1/2` is not -- a prefix, which neither
    /// word is.
    Exactly(Prefix),
}

impl Addressed {
    /// The word the claim is written with: `global`, `none`, or the address
    /// with its prefix.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            Self::Global => GLOBAL.to_owned(),
            Self::Nothing => NOTHING.to_owned(),
            Self::Exactly(address) => address.to_string(),
        }
    }

    /// What `word` says: `global`, `none`, or an address with its prefix;
    /// none for another word.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        match word {
            GLOBAL => Some(Self::Global),
            NOTHING => Some(Self::Nothing),
            address => address.parse().ok().map(Self::Exactly),
        }
    }
}

/// The word of [`Addressed::Global`].
const GLOBAL: &str = "global";

/// The word of [`Addressed::Nothing`].
const NOTHING: &str = "none";

/// What a machine is on a network, for a [`Check::ListenersDeclared`]: the
/// configuration's role of the network, said in the claim's own words, so
/// that the claims' one definition depends on no configuration's schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkRole {
    /// It provides the network: serves it, and its listeners there are
    /// held to what is declared.
    Provider,
    /// It is a consumer of the network, as any other machine there.
    Consumer,
}

impl NetworkRole {
    /// Every role.
    pub const ALL: [Self; 2] = [Self::Provider, Self::Consumer];

    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Consumer => "consumer",
        }
    }

    /// The role `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.word() == word)
    }
}

/// What a path has to be for a [`Check::PathIs`] to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Anything at all: a file, a directory, a link.
    Anything,
    /// A regular file.
    File,
    /// A directory.
    Directory,
}

impl PathKind {
    /// Every kind of path.
    pub const ALL: [Self; 3] = [Self::Anything, Self::File, Self::Directory];

    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Anything => "anything",
            Self::File => "file",
            Self::Directory => "directory",
        }
    }

    /// The kind `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }
}

/// An argument vector: a program, and its arguments -- never no program at
/// all, which no claim's line can carry and no command runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argv(Vec<String>);

impl Argv {
    /// `program`, run with `arguments`.
    #[must_use]
    pub fn new(program: String, arguments: Vec<String>) -> Self {
        let mut argv = Vec::with_capacity(arguments.len() + 1);
        argv.push(program);
        argv.extend(arguments);
        Self(argv)
    }

    /// The program it runs.
    #[must_use]
    pub fn program(&self) -> &str {
        &self.0[0]
    }
}

impl<const N: usize> From<[&str; N]> for Argv {
    /// The words, the program first; no word at all does not compile.
    fn from(words: [&str; N]) -> Self {
        const { assert!(N > 0, "an argument vector names a program") };
        Self(words.map(str::to_owned).to_vec())
    }
}

impl Extend<String> for Argv {
    /// More arguments, after the ones it has.
    fn extend<I: IntoIterator<Item = String>>(&mut self, arguments: I) {
        self.0.extend(arguments);
    }
}

impl std::ops::Deref for Argv {
    type Target = [String];

    /// The program and its arguments, in their order.
    fn deref(&self) -> &[String] {
        &self.0
    }
}

/// A TCP window scale: the shift count of RFC 7323, section 2.3, 0 to 14.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowScale(u8);

impl WindowScale {
    /// The largest shift count TCP has (RFC 7323, section 2.3).
    pub const MOST: u8 = 14;

    /// The scale `shift` is, where it is one: 0 to [`WindowScale::MOST`].
    #[must_use]
    pub const fn new(shift: u8) -> Option<Self> {
        if shift <= Self::MOST {
            Some(Self(shift))
        } else {
            None
        }
    }

    /// The scale `shift` is.
    ///
    /// # Panics
    ///
    /// Where `shift` is above [`WindowScale::MOST`] -- at compile time, where
    /// it is a constant.
    #[must_use]
    pub const fn of(shift: u8) -> Self {
        match Self::new(shift) {
            Some(scale) => scale,
            None => panic!("a window scale is 0 to 14"),
        }
    }

    /// Its shift count.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// What a claim not built holds: a claim of any kind but one not built,
/// which [`Check::unbuilt`] makes -- one inside another says nothing the
/// outer does not, and no claim's line carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bare(pub(super) Box<Check>);

impl std::ops::Deref for Bare {
    type Target = Check;

    /// The claim.
    fn deref(&self) -> &Check {
        &self.0
    }
}

impl Bare {
    /// The claim, owned.
    #[must_use]
    pub fn into_check(self) -> Check {
        *self.0
    }
}
