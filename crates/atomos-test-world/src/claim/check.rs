// SPDX-License-Identifier: Apache-2.0

//! What a claim asks: how much it proves, and the kind of check with what
//! the kind needs, as the build derives it and the daemon answers it.

use atomos_port::Port;
use atomos_test_answer::Takes;

use super::argv::Argv;
use super::wires::Declared;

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
    /// Every mount of the kernel's mount table has the options of the first
    /// of `rows` that holds for it, by its place and its type -- the
    /// machine's table of mounts, read by the daemon mount by mount
    /// (`atomos_mounts`): a mount no row holds for, or one without an option
    /// its row says, fails it, named.
    MountsHeld {
        /// The rows, in the order they are tried.
        rows: Vec<MountHeld>,
    },
    /// At `place`, a set-user-ID and set-group-ID program of another
    /// account's runs as the daemon that starts it, and a device node made
    /// there does not open: the mount `place` is on honours neither, as the
    /// kernel answers -- never as its options say.
    NothingRaised {
        /// A directory a person or a service writes.
        place: String,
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
        /// Each keyword, as `sshd -T` prints it in lower case, and a value;
        /// never none.
        read: Vec<(String, String)>,
    },
    /// The time service's record (decision 0207), read by the daemon from
    /// its file, lists the source `name`, whole, answering: agreeing,
    /// outvoted or unsynchronised, not unreached. Read with the record's
    /// own reader, not by a script's `awk` (archreview-r26 R26-6).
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
    /// The file system of `kind` seen at `point` -- the last mount the
    /// kernel's mount table names there -- has `option` among its own
    /// options, its superblock's, the word whole (`atomos_mounts`'s one
    /// parser of the table, on the daemon's side): asked of the mount and
    /// not of the table's text, which a volume's place or label could make
    /// hold.
    MountOption {
        /// Where the file system is mounted.
        point: String,
        /// Its type, as the table names it: `cgroup2`.
        kind: String,
        /// The option: `favordynmods`.
        option: String,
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
    /// The path is not there at all: nothing of any kind at it, asked of
    /// the filesystem itself, a link not followed.
    ///
    /// For what the kernel shows only of what it has -- a class of devices
    /// that a module registers as it loads -- whose absence is the claim.
    /// Any other answer than "no such file or directory" fails it: a path
    /// that could not be looked at was not seen to be absent.
    PathAbsent {
        /// Absolute path inside the image.
        path: String,
    },
    /// The kernel has no address family numbered `family`: `socket(2)` of
    /// it answers `EAFNOSUPPORT`, as the kernel answers it for a family no
    /// module has registered and none it may load registers.
    ///
    /// Asked of the kernel as root asks it, outside every system call
    /// filter -- a filter answers `EAFNOSUPPORT` too, so a daemon under one
    /// is no witness, and says so. A socket made, or any other refusal, is
    /// a family the kernel has, and fails it.
    AddressFamilyUnsupported {
        /// The family's number, as `sa_family_t` holds it.
        family: u16,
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
    /// No enforcer refused anything in this boot -- `AppArmor`, a unit's
    /// system-call filter, a Landlock domain, the service manager starting
    /// a unit's program, a mediator by its access record -- as the kernel's
    /// own audit records and the manager's and the mediators' own entries
    /// in the journal say -- none forged by a process counted, none a
    /// breaker declared counted while it was broken -- and the kernel lost
    /// none of its records (D-20261227-1526-6; roadmap M4.97, M4.283):
    /// the test daemon's own reading, never a script's.
    NothingRefused,
    /// The IOMMU translates what every PCI device of the machine reads and
    /// writes, strictly (REQ-PERIPHERAL-101): the kernel registered an
    /// IOMMU (`/sys/class/iommu`), every device is in a group, and no
    /// group's domain lets a device reach memory untranslated (`identity`)
    /// or keeps a mapping taken back until a batch (`DMA-FQ`). Whether a
    /// Thunderbolt domain's firmware protects memory before the kernel
    /// (`iommu_dma_protection`) is no part of it: that is the firmware's,
    /// a finding of the machine's posture (REQ-PERIPHERAL-103).
    ///
    /// Asked of what the kernel made of its devices, never of the words on
    /// its line: Intel's integrated GPU is untranslated under
    /// `iommu.passthrough=0` alone. A virtual machine without an IOMMU holds
    /// it, named by its signs: what its devices reach is its host's to
    /// contain.
    DevicesTranslated,
    /// The kernel's `AppArmor` policy holds the profile of this name in
    /// enforce mode: its line of the policy's own list
    /// (`/sys/kernel/security/apparmor/profiles`), `<name> (enforce)`, the
    /// name whole (roadmap M4.9) -- read by the test daemon itself.
    ProfileEnforced {
        /// The profile's name: the unit's it confines, without `.service`.
        profile: String,
    },
    /// Every unit of the list that holds `MemoryDenyWriteExecute=yes` holds
    /// `WRITE_XOR_EXECUTE` as `systemctl show` reports it, and one at least
    /// does (roadmap M4.330) -- read by the test daemon itself.
    WriteXorExecuteHeld(Vec<String>),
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
    /// The firmware is asked to overwrite the machine's memory before its
    /// next start, whatever ends this one: the TCG Memory Overwrite
    /// Request's `ClearMemory` and `DisableAutoDetect` bits set (TCG PC
    /// Client Platform Reset Attack Mitigation 1.2, section 4.1), as
    /// atomos-init writes them at every start (decision 0250) -- read from
    /// efivarfs by the test daemon itself (roadmap M4.332). A firmware that
    /// keeps no request makes the claim its own question, `elsewhere`,
    /// naming the firmware: it neither holds nor fails.
    MemoryOverwriteRequested,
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
    /// The machine's resolver, what it kept of `name` forgotten through
    /// atomos's own client (`flush <name>`, decision 0313), asked for it
    /// again: its answer holds `answer` -- after a way out cut and back, the
    /// claim that the resolver answers its servers' word (measurement 0440).
    AnswersAnew {
        /// The name, as the resolver is asked for it.
        name: String,
        /// What its answer holds: an address the world gives the name.
        answer: String,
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
        /// The port its keys are agreed on.
        port: u16,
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
    /// firewall writes ([`crate::filtering::PROXIED_WINDOW`]), where a
    /// listening socket's offers its receive window, and the window scale
    /// `scale` -- and keeps no client of the prober's own out, a `crowd` of
    /// one address at once and one after them each handed on at once.
    Synproxied {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// The port.
        port: Port,
        /// The window scale the proxy announces.
        scale: WindowScale,
        /// How many begin at once beside the flood (the configuration's
        /// `firewall::crowd`): 1 to 256, which the test daemon holds it to.
        crowd: u32,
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
    /// A sender's ceiling at this port of this machine's address on a
    /// network, spent by nothing sent in its name (attack-r9-1): the
    /// prober, at its own address, sends what anybody may send in that
    /// address's name -- over TCP, SYNs it never completes; at a `WireGuard`
    /// port, handshake initiations no key made, once the machine has
    /// answered the device it stands as -- past the ceiling, and meanwhile
    /// its honest client connects, or the device makes its handshake anew,
    /// and does.
    Proven {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// The port.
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
    /// The live ingress program, run on a DHCP server's offer to a client
    /// and a client's discovery tagged `vlan` -- a VLAN the port does not
    /// carry -- as arriving on each interface the network of `interface`
    /// arrives on untagged, drops each, and lets the offer through untagged
    /// (decision 0086, measurement 0487): the program runs before every
    /// packet socket of the network's.
    IngressUncarried {
        /// The interface, a network's that arrives untagged.
        interface: String,
        /// A VLAN no network of the machine's arrives tagged with.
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
    /// Where the kernel routes a packet, each of `asked` asked of its rules
    /// and tables as the packet itself would be (`RTM_GETROUTE`, answered by
    /// the route that matched): never by `ip`'s reading of it, never of a
    /// table the claim chooses. Every lookup must hold.
    Routed {
        /// The lookups, one at least.
        asked: Vec<RouteAsked>,
    },
    /// What the machine sends by `link` to `destination` is refused before
    /// it leaves: one datagram from a socket bound to the link, the send
    /// answered `EPERM`, as the firewall's drop in `output` answers it.
    SentRefused {
        /// The link it is sent by, whatever the routes say.
        link: String,
        /// The address it is sent to.
        destination: std::net::Ipv4Addr,
    },
    /// A lease on a network that is no way out answers for no more than it
    /// may ([`LeaseAside`]; Q-330; finding acts-r5-1).
    LeaseAside(LeaseAside),
    /// One of the services that look after the pool `pool` -- its scrub,
    /// its trim, the check of its devices' health, the watch of its room
    /// -- run to its end, `service`, where the pool is imported, and ended
    /// well: started once in an asking as systemd's job model runs it --
    /// never a second start while a job of it is queued or running, its
    /// end systemd's `JobRemoved`, how its run ended its `Result` and
    /// `ExecMainStatus` -- every ask after within that asking answered from
    /// that run (roadmap M19.47), so that a claim asked again while it
    /// fails never meets systemd's start limit and fails for its own
    /// reason.
    PoolServiceRuns {
        /// The pool, which is to be imported.
        pool: String,
        /// The oneshot service, `atomos-<what>-<pool>.service`.
        service: String,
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
    /// The run of the service `unit` was started watched by systemd's
    /// watchdog with `micros` microseconds: the unit's `WatchdogSec=` as
    /// systemd handed it to the run's main process (`WATCHDOG_USEC`,
    /// `sd_watchdog_enabled(3)`), the time it fixes as the run starts.
    /// Asked of the run, never of `systemctl show --property=WatchdogUSec`,
    /// which says nought while the service rests
    /// (`atomos_journal::notify::Watch`).
    RunWatched {
        /// The service, as systemd names its unit.
        unit: String,
        /// The watchdog's time, in microseconds.
        micros: u64,
    },
    /// The tasks of the cluster member `member`'s pods, divided as decision
    /// 0152 as amended 2026-12-31 says: the kubelet, once its node is ready
    /// by its condition, says in its configuration (`configz`) that it
    /// keeps k3s's part of the workload's bound (`kubeReserved`'s `pid`),
    /// one part in `k3s_parts` of it and more only where the pods' group's
    /// `memory.max` holds no more tasks at `task_bytes` each; the pods'
    /// group `group` and that part are the workload's bound together, the
    /// `pids.max` of its first part; each pod is bounded (`podPidsLimit`)
    /// at one part in `pod_parts` of the pods' group; and the kubelet runs
    /// as many pods (`maxPods`) as k3s's part carries beside the
    /// `k3s_alone` it holds alone, `k3s_per_pod` each, `most_pods` at the
    /// most. Read as JSON and judged by the daemon itself, never a shell's
    /// words; asked again by the daemon's own patience while k3s starts.
    PodsTasks {
        /// The member, as its node is named.
        member: String,
        /// The pods' group, below the control groups' root; its first part
        /// is the workload's slice.
        group: String,
        /// The parts of the pods' group one pod is bounded at.
        pod_parts: u64,
        /// The parts of the workload's bound k3s keeps at the least.
        k3s_parts: u64,
        /// The tasks k3s holds alone, with no pod.
        k3s_alone: u64,
        /// The tasks k3s holds for each pod it runs.
        k3s_per_pod: u64,
        /// The most pods the kubelet runs.
        most_pods: u64,
        /// The bytes of memory a task takes.
        task_bytes: u64,
    },
    /// Every service a unit file places in a slice or a slice beneath it
    /// that runs, starts or waits for its restart -- a transient unit is
    /// none --, and a stand-in the daemon starts there, holds a property of
    /// its resource control at a value as its manager says it over D-Bus,
    /// and its control group's file the same; and the slice enables the
    /// controller below it ([`SliceUnits`]). Read and judged by the daemon
    /// itself, never a shell's words.
    SliceUnitsHold(SliceUnits),
    /// A flood of DHCP discoveries for made-up hardware addresses, sent on
    /// `network` as `flood` says, is answered within the newcomers' budgets,
    /// while a client asking at the same time gets its lease.
    DhcpFloodWithstood {
        /// The network the flood is sent on, which Kea serves.
        network: String,
        /// How its frames are sent.
        flood: Flood,
    },
    /// The DHCP server of `served`, a network that arrives untagged on a
    /// port, hears nothing of `from`, a VLAN on the same port: a discovery
    /// and a request naming `served`'s server, sent tagged with `from`'s
    /// VLAN as a host there sends them, are never answered by `served`'s
    /// server, which answers a discovery sent untagged from the same card,
    /// and are answered by `from`'s own (roadmap M5.270, measurement 0487).
    DhcpAlone {
        /// The VLAN the messages are sent on, which Kea serves.
        from: String,
        /// The network arriving untagged on the same port, which Kea serves.
        served: String,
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
    /// A name asked as a program here asks it -- of the resolver it is told,
    /// or over TLS ([`Resolver`]) -- answered with an address [`Lookup`] names.
    ResolvedHere(Lookup),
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
    /// `<id>/<number>`, done and asked by `atomos test` one after the other
    /// in a world of the test's own, and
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
    /// A DHCP client on `network` that asks for option 252 -- the address
    /// of a proxy's configuration, WPAD's (draft-ietf-wrec-wpad-01) -- by
    /// its parameter request list, as a Windows client asks for it, is
    /// handed an address and no such option: the network declares no proxy
    /// (Q-568, roadmap M5.61).
    ProxyUntold {
        /// The network, which this machine's DHCP server serves.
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
    /// own hardware address `asking` ([`ASKING`]), asks DHCP for its first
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
    /// The SSH server at this machine's address on `on`, connected to from
    /// `network`, identifies itself on the wire with neither Debian's name
    /// nor a package revision: the first line it sends every client, before
    /// anything is agreed, is `SSH-2.0-OpenSSH_<version>` and no more
    /// (roadmap M18.55, REQ-IMAGE-363; docs/boot/testd.md, `ssh-identified`).
    /// The software and its version stay: they are the protocol's, by which
    /// clients choose their workarounds (RFC 4253, section 4.2).
    SshIdentified {
        /// The logical network to connect from.
        network: String,
        /// The network whose address of this machine is connected to.
        on: String,
    },
    /// A TLS server of this machine's -- the keys of its clock, its resolver
    /// over TLS -- at its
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
    /// The account `account`'s login over SSH from `network`, made as
    /// [`Check::LogsIn`]'s is but as a person logs in -- on a terminal,
    /// running no command -- is greeted with `greeting`: what it shows
    /// before its shell's prompt holds the text whole.
    ///
    /// Asked from outside, as a person meets it: what a login shows is what
    /// the server and its session say to a client, whichever program says
    /// it, and nothing a file says.
    Greets {
        /// The network it is asked from.
        network: String,
        /// The account, by its name.
        account: String,
        /// The text the login is to show, its lines ended by `\n`.
        greeting: String,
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
    /// the test world's device). Broken by its kind: the device
    /// moved to `another` port, one no tunnel of the machine answers on, and
    /// back.
    WireguardListens {
        /// The device.
        device: String,
        /// The port it answers on.
        port: u16,
        /// The port its breaking moves it to.
        another: u16,
    },
    /// A `WireGuard` device holds a private key, as the kernel says by the
    /// public key beside it. Broken by its kind: the key taken away, and put
    /// back as the kernel held it -- in the daemon's memory alone, never
    /// written anywhere.
    WireguardKeyed {
        /// The device.
        device: String,
    },
    /// A `WireGuard` device lets a peer in from `allowed`: the peer of `key`
    /// (base64, as `wg` prints it), or any peer where none; `exactly` where
    /// it may send from those prefixes and no other, else from each of them
    /// among its own. Broken by its kind: the peer taken away, and put back
    /// as the kernel held it.
    WireguardPeer {
        /// The device.
        device: String,
        /// The peer's public key; none for any peer.
        key: Option<String>,
        /// Whether its prefixes are these and no other.
        exactly: bool,
        /// The prefixes, each `<address>/<length>`.
        allowed: Vec<String>,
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
    /// This machine, a client of `network`, whose provider keeps its
    /// clients apart, says a device that reaches it directly there as an
    /// isolation leak (research network-isolation §6.5, roadmap M5.74):
    /// the journal catalogue's `isolation-leak`, said by the observer's
    /// present run.
    ///
    /// Asked of the machine itself, with a neighbour written where a
    /// device that reaches it directly leaves one -- in its neighbour table,
    /// under a hardware address of its own -- and the provider's address
    /// resolved, which the rule judges every other neighbour by: no device
    /// on a test's wire is bound to reach the machine before the claim is
    /// asked, and the claim is about what the machine says of one that
    /// does. Whether a switch keeps its ports apart is the wiring's, which
    /// a test's switch does not.
    IsolationLeakSaid {
        /// The network.
        network: String,
        /// The provider's address on it.
        provider: String,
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
        /// `wireguard/<network>` or `links/<name>`, and its UDP port.
        tunnels: Vec<(String, u16)>,
    },

    /// Every TCP listener of the running machine outside the test harness
    /// that listens on an address of a network it serves is at a port
    /// declared on a network it listens on (roadmap M3.170).
    ListenersDeclared {
        /// Each network the machine is on, by its name, what the machine is
        /// on it -- those it provides are the ones it serves -- and the TCP
        /// ports `openings` opens on it.
        networks: Vec<(String, NetworkRole, Vec<u16>)>,
    },

    /// The unit `unit` -- a service, a socket, a timer, a unit of any
    /// kind -- runs: its manager says it `active` (`ActiveState`). Asked of
    /// the manager with, for a service, how its last run ended, which a
    /// failure says in the program's own words (`docs/boot/testd.md`,
    /// `unit-active`).
    UnitActive {
        /// The unit, by its whole name: `<name>.service`, `<name>.socket`.
        unit: String,
    },

    /// The unit `unit`, of any kind, does not run: its manager says it
    /// anything but `active`, or has not loaded it -- [`Check::UnitActive`]
    /// negated, read of the same run (`docs/boot/testd.md`,
    /// `unit-inactive`).
    UnitInactive {
        /// The unit, by its whole name.
        unit: String,
    },

    /// The service `unit` was started again by its manager on its own
    /// (`Restart=`) never within the machine's boot: `NRestarts` nought at
    /// every ask, the counts the run made the manager forget carried
    /// (`docs/boot/testd.md`, `unit-steady`).
    UnitSteady {
        /// The unit, `<name>.service`.
        unit: String,
    },

    /// A socket the service `unit` made, or its socket unit holds for it,
    /// listens at `port` -- TCP in `LISTEN`, UDP bound and not connected
    /// -- on the machine, whatever network it serves or joins
    /// (`docs/boot/testd.md`, `unit-listens`).
    UnitListens {
        /// The unit, `<name>.service`.
        unit: String,
        /// The port.
        port: Port,
        /// The entry of `speaks` it follows from, as the file writes it:
        /// `http/8080`.
        declared: String,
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

    /// A claim whose probe an enforcer refuses on purpose -- a shell in a
    /// sandbox asking for a socket its unit may not open --, which says
    /// the refusal it provokes: asked like the claim inside it, and where
    /// that holds, the refusal it declares and made while it was asked is
    /// excused from `hardening:nothing_refused`, as a breaker's is (the
    /// coordinator's ruling of 2026-12-29 on denialsall's review, finding
    /// 2). Where none came, the claim fails: its probe was not refused as
    /// it says.
    Provoking {
        /// The refusal its probe provokes.
        provoked: crate::refusal::Provoked,
        /// The claim itself.
        claim: Box<Check>,
    },

    /// A claim asked once `unit`'s start is over -- no job queued for it,
    /// not activating -- as its manager's signals say, `within` seconds at
    /// most: what the boot holds back behind the wait for the clock is
    /// judged once, on the event it needs (docs/boot/testd.md).
    OnceStarted {
        /// The unit, by its whole name.
        unit: String,
        /// How long its start is waited for, in seconds.
        within: u32,
        /// The claim itself.
        claim: Box<Check>,
    },

    /// What this start wrote beside the image lies where the state model
    /// says a start writes: every path the root's writable layer held when
    /// the test's daemon started in this boot, before it asked anything --
    /// a file, a link, a
    /// directory with nothing in it, a removal -- below `/var` (the
    /// configuration's `state::WRITTEN`), at or below one of `declared` (its
    /// `state::BESIDE_VAR`), or one of a test image's own parts.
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
    /// `SystemFonts`, decision 0254 section 5), draw every substitute of
    /// the desktop image -- each script the engine draws, in each
    /// letterform a descriptor asks for -- in the face its table names
    /// (`atomos_pdf_font::substitute::DRAWN`), Han in its region's.
    FontScripts {
        /// The directory, `/usr/share/fonts`.
        directory: String,
    },
    /// The messages of a catalogue are, for a locale, the translations
    /// its upstream release gives them, as the C library looks each up:
    /// the directories `atomos_gettext::lookup_order` names for the
    /// locale under `/usr/share/locale`, the first catalogue of the domain
    /// that holds the message answering it (roadmap M12.36).
    Translated {
        /// The gettext domain: `gtk40`.
        domain: String,
        /// The upstream release whose translations are expected:
        /// `GTK 4.18.6`.
        release: String,
        /// The locale, as the configuration names it: `de_DE.UTF-8`.
        locale: String,
        /// The messages, each with its translation's digest.
        messages: Vec<Translated>,
    },
}

/// What a machine is on a network a [`Check::ListenersDeclared`] names:
/// the networks it provides are the ones it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkRole {
    /// It provides the network: its addresses, its names, its way out.
    Provider,
    /// It is a client of the network another provides.
    Consumer,
}

impl NetworkRole {
    /// The word a claim's line writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Consumer => "consumer",
        }
    }

    /// The role `word` writes, where it writes one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Some(match word {
            "provider" => Self::Provider,
            "consumer" => Self::Consumer,
            _ => return None,
        })
    }
}

/// One lookup a [`Check::Routed`] asks of the kernel, and what must answer
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAsked {
    /// The address the packet is for.
    pub destination: std::net::IpAddr,
    /// For a packet forwarded from a client: the link it arrives on, by
    /// name, and its source; none for one the machine sends itself.
    pub arriving: Option<(String, std::net::IpAddr)>,
    /// The firewall's mark it carries, which a rule asks by.
    pub mark: Option<u32>,
    /// The link it must leave by.
    pub leaves: String,
    /// The router it must go through, where it must go through one.
    pub via: Option<std::net::IpAddr>,
    /// The table of the route that must answer, where the claim says which,
    /// and its metric, where the claim says that too: a tunnel's route has
    /// the metric its writer gives it, which the claim leaves to it.
    pub found: Option<(u32, Option<u32>)>,
}

/// A message a [`Check::Translated`] asks, and the translation expected of
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translated {
    /// Its context (`msgctxt`), where it has one.
    pub context: Option<String>,
    /// The message (`msgid`).
    pub identifier: String,
    /// The SHA-256 of the translation its release gives it, in
    /// hexadecimal.
    pub sha256: String,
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
    /// The port it is asked on.
    pub port: u16,
    /// What it speaks once the handshake is made.
    pub speaks: Speaks,
    /// Whether the project declares an exception for the name
    /// (`cryptographic_exceptions`, `served:`), which lets a client of a
    /// classical key agreement in (D-20261227-2253-12): the server reads it
    /// from its machine's file, and the auditor, on a machine of its own, is
    /// told it here.
    pub excepted: bool,
}

impl TlsFrom {
    /// The word the claims file says [`TlsFrom::excepted`] by: `excepted`,
    /// or `strict` where the project declares no exception for the name.
    #[must_use]
    pub fn exception(&self) -> &'static str {
        if self.excepted { "excepted" } else { "strict" }
    }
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
    /// The router's resolver over TLS on port 853 (Q-634, RFC 7858), served
    /// by `atomos-resolver-tls`: met as its clients meet it, `dot` offered by
    /// ALPN, its key agreed as every TLS server's of the machine's.
    Dot,
}

impl Speaks {
    /// Every way a TLS server speaks.
    pub const ALL: [Self; 2] = [Self::Nts, Self::Dot];

    /// How the wire writes it: `nts`, `dot`.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Nts => "nts",
            Self::Dot => "dot",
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
    pub const fn written(self) -> &'static str {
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

/// A row of the machine's table of mounts ([`Check::MountsHeld`]): the
/// options each mount it holds for has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountHeld {
    /// The place.
    pub place: String,
    /// The mount at the place alone, or every mount at it and below it.
    pub reach: atomos_mounts::Reach,
    /// The file system's type the row holds for, as the kernel's table
    /// names it; `None` for any.
    pub kind: Option<String>,
    /// The mount's own options each such mount has: `nosuid`, `nodev`.
    pub options: Vec<String>,
}

/// Whom a name is asked of, as a program of this machine asks it
/// ([`Check::ResolvedHere`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolver {
    /// The resolver `/etc/resolv.conf` names first, over UDP on port 53,
    /// as the C library asks it.
    Told,
    /// A resolver over TLS on port 853 (RFC 7858), its certificate
    /// verified against the machine's store.
    OverTls {
        /// Its address.
        address: String,
        /// The name its certificate is to prove.
        name: String,
    },
}

/// A name, whom it is asked of, and the addresses one of which its answer
/// is to hold: what [`Check::ResolvedHere`] asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The name, asked for its IPv4 addresses (`A`).
    pub name: String,
    /// Whom it is asked of.
    pub of: Resolver,
    /// The addresses, one of which the answer is to hold.
    pub among: Vec<String>,
}

/// A lease on `network`, a network that is no way out, answers for no
/// more than it may (Q-330; finding acts-r5-1): the address it gave the
/// machine lies in the private ranges or in `range`, the subnet the
/// configuration says the network is numbered from, and that range is
/// no wider than the lease's own subnet; `away`, an address only a
/// default route leads to, and the router it leads to are answered by
/// the machine's first way out, `way_out` -- each asked of the kernel's
/// rules and tables as a packet would be -- or, on a machine with no
/// way out, `away` by no route at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseAside {
    /// The network the lease is on, by its link's name.
    pub network: String,
    /// The machine's first way out, by its link's name; none where it
    /// has none.
    pub way_out: Option<String>,
    /// An address only a default route leads to.
    pub away: std::net::IpAddr,
    /// The network's written range, where it says one.
    pub range: Option<atomos_ip_address::Prefix>,
    /// The machine's other networks learnt by DHCP that are no way out,
    /// by their links' names: the only links but its own that may
    /// answer its own subnet -- by a wider private route of theirs,
    /// asked first on today's NetworkManager path (decision 0137's note
    /// of 2026-12-31, G3, accepted until 12-netswitch).
    pub beside: Vec<String>,
    /// The networks the machine serves, by their links' names: a packet
    /// arriving on each, from a host of it, to the address only a
    /// default route leads to is forwarded by the way out -- or, with
    /// none, by no route.
    pub served: Vec<String>,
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
    /// The resolver it is asked of, where it is not this machine at its
    /// address on `on`: one beyond the machine, whose questions from
    /// `network` the firewall turns to the machine's own resolver
    /// (roadmap M5.61) -- so that only the machine's answer is the one
    /// asked for.
    pub at: Option<String>,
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
    /// The port it is asked on.
    pub port: u16,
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
    /// The identifier of the message the line is an instance of: by its
    /// `MESSAGE_ID`, or, for a message of atomos's catalogue, by the name
    /// a program of atomos's wrote at the head of its text
    /// (`atomos_journal::identity`).
    pub message_id: Option<String>,
    /// The severity the line is at, or more severe.
    pub severity: Option<atomos_journal::Priority>,
    /// Whether such a line is to be there -- else none is.
    pub logged: bool,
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
    /// running unit is asked, [`Check::UnitActive`].
    #[must_use]
    pub fn unit_active(unit: &str) -> Self {
        Self::UnitActive {
            unit: unit.to_owned(),
        }
    }

    /// That systemd does not hold `unit` active -- stopped, failed, or never
    /// started: [`Check::UnitInactive`], [`Check::unit_active`] negated.
    #[must_use]
    pub fn unit_not_active(unit: &str) -> Self {
        Self::UnitInactive {
            unit: unit.to_owned(),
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
            Self::Provoking { claim, .. } | Self::OnceStarted { claim, .. } => claim.body_mut(),
            _ => None,
        }
    }

    /// The claim asked: the one inside a claim about what is not built,
    /// inside one that says the refusal it provokes, or inside one asked
    /// once a unit's start is over -- through each, where one is inside
    /// another --, and itself where it is none of them.
    #[must_use]
    pub fn inside(&self) -> &Self {
        match self {
            Self::Unbuilt { claim, .. } => claim.0.inside(),
            Self::Provoking { claim, .. } | Self::OnceStarted { claim, .. } => claim.inside(),
            check => check,
        }
    }
}

/// What a [`Check::MemoryShare`] measures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shared {
    /// The bytes a file holds as a number: a block device's size, a
    /// control group's bound -- an absolute path.
    File(String),
    /// The writable layer the root lies under: `/` an overlay, by the
    /// magic number statfs(2) says, of the size the kernel answers for it
    /// -- its fragments times their size, statvfs(3).
    Upper,
}

impl Shared {
    /// The word of [`Self::Upper`].
    const UPPER: &str = "upper";

    /// The word the claim is written with: `upper`, or the file's path.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::File(path) => path,
            Self::Upper => Self::UPPER,
        }
    }

    /// What `word` names: `upper`, or an absolute path.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        if word == Self::UPPER {
            Some(Self::Upper)
        } else {
            word.starts_with('/').then(|| Self::File(word.to_owned()))
        }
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
            Self::Host(name) => ["host", name],
            Self::Device(class) => ["device", class],
        }
    }

    /// What a name is made with where `whose` is `host` or `device`.
    #[must_use]
    pub fn read(whose: &str) -> Option<fn(String) -> Self> {
        match whose {
            "host" => Some(Self::Host),
            "device" => Some(Self::Device),
            _ => None,
        }
    }
}

/// What a link is to be for a [`Check::LinkHeld`] to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkLayer {
    /// Its carrier up: the kernel's `IFF_LOWER_UP`.
    Carrier,
    /// A PPP session's: the kernel's link type `ARPHRD_PPP`.
    Session,
}

impl LinkLayer {
    /// Every layer a link is held to.
    pub const ALL: [Self; 2] = [Self::Carrier, Self::Session];

    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Carrier => "carrier",
            Self::Session => "session",
        }
    }

    /// The layer `word` names, where it names one.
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
    /// This IPv4 address with this prefix, as the schema writes it:
    /// `10.0.0.1/24`, which `10.0.0.1/2` is not.
    Exactly(String),
}

impl Addressed {
    /// The word of [`Self::Global`].
    const GLOBAL: &str = "global";
    /// The word of [`Self::Nothing`].
    const NOTHING: &str = "none";

    /// The word the claim is written with: `global`, `none`, or the address.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::Global => Self::GLOBAL,
            Self::Nothing => Self::NOTHING,
            Self::Exactly(address) => address,
        }
    }

    /// What `word` says: `global`, `none`, or any other word as the
    /// address, which the daemon holds to its form where it asks.
    #[must_use]
    pub fn read(word: &str) -> Self {
        match word {
            Self::GLOBAL => Self::Global,
            Self::NOTHING => Self::Nothing,
            address => Self::Exactly(address.to_owned()),
        }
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
    /// A character device: a node of the kernel's, such as ZFS's
    /// `/dev/zfs`, and no file laid in its place.
    CharacterDevice,
}

impl PathKind {
    /// Every kind of path.
    pub const ALL: [Self; 4] = [
        Self::Anything,
        Self::File,
        Self::Directory,
        Self::CharacterDevice,
    ];

    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Anything => "anything",
            Self::File => "file",
            Self::Directory => "directory",
            Self::CharacterDevice => "character-device",
        }
    }

    /// The kind `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }
}

/// What a [`Check::SliceUnitsHold`] holds:
/// every service a unit file places in `slice` or a slice beneath it
/// (`<slice's name>-*.slice`) that runs, starts or waits for its restart --
/// a transient unit is none --, and the stand-in `stand_in` starts there
/// where it names one, holds its resource control's `property` at `value`,
/// as its manager says it over D-Bus (`systemd.resource-control(5)`, a
/// number systemd says as `t`), and, where it has a control group, the
/// group's `file` holds `value` too; and `slice` enables `controller` below
/// it, its group's `cgroup.subtree_control` naming it. Each stated as data,
/// so that another claim on a unit's resource control is the same kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceUnits {
    /// The slice, as systemd names its unit: `workload.slice`.
    pub slice: String,
    /// The controller the slice enables below it, whose file `file` is:
    /// `cpu`.
    pub controller: String,
    /// The property, as systemd names it: `CPUWeight`.
    pub property: String,
    /// The value every unit holds it at, and its group's `file`.
    pub value: u64,
    /// The file of each unit's control group that holds the value:
    /// `cpu.weight`.
    pub file: String,
    /// The unit the daemon starts in the slice while it asks, so that a
    /// slice with no unit of its own is asked too; none for none.
    pub stand_in: Option<StandIn>,
}

/// The unit a [`SliceUnits`] claim starts while it is asked, as a unit
/// placed in its slice is started: a service of the daemon's own that
/// sleeps, killed with `SIGKILL`, stopped once the claim is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandIn {
    /// Its name, a service's: `atomos-layers-upper.service`.
    pub unit: String,
    /// The directives it is started with, each its name and its value, as
    /// a unit placed there says them (the configuration's layer's
    /// placement): `Slice=workload.slice`, `CPUWeight=100`.
    pub placement: Vec<(String, String)>,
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
