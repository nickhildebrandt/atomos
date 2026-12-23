// SPDX-License-Identifier: Apache-2.0

//! What a claim asks: how much it proves, and the kind of check with what
//! the kind needs, as the build derives it and the daemon answers it.

use atomos_port::Port;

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
    /// proxy answers them -- its SYN-ACK offers no window, which a listening
    /// socket's does, and the window scale `scale` -- and keeps no client of
    /// the prober's own out.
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
    /// a frame with a VLAN tag and an ordinary one through -- and says what
    /// a frame costs it.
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
    /// With the ingress program held back from `interface` -- its network's
    /// unit started again and held in its start, so that it attaches
    /// nothing -- the network's Kea does not run, every other network's
    /// runs on undisturbed; and once the unit attaches again, the network's
    /// Kea holds a packet socket there again (decision 0086).
    DhcpHeldBack {
        /// The interface, a network's that Kea serves.
        interface: String,
        /// The script, run by `sh -c` as root, that holds the program back
        /// from it: written where the breakers' drop-ins are, the one place
        /// a unit's section is laid over a machine under test.
        holding: String,
        /// The script that releases it again.
        releasing: String,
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
    /// The reader of the machine's hardware, `unit`, started again -- a
    /// oneshot, which ends before it is asked -- ends well, and its record
    /// at `record` is what the same reader reads of the machine outside the
    /// unit's confinement, line for line (decision 0099): the confinement
    /// hides nothing the reader needs, whatever version of the machine's is
    /// proven or not, and the unit holds the machine to what the version
    /// that runs needs where one is.
    HardwareSeen {
        /// The reader's unit.
        unit: String,
        /// Where it records what it read.
        record: String,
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
    /// A client on `network` asking DHCP for the name `name` -- its first
    /// label, which the network qualifies -- is not given it: the
    /// network's resolver answers `name` with none of that client's
    /// addresses, whether `name` is the one the network qualifies the label
    /// to or another, such as a public name under the instance's domain.
    /// Where it has a `holder`, that client asked for it first, and keeps
    /// it while its lease lasts.
    ///
    /// Asked as a client asks, from hardware addresses of the prober's own
    /// (the configuration's `ASKING`), each lease given back after: what a client is named is
    /// what the router does, and nothing its files say.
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
    /// -- `ssh-audit` for `ssh`, the TLS checker for a server by its name -- finds
    /// nothing weak; or, where not `answered`, finds something.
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
    /// `network` by `ssh-audit`, has nothing that tool counts weak: no key
    /// exchange, cipher, MAC or host key it fails or warns about (Q-144).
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
    /// offers it, and X25519 with one that does not -- the keys of its clock
    /// held to X25519, which their software in Debian 13 agrees instead
    /// (decision 0066), as [`Speaks`] says; no suite with a short tag, no
    /// group under 128 bits; a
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

    /// Nothing the machine sent on its wires is plaintext but what is so by
    /// protocol -- DHCP, DNS, NTP -- and what an operator's own port opened as
    /// it is speaks (round 14's security scan).
    ///
    /// Asked by the run that captured every frame of the machine's cards, of
    /// the capture, once every round is over: neither daemon sees the wires.
    WiresEncrypted,

    /// No file under this directory matches the shape of private key material.
    NoPrivateKeyMaterial {
        /// Absolute path inside the image to search.
        root: String,
    },

    /// A claim about something the configuration says and nothing builds
    /// yet: asked like any other, and where it does not hold, said to be not
    /// built -- with why -- rather than failed. A person testing an image
    /// cannot be asked to know what is missing, and a claim that only ever
    /// fails for a known reason hides the one that fails for another.
    Unbuilt {
        /// What is not built, and where it is decided.
        why: String,
        /// The claim itself, of any other kind ([`Check::unbuilt`] makes
        /// one).
        claim: Bare,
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
}

/// What a TLS server speaks once its handshake is made, which decides how a
/// client meets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaks {
    /// The keys of a clock: chrony's NTS key exchange (RFC 8915), met by its
    /// handshake alone, and its key held to X25519, which `GnuTLS` 3.8.9
    /// agrees for want of the hybrid (decision 0066).
    Nts,
}

impl Speaks {
    /// Every way a TLS server speaks.
    pub const ALL: [Self; 1] = [Self::Nts];

    /// Its word, as a claim's line writes it: `nts`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Nts => "nts",
        }
    }

    /// The way `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|speaks| speaks.word() == word)
    }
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

    /// Its word, as a claim's line writes it: `made-up`, `spoofed-source` or
    /// `double-tagged`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::MadeUp => "made-up",
            Self::SpoofedSource => "spoofed-source",
            Self::DoubleTagged => "double-tagged",
        }
    }

    /// The manner `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|flood| flood.word() == word)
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
    /// The status it is to be answered with.
    pub status: u16,
    /// A text it is to hold.
    pub contains: Option<String>,
    /// How long it is given, in seconds.
    pub seconds: u32,
    /// Whether it is to be answered so -- else answered, but with another
    /// status or without the text.
    pub answered: bool,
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
    /// Whether the certificate is to be trusted -- else served, and
    /// trusted by neither root.
    pub answered: bool,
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

impl Check {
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
