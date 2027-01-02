// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke. A start whose round is deferred reads it first,
//! until it asks that round: the machine's claims asked once another machine
//! that answers for some of them stands ([`deferred`]).

use std::io::BufRead;
use std::time::Duration;

/// The port the harness asks on: QEMU's `virtserialport` of this name, which
/// udev links here.
pub(crate) const PORT: &str = concat!(
    "/dev/virtio-ports/",
    atomos_namespace::reverse_domain!("testd")
);

/// How long to wait before reading again where the harness's end is not
/// there: nobody connected yet, or gone and coming back.
const AGAIN: Duration = Duration::from_millis(200);

/// What a line on the port asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `ask`: every claim answered again, a round of its own.
    Round,
    /// `break`: the breaking run, on a boot that asks for one.
    Breaking,
    /// `break <id>`: one claim broken.
    Break(String),
    /// `mend <id>`: one claim mended.
    Mend(String),
    /// `ask <id>`: one claim asked, once.
    Ask(String),
    /// `beyond <id>`: to the prober, a certificate's horizon asked one
    /// second past the last instant it lasts -- the breaking run's.
    Beyond(String),
    /// `reboot`: the machine started again, cleanly -- what a disturbance
    /// asks of it before a round (Q-187).
    Reboot,
    /// `alone`: the machine started again as [`Command::Reboot`] does, its
    /// next start marked as one whose cluster's other members are gone, so
    /// that it asks none of the cluster's claims (decision 0148, amended
    /// 2026-12-27; `crate::alone`).
    Alone,
    /// `state <unit>`: the unit's state as systemd says it, `ActiveState` --
    /// what the harness reads of k3s while its cluster's other members are
    /// gone, and once one is back.
    State(String),
    /// `ready <unit>`: the unit's start waited for, systemd's word that it
    /// started, as long as a claim that takes the voter waits -- what the
    /// harness waits for of k3s once a member of its cluster is back.
    Ready(String),
    /// `quorum`: whether the other voters of this server's etcd keep the
    /// cluster's quorum without it, waited for as long as a claim that takes
    /// the voter waits, and whole whatever a wait before it came to
    /// (decision 0148, amended 2026-12-26) -- what the disturbance that
    /// stops another member asks once it goes on.
    Quorum,
    /// `at <network> <address>`: the machine is at another address on that
    /// network from now on -- told the prober after a disturbance, as a
    /// session dialled again is handed the next address (Q-187).
    At(String, std::net::Ipv4Addr),
    /// `gone <service>`: what the prober serves of the world, taken away --
    /// a disturbance (Q-187).
    Gone(Service),
    /// `back <service>`: and given back.
    Back(Service),
    /// What is asked of the leases the prober's DHCP servers hand: how
    /// they answer from now on (`lease <carrier>`), or that one on a
    /// network be lost (`lost <network>`) -- [`Leased`].
    Lease(Leased),
    /// `full`: each place the machine writes to filled until a write is
    /// refused, held a moment, and emptied -- a disturbance (Q-265).
    Full,
    /// `air off`, `air on`: the access points the machine's own daemon
    /// stands for, taken off the air and put back -- a disturbance of a
    /// machine that joins a WLAN.
    Aired(bool),
    /// `way <address>`: which of the machine's ways out a packet to
    /// `address` leaves by, and whether the world answers there -- asked
    /// while one way out fails and is back (Q-272, multi-WAN).
    Way(std::net::Ipv4Addr),
    /// `sample`: the machine's resources sampled from now, every ten
    /// minutes of its own -- the long run's (Q-266, roadmap M0.138).
    Sample,
    /// `endured`: the sampling stopped, and each resource judged by its
    /// slope.
    Endured,
    /// `reloaded <name>`: the resolver reloaded, and whether it answers
    /// the name of a lease the prober keeps as it did before, once
    /// systemd's reload of the service that names the leases is done
    /// (`networks:lease_names_reloaded`).
    Reloaded(String),
    /// `unrule <network> <rule>`: of the profile of a network that is no
    /// way out, the rule named -- `r0` or `range` -- taken away from its
    /// device live, the others left (the study leasewayout's breakers).
    Unrule(String, crate::routes::Unruled),
    /// `unroute <network>`: the routes its profile adds taken away from its
    /// device live, its lease's left: a breaker's own, so that what is
    /// asked next is answered by the lease's alone.
    Unroute(String),
    /// `rule <network>`: its profile brought up again, every rule and every
    /// route of it back.
    Rule(String),
    /// `up-first <network>`: its profile and the way out's taken down, and
    /// the one of the network that is no way out brought up before the way
    /// out's -- an order the machine's start does not promise.
    UpFirst(String),
    /// `lookup <destination>`, or `lookup <destination> <link> <source>`:
    /// the route the kernel finds for a packet the machine sends there, or
    /// that arrives on the link from the source -- `-` for a host of the
    /// link's own subnet -- to be forwarded: a measurement's.
    Lookup(std::net::IpAddr, Option<(String, Option<std::net::IpAddr>)>),
    /// What the machine holds, read out.
    ReadOut(ReadOut),
    /// `coverage <unit>`, and after a tab each place of the project's files:
    /// the code coverage of a service of the machine's own of its scripts
    /// there, in a coverage run -- the service stopped, what its runtime
    /// wrote converted and answered (decision 0277 §9).
    Coverage(atomos_test_world::coverage::Ask),
    /// `woken <unit> <seconds>`: what the unit's processes were woken for
    /// over that span of the machine's own time -- asked of the health watch
    /// on an idle router (measurement 0373) -- which the daemon answers
    /// itself once the span is out.
    Woken(String, u64),
    /// A test's step's: [`Stepping`] answers it.
    Step(StepCommand),
    /// `open <app id> <name>`: the app opened as a person opens it -- its
    /// name typed into the overview's search, on an image whose fitting
    /// `road` makes the daemon the session's test agent -- and the moments
    /// to its window shown and what it holds said (D-20261227-1526-4).
    Open {
        /// The app's id, its window's.
        id: String,
        /// The name typed, which may hold spaces.
        name: String,
    },
    /// `abandon <key>`: the key held on a virtual keyboard by a program of
    /// the daemon's own, killed while it is down, and how it ended said
    /// ([`crate::opening::abandon`]).
    Abandon(String),
    /// `flow <network> <name>`: to the prober, an echo sent every second
    /// through the tunnel of the device it stands as, `name` of `network`,
    /// to the machine's address there, from now until `flowed` -- traffic
    /// running over the device's open tunnel across what is done to the
    /// machine meanwhile, the tunnel never asked for a handshake
    /// (02-removedpeer; `crate::probe::flowing`).
    Flow(Device),
    /// `flowed <network> <name>`: that flow stopped, and which of its
    /// echoes were answered.
    Flowed(Device),
    /// `awaited <network> <name> <from> <seconds>`: the first echo of that
    /// flow numbered `from` or later that is answered, waited for as long
    /// as the seconds say -- whether the device's tunnel carries traffic
    /// again, the flow left running.
    Awaited(Awaited),
}

/// A device the prober stands as, as a line names it: its network, then
/// its name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Device {
    /// The network it joins.
    pub(crate) network: String,
    /// Its name there.
    pub(crate) name: String,
}

impl Device {
    /// The device `rest` names -- a network and a name, a space between,
    /// neither empty nor holding a space -- where it names one.
    fn named(rest: &str) -> Option<Self> {
        let (network, name) = rest.split_once(' ')?;
        let word = |word: &str| !word.is_empty() && !word.contains(char::is_whitespace);
        (word(network) && word(name)).then(|| Self {
            network: network.to_owned(),
            name: name.to_owned(),
        })
    }
}

/// What `awaited` asks of a flow ([`Command::Awaited`]): the device it
/// runs through, the number of the first echo an answer to which counts,
/// and how many seconds an answer is waited for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Awaited {
    /// The device the flow runs through.
    pub(crate) device: Device,
    /// The first echo's number that counts.
    pub(crate) from: u32,
    /// How many seconds an answer is waited for.
    pub(crate) within: u64,
}

impl Awaited {
    /// What `rest` asks -- a device ([`Device::named`]), a number and a
    /// count of seconds, a space between each, and nothing else -- where it
    /// asks it.
    fn named(rest: &str) -> Option<Self> {
        let mut words = rest.split(' ');
        let (network, name, from, within) =
            (words.next()?, words.next()?, words.next()?, words.next()?);
        if words.next().is_some() {
            return None;
        }
        Some(Self {
            device: Device::named(&format!("{network} {name}"))?,
            from: from.parse().ok()?,
            within: within.parse().ok()?,
        })
    }
}

/// The command of a line of the flows' (02-removedpeer): `word` and what
/// follows it, `rest`.
fn flowing(word: &str, rest: &str) -> Option<Command> {
    match word {
        "flow" => Device::named(rest).map(Command::Flow),
        "flowed" => Device::named(rest).map(Command::Flowed),
        _ => Awaited::named(rest).map(Command::Awaited),
    }
}

/// What a line asks of the leases the prober's DHCP servers hand
/// ([`Command::Lease`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Leased {
    /// `lease <carrier>`: the DHCP servers of the prober answer with routes
    /// of their own aimed at what the machine's tunnels carry, by the
    /// option the carrier names -- `lease plain` as at first, `lease site`
    /// a network's site alone where it is no way out -- once the machine
    /// renewed its lease from them (attack-r7-1, finding acts-r5-1).
    Answering(crate::dhcp::Leasing),
    /// `lost <network>`: the prober waits until the machine, its lease on
    /// that network lost, asks the DHCP server there for one anew (the
    /// study leasewayout's G1, breaker 3).
    Lost(String),
}

/// What the machine holds that a line asks it to read out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOut {
    /// `tracked`: how many connections the kernel's table holds, and how
    /// many it may -- asked before and after the prober floods the machine
    /// (measurement 0097).
    Tracked,
    /// `memory`: what each part of the machine held at most -- each unit's
    /// peak, the ARC's counters, the kernel's account -- read once a test
    /// asked everything of it (decision 0099).
    Memory,
    /// `network`: what the network holds at a moment -- the connection
    /// table's counts, the firewall's ruleset with its counters and its
    /// sets' elements, the neighbours -- read as the prober says a claim it
    /// asked across the machine failed.
    Network,
    /// `routes`: every IPv4 route the kernel holds that forwards, of every
    /// table -- asked by the `routes` disturbance once a lease's hostile
    /// routes are to be in, and once a peer is let in from more than its
    /// link carries (attack-r7-1).
    Routes,
}

/// What a line asks for among a test's steps (decision 0277 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StepCommand {
    /// `mark`: where the journal ends now, kept -- taken just before an act
    /// among a test's steps, so that a step's `journal` asked after it
    /// reads the lines logged since.
    Mark,
    /// `restart <unit>`: the unit restarted, as `systemctl restart` restarts
    /// it -- an act among a test's steps.
    Restart(String),
}

/// What the daemon keeps of a test's steps between the lines that ask them
/// (decision 0277 §3): where the journal ended at the last mark.
#[derive(Debug, Default)]
pub(crate) struct Stepping {
    marked: Option<String>,
}

impl Stepping {
    /// Where the journal ended at the last mark that found its end: what a
    /// step's `journal` asked after it reads from. None before the first.
    pub(crate) fn marked(&self) -> Option<&str> {
        self.marked.as_deref()
    }

    /// The line that answers `command`: the journal's end read by
    /// `journalctl` and kept, `TESTD marked`; the unit restarted by
    /// `restart`, `TESTD restarted <unit>` -- each with why not after a tab,
    /// where it was not. A mark that could not be read keeps the one before.
    pub(crate) fn answered(
        &mut self,
        command: StepCommand,
        journalctl: &str,
        restart: &dyn Fn(&str) -> Result<(), String>,
    ) -> String {
        let (said, came) = match command {
            StepCommand::Mark => (
                "TESTD marked".to_owned(),
                crate::journal::cursor(journalctl, crate::answer::PATIENCE)
                    .map(|cursor| self.marked = Some(cursor)),
            ),
            StepCommand::Restart(unit) => {
                let came = restart(&unit);
                (format!("TESTD restarted {unit}"), came)
            }
        };
        match came {
            Ok(()) => said,
            Err(why) => format!("{said}\t{why}"),
        }
    }
}

/// What of the world the prober serves that a disturbance takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    /// `dhcp`: the servers that hand the machine its address where it joins
    /// a network by DHCP.
    Dhcp,
    /// `dns`: the world's resolvers, and the one each such network names.
    Dns,
}

impl Service {
    /// Its word on the line.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Dns => "dns",
        }
    }
}

/// What the daemon prints for `asked` where its answer is one call that
/// needs nothing of the round -- what the machine holds, read out from
/// `from` (its network and its parts, as `crate::program::read_out` reads
/// them), a service's code coverage, an app opened on the machine `at`
/// shows ([`crate::opening`]) -- each line ended. Nothing for every command
/// the daemon answers itself -- a round, a claim broken, mended or asked,
/// the machine rebooted, its cluster's quorum asked, filled or taken off
/// the air, a way out asked -- or the prober's alone.
pub(crate) fn answered(
    asked: &Command,
    from: (
        &crate::network_state::Network<'_>,
        &crate::memory::Machine<'_>,
    ),
    at: &crate::opening::Places<'_>,
) -> String {
    match asked {
        Command::ReadOut(readout) => format!("{}\n", crate::program::read_out(*readout, from)),
        // At the end of a coverage run: the service stopped, and what its
        // runtime wrote answered (decision 0277 §9), a line of the answer
        // each.
        Command::Coverage(ask) => format!("{}\n", crate::coverage::answer(ask)),
        // An app opened as a person opens it, its moments and what it holds
        // said (D-20261227-1526-4).
        Command::Open { id, name } => format!("{}\n", crate::opening::open(id, name, at)),
        // A program ended while its key is down (roadmap M22.709).
        Command::Abandon(key) => format!(
            "{}\n",
            crate::opening::abandon(key, at, crate::opening::HOLDING)
        ),
        Command::Round
        | Command::Breaking
        | Command::Break(_)
        | Command::Mend(_)
        | Command::Ask(_)
        | Command::Beyond(_)
        | Command::Reboot
        | Command::Alone
        | Command::State(_)
        | Command::Ready(_)
        | Command::Quorum
        | Command::At(..)
        | Command::Gone(_)
        | Command::Back(_)
        | Command::Lease(_)
        | Command::Full
        | Command::Aired(_)
        | Command::Way(_)
        | Command::Unrule(..)
        | Command::Unroute(_)
        | Command::Rule(_)
        | Command::UpFirst(_)
        | Command::Lookup(..)
        | Command::Woken(..)
        | Command::Step(_)
        | Command::Flow(_)
        | Command::Flowed(_)
        | Command::Awaited(_)
        // Answered before: by the long run's sampling, and a lease's name
        // answered still once the resolver was reloaded, asked once the
        // prober holds it (decision 0076).
        | Command::Sample
        | Command::Endured
        | Command::Reloaded(_) => String::new(),
    }
}

/// What `word`, one that names a network that is no way out first --
/// `unrule`, `unroute`, `rule`, `up-first` or `lost` --, asks with `rest` after it.
fn of_a_network(word: &str, rest: &str) -> Option<Command> {
    let (network, more) = rest
        .split_once(' ')
        .map_or((rest, None), |(network, more)| (network, Some(more)));
    if network.is_empty() {
        return None;
    }
    let network = network.to_owned();
    match (word, more) {
        ("unrule", Some(rule)) => Some(Command::Unrule(
            network,
            crate::routes::Unruled::named(rule)?,
        )),
        ("unroute", None) => Some(Command::Unroute(network)),
        ("rule", None) => Some(Command::Rule(network)),
        ("up-first", None) => Some(Command::UpFirst(network)),
        ("lost", None) => Some(Command::Lease(Leased::Lost(network))),
        _ => None,
    }
}

/// What `lookup`, with `rest` after it, asks: a destination alone, or a
/// destination, the link a packet arrives on and its source -- `-` for a
/// host of the link's own subnet.
fn looked_up(rest: &str) -> Option<Command> {
    match rest.split(' ').collect::<Vec<_>>()[..] {
        [destination] => Some(Command::Lookup(destination.parse().ok()?, None)),
        [destination, arriving, source] if !arriving.is_empty() => Some(Command::Lookup(
            destination.parse().ok()?,
            Some((
                arriving.to_owned(),
                if source == "-" {
                    None
                } else {
                    Some(source.parse().ok()?)
                },
            )),
        )),
        _ => None,
    }
}

/// What `line` asks for, if anything: a word, and an id after it where the
/// word takes one.
pub(crate) fn command(line: &str) -> Option<Command> {
    let line = line.trim_end_matches('\r');
    match line.split_once(' ') {
        None => match line {
            "ask" => Some(Command::Round),
            "break" => Some(Command::Breaking),
            "reboot" => Some(Command::Reboot),
            atomos_test_world::answer::ALONE => Some(Command::Alone),
            "quorum" => Some(Command::Quorum),
            "full" => Some(Command::Full),
            "tracked" => Some(Command::ReadOut(ReadOut::Tracked)),
            "memory" => Some(Command::ReadOut(ReadOut::Memory)),
            "network" => Some(Command::ReadOut(ReadOut::Network)),
            crate::routes::ROUTES => Some(Command::ReadOut(ReadOut::Routes)),
            "mark" => Some(Command::Step(StepCommand::Mark)),
            "sample" => Some(Command::Sample),
            "endured" => Some(Command::Endured),
            _ => None,
        },
        Some(("way", address)) => Some(Command::Way(address.parse().ok()?)),
        Some((word @ ("unrule" | "unroute" | "rule" | "up-first" | "lost"), rest)) => {
            of_a_network(word, rest)
        }
        Some(("lookup", rest)) => looked_up(rest),
        Some(("woken", rest)) => {
            let (unit, seconds) = rest.split_once(' ')?;
            if !crate::woken::named(unit) {
                return None;
            }
            Some(Command::Woken(
                unit.to_owned(),
                crate::woken::span(seconds)?,
            ))
        }
        Some(("at", rest)) => {
            let (network, address) = rest.split_once(' ')?;
            if network.is_empty() || network.contains(char::is_whitespace) {
                return None;
            }
            Some(Command::At(network.to_owned(), address.parse().ok()?))
        }
        Some((atomos_test_world::answer::LEASE, word)) => crate::dhcp::Leasing::named(word)
            .map(|leasing| Command::Lease(Leased::Answering(leasing))),
        Some(("open", rest)) => {
            let (id, name) = rest.split_once(' ')?;
            if id.is_empty() || name.trim().is_empty() {
                return None;
            }
            Some(Command::Open {
                id: id.to_owned(),
                name: name.to_owned(),
            })
        }
        Some((word @ ("flow" | "flowed" | "awaited"), rest)) => flowing(word, rest),
        Some(("air", "off")) => Some(Command::Aired(false)),
        Some(("air", "on")) => Some(Command::Aired(true)),
        Some((word @ ("gone" | "back"), service)) => {
            let service = match service {
                "dhcp" => Service::Dhcp,
                "dns" => Service::Dns,
                _ => return None,
            };
            Some(if word == "gone" {
                Command::Gone(service)
            } else {
                Command::Back(service)
            })
        }
        Some((atomos_test_world::coverage::WORD, _)) => {
            atomos_test_world::coverage::read_ask(line).map(Command::Coverage)
        }
        Some((word, id)) if !id.is_empty() && !id.contains(char::is_whitespace) => {
            let id = id.to_owned();
            match word {
                "break" => Some(Command::Break(id)),
                "mend" => Some(Command::Mend(id)),
                "ask" => Some(Command::Ask(id)),
                "beyond" => Some(Command::Beyond(id)),
                "restart" => Some(Command::Step(StepCommand::Restart(id))),
                atomos_test_world::answer::STATE => Some(Command::State(id)),
                atomos_test_world::answer::READY => Some(Command::Ready(id)),
                "abandon" => Some(Command::Abandon(id)),
                "reloaded" => Some(Command::Reloaded(id)),
                _ => None,
            }
        }
        Some(_) => None,
    }
}

/// Whether whoever runs the machine gave the daemon a line.
pub(crate) fn present() -> bool {
    std::fs::metadata(PORT).is_ok()
}

/// The daemon's end of its line: the port, read a whole line at a time.
///
/// The port is opened once and kept open: closing the guest's end throws
/// away what arrived in it meanwhile, and a harness that connects while it
/// is closed again would lose its first line -- a breaking run waiting for
/// an answer to a line nobody read. A start whose round is deferred
/// ([`deferred`]) opens it before its round and hands it on to [`serve`].
pub(crate) struct Line<R> {
    /// The port, or a test's stand-in for it.
    port: R,
    /// What was read of a line not yet ended.
    begun: String,
}

impl<R: BufRead> Line<R> {
    /// A line read from `port`.
    pub(crate) const fn over(port: R) -> Self {
        Self {
            port,
            begun: String::new(),
        }
    }

    /// The next whole line, without its end, once it has come -- a line
    /// begun kept across a read that found the port ended, as a port with
    /// nobody on the other end reads, or failed, after which `again` says
    /// whether to read again: none once it says not to. The daemon's own
    /// pause ([`pause`]) never says so, so on a machine a line is read for
    /// as long as the machine runs; only a test's port is given up.
    pub(crate) fn next(&mut self, again: impl Fn() -> bool) -> Option<String> {
        loop {
            match self.port.read_line(&mut self.begun) {
                Ok(0) | Err(_) => {
                    if !again() {
                        return None;
                    }
                }
                Ok(_) if self.begun.ends_with('\n') => {
                    let line = self.begun.trim_end_matches('\n').to_owned();
                    self.begun.clear();
                    return Some(line);
                }
                Ok(_) => {}
            }
        }
    }
}

/// The port of the line ([`PORT`]) opened, as soon as `virtio_console` lets
/// it be; none where whoever runs the machine gave the daemon no line.
pub(crate) fn opened() -> Option<Line<std::io::BufReader<std::fs::File>>> {
    opened_at(std::path::Path::new(PORT))
}

/// The port at `port` opened, as [`opened`] opens the line's.
fn opened_at(port: &std::path::Path) -> Option<Line<std::io::BufReader<std::fs::File>>> {
    if std::fs::metadata(port).is_err() {
        return None;
    }
    let port = loop {
        if let Ok(port) = std::fs::File::open(port) {
            break port;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the port opened again after a refused open: virtio_console refuses a port \
                      another opener holds or one not yet set up, and says nothing when it may \
                      be opened"
        )]
        std::thread::sleep(AGAIN);
    };
    Some(Line::over(std::io::BufReader::new(port)))
}

/// What runs between two reads of a port found ended: a pause, so that the
/// harness's end can come back, and then read again, for as long as the
/// machine runs.
pub(crate) fn pause() -> bool {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/polls.tsv): a poll of the harness's end of the port coming back; the event \
                  would be the SIGIO virtio_console sends when the host opens its \
                  end (F_SETOWN, O_ASYNC)"
    )]
    std::thread::sleep(AGAIN);
    true
}

/// Whether the start's round was deferred until the line asked it
/// (docs/boot/testd.md, "Asked on its line"), and the line it was asked
/// on, to be served on: where `told` -- the test handed the machine under
/// test the credential `atomos.deferred`, and its line, opened only then,
/// is `line` -- the daemon says `TESTD deferred until asked` and reads it
/// until `ask`, saying of each other line before it that it is not done,
/// then `TESTD round 1`, which begins the start's round as `TESTD round 2`
/// begins the next. Told with no line, it says that the round is made at
/// once. Each line is said by `say`; `again` says whether to read again
/// after a read that found the port ended ([`Line::next`]). A line given up
/// before `ask` makes the round at once as well, and says so -- which only a
/// test's port is: the daemon's own pause ([`pause`]) never gives its line
/// up, so on a machine the deferral waits for `ask` as long as the machine
/// runs.
pub(crate) fn deferred<R: BufRead>(
    told: bool,
    line: Option<Line<R>>,
    again: impl Fn() -> bool,
    say: &dyn Fn(&str),
) -> (bool, Option<Line<R>>) {
    if !told {
        return (false, line);
    }
    let Some(mut line) = line else {
        say("TESTD deferred\tno line to be asked on: the round is made at once");
        return (false, None);
    };
    say("TESTD deferred until asked");
    loop {
        let Some(read) = line.next(&again) else {
            say("TESTD deferred\tthe line ended before it asked: the round is made at once");
            return (false, None);
        };
        if command(&read) == Some(Command::Round) {
            break;
        }
        say(&format!(
            "TESTD deferred\t{read:?} not done: the start's round is asked first"
        ));
    }
    say("TESTD round 1");
    (true, Some(line))
}

/// Hand every command read from `line` -- or from the port, opened here,
/// where none is given ([`opened`]) -- to `handle`, for as long as the
/// machine runs, a pause between reads of a port found ended ([`pause`]);
/// at once, where there is no port.
pub(crate) fn serve(
    line: Option<Line<std::io::BufReader<std::fs::File>>>,
    handle: impl FnMut(Command),
) {
    hand_on(line.or_else(opened), pause, handle);
}

/// Hand every command read from `line` to `handle`, for as long as it is
/// read ([`Line::next`], `again` after a read of a port found ended); at
/// once, where there is none.
fn hand_on<R: BufRead>(
    line: Option<Line<R>>,
    again: impl Fn() -> bool,
    mut handle: impl FnMut(Command),
) {
    let Some(mut line) = line else {
        return;
    };
    while let Some(read) = line.next(&again) {
        if let Some(asked) = command(&read) {
            handle(asked);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Awaited, Command, Device, Leased, Line, ReadOut, Service, StepCommand, Stepping, command,
        deferred,
    };

    /// A port as the harness's end makes it: each read answers the next of
    /// what it was given -- bytes, nothing where the other end is gone, a
    /// failure -- and nothing once all is read.
    struct Port(std::collections::VecDeque<std::io::Result<&'static [u8]>>);

    impl std::io::Read for Port {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                Some(Ok(bytes)) => {
                    into[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                }
                Some(Err(why)) => Err(why),
                None => Ok(0),
            }
        }
    }

    /// What a test's port says once it is found ended: give it up.
    const fn never() -> bool {
        false
    }

    /// A line over a port that answers `reads` one after another.
    fn line_over(reads: Vec<std::io::Result<&'static [u8]>>) -> Line<std::io::BufReader<Port>> {
        // Unbuffered beyond each read, so that every answer is a read.
        Line::over(std::io::BufReader::with_capacity(64, Port(reads.into())))
    }

    #[test]
    fn a_line_is_read_whole_across_ends_and_failures_of_the_port() {
        // Technique: state transitions of the reader -- a line begun, the
        // other end gone, a read failed, the line ended, the port given up
        // -- each with a pause counted. Oracle: the protocol, a line ended
        // by `\n`, with the part read before a pause kept; none once the
        // pause says not to read again.
        // A read of nothing after "as" ends that read with what it had; the
        // next read of nothing is the port found ended.
        let mut line = line_over(vec![
            Ok(b"as"),
            Ok(b""),
            Ok(b""),
            Err(std::io::Error::other("the port is reset")),
            Ok(b"k\nbreak networks:up/private\n"),
        ]);
        let paused = std::cell::Cell::new(0);
        let again = || {
            paused.set(paused.get() + 1);
            paused.get() < 3
        };
        assert_eq!(line.next(again).as_deref(), Some("ask"));
        assert_eq!(paused.get(), 2, "a pause for the end, one for the failure");
        assert_eq!(
            line.next(again).as_deref(),
            Some("break networks:up/private")
        );
        assert_eq!(paused.get(), 2, "a line already there is read at once");
        assert_eq!(line.next(again), None, "given up at the third pause");
        assert_eq!(paused.get(), 3);
    }

    #[test]
    fn the_daemon_s_pause_never_gives_its_line_up() {
        // Oracle: the protocol, the daemon's choice -- its port is read again
        // whenever its harness's end comes back, for as long as the machine
        // runs, never given up; only a test's port ends a line.
        assert!(super::pause());
    }

    #[test]
    fn a_port_is_opened_where_it_is_and_none_where_there_is_none() {
        // Technique: the two partitions of the port, there and not. Oracle:
        // what is written into the port is what the line reads; with no port
        // there is no line, and this host, which has not the machine's port,
        // has none.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-asked-")
            .tempdir()
            .expect("a temporary directory");
        let port = temporary.path().join("port");
        assert!(super::opened_at(&port).is_none());
        assert!(!super::present() && super::opened().is_none());
        std::fs::write(&port, "ask\n").expect("the port written");
        let mut line = super::opened_at(&port).expect("the port that is there");
        assert_eq!(line.next(never).as_deref(), Some("ask"));
    }

    #[test]
    fn every_command_read_is_handed_on_and_nothing_else() {
        // Technique: a line of commands and of what is none, served until
        // the port is given up. Oracle: [`command`] -- each command handed
        // on in its order, a line that asks nothing passed over; no line,
        // nothing handed on, and this host has no port.
        let mut handed = Vec::new();
        let mut hand = |asked: Command| handed.push(asked);
        let read = Some(line_over(vec![Ok(
            b"ask\ntouch a\nbreak networks:up/private\n",
        )]));
        super::hand_on(read, never, &mut hand);
        super::hand_on(None::<Line<std::io::BufReader<Port>>>, never, &mut hand);
        super::serve(None, &mut hand);
        assert_eq!(
            handed,
            [
                Command::Round,
                Command::Break("networks:up/private".to_owned())
            ]
        );
    }

    #[test]
    fn a_deferred_start_waits_for_ask_and_says_each_other_line_not_done() {
        // Technique: decision table of the deferral, told or not, with a
        // line or without, and a line that ends before it asks. Oracle:
        // docs/boot/testd.md, "Asked on its line": told with a line, `TESTD
        // deferred until asked`, each line before `ask` said not done, and
        // `TESTD round 1` once it came; told with none, or with one that
        // ended first, the round at once and why; not told, nothing said
        // and the line as it was given.
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: &str| said.borrow_mut().push(line.to_owned());
        let paused = std::cell::Cell::new(0);
        let again = || {
            paused.set(paused.get() + 1);
            true
        };
        let (asked, line) = deferred(
            true,
            Some(line_over(vec![
                Ok(b"mend a\n\n"),
                Ok(b""),
                Ok(b"ask\nask\n"),
            ])),
            again,
            &say,
        );
        assert!(asked);
        assert_eq!(paused.get(), 1, "a pause while the harness's end was gone");
        assert_eq!(
            said.take(),
            [
                "TESTD deferred until asked",
                "TESTD deferred\t\"mend a\" not done: the start's round is asked first",
                "TESTD deferred\t\"\" not done: the start's round is asked first",
                "TESTD round 1",
            ]
        );
        // The line goes on to be served, what came after `ask` still in it.
        let mut line = line.expect("the line it was asked on");
        assert_eq!(
            line.next(again).as_deref().and_then(command),
            Some(Command::Round)
        );

        let (asked, line) = deferred(true, None::<Line<std::io::BufReader<Port>>>, again, &say);
        assert!(!asked && line.is_none());
        assert_eq!(
            said.take(),
            ["TESTD deferred\tno line to be asked on: the round is made at once"]
        );

        let (asked, line) = deferred(true, Some(line_over(vec![Ok(b"mend a\n")])), never, &say);
        assert!(!asked && line.is_none());
        assert_eq!(
            said.take(),
            [
                "TESTD deferred until asked",
                "TESTD deferred\t\"mend a\" not done: the start's round is asked first",
                "TESTD deferred\tthe line ended before it asked: the round is made at once",
            ]
        );

        // Not told: nothing said, the line as it was given.
        let (asked, line) = deferred(false, Some(line_over(vec![Ok(b"ask\n")])), again, &say);
        assert!(!asked);
        assert_eq!(
            line.and_then(|mut line| line.next(again)).as_deref(),
            Some("ask")
        );
        assert_eq!(said.take(), Vec::<String>::new());
        assert_eq!(paused.get(), 1);
    }

    /// The lines the specification shows, read from it.
    fn documented() -> Vec<String> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### Asked on its line")
            .skip_while(|line| *line != "```")
            .skip(1)
            .take_while(|line| *line != "```")
            .map(|line| line.replace("<TAB>", "\t"))
            .collect()
    }

    /// Verifies: REQ-NET-875. Technique: partition. Oracle: specification.
    /// A word that names a network takes one network, `unrule` a rule after
    /// it too; any other count is no command.
    #[test]
    fn a_word_that_names_a_network_takes_one() {
        for line in [
            "lost",
            "lost ",
            "lost public storage",
            "up-first ",
            "up-first storage uplink",
            "rule a b",
            "unroute ",
            "unroute storage uplink",
            "unrule storage",
            "unrule storage nothing",
            "lookup 192.0.2.1 lo",
            "lookup 192.0.2.1  -",
            "lookup 192.0.2.1 lo nowhere",
        ] {
            assert_eq!(command(line), None, "{line}");
        }
        assert_eq!(
            command("lost public"),
            Some(Command::Lease(Leased::Lost("public".to_owned())))
        );
    }

    /// The sensor of the network `vpn`, as the flows' lines name it.
    fn vpn_s_sensor() -> Device {
        Device {
            network: "vpn".to_owned(),
            name: "sensor-hall".to_owned(),
        }
    }

    #[test]
    fn the_lines_the_specification_shows_are_read_as_what_it_says_they_ask() {
        let sensor = vpn_s_sensor();
        assert_eq!(
            documented()
                .iter()
                .map(|line| command(line))
                .collect::<Vec<_>>(),
            [
                Some(Command::Round),
                Some(Command::Breaking),
                Some(Command::Break("networks:up/private".to_owned())),
                Some(Command::Mend("networks:up/private".to_owned())),
                Some(Command::Ask("ssh:reachable/private".to_owned())),
                Some(Command::Beyond("tests:the-clock-lasts-a-day".to_owned())),
                Some(Command::Reboot),
                Some(Command::Alone),
                Some(Command::Quorum),
                Some(Command::State("k3s.service".to_owned())),
                Some(Command::Ready("k3s.service".to_owned())),
                Some(Command::At(
                    "external".to_owned(),
                    std::net::Ipv4Addr::new(203, 0, 113, 3)
                )),
                Some(Command::Gone(Service::Dhcp)),
                Some(Command::Back(Service::Dhcp)),
                Some(Command::Gone(Service::Dns)),
                Some(Command::Back(Service::Dns)),
                Some(Command::Lease(Leased::Answering(crate::dhcp::Leasing::By(
                    crate::dhcp::Carrier::Classless
                )))),
                Some(Command::Lease(Leased::Answering(
                    crate::dhcp::Leasing::Plain
                ))),
                Some(Command::Lease(Leased::Answering(
                    crate::dhcp::Leasing::Site
                ))),
                Some(Command::Aired(false)),
                Some(Command::Aired(true)),
                Some(Command::Full),
                Some(Command::Way(std::net::Ipv4Addr::new(9, 9, 9, 9))),
                Some(Command::Unrule(
                    "storage".to_owned(),
                    crate::routes::Unruled::Main
                )),
                Some(Command::Unrule(
                    "public".to_owned(),
                    crate::routes::Unruled::Range
                )),
                Some(Command::Unroute("storage".to_owned())),
                Some(Command::Rule("storage".to_owned())),
                Some(Command::UpFirst("storage".to_owned())),
                Some(Command::Lease(Leased::Lost("public".to_owned()))),
                Some(Command::Lookup(
                    std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
                    None
                )),
                Some(Command::Lookup(
                    std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
                    Some((
                        "storage".to_owned(),
                        Some(std::net::Ipv4Addr::new(10, 101, 0, 77).into())
                    ))
                )),
                Some(Command::Lookup(
                    std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
                    Some(("storage".to_owned(), None))
                )),
                Some(Command::ReadOut(ReadOut::Tracked)),
                Some(Command::ReadOut(ReadOut::Memory)),
                Some(Command::ReadOut(ReadOut::Network)),
                Some(Command::ReadOut(ReadOut::Routes)),
                Some(Command::Coverage(atomos_test_world::coverage::Ask {
                    unit: "greeter.service".to_owned(),
                    places: vec!["/srv/greeter".to_owned()],
                })),
                Some(Command::Woken("atomos-node-health.service".to_owned(), 600)),
                Some(Command::Step(StepCommand::Mark)),
                Some(Command::Step(StepCommand::Restart(
                    "readings.service".to_owned()
                ))),
                Some(Command::Open {
                    id: "de.ts13.atomos.TextEditor".to_owned(),
                    name: "Text Editor".to_owned(),
                }),
                Some(Command::Abandon("leftctrl".to_owned())),
                Some(Command::Sample),
                Some(Command::Endured),
                Some(Command::Reloaded(
                    "atomos-reloaded.lan.example.org".to_owned()
                )),
                Some(Command::Flow(sensor.clone())),
                Some(Command::Awaited(Awaited {
                    device: sensor.clone(),
                    from: 40,
                    within: 60,
                })),
                Some(Command::Flowed(sensor)),
            ]
        );
    }

    /// Technique: partition -- a network and a name, one of them missing or
    /// empty, a third word, a tab in one; `awaited`'s number and seconds
    /// missing, one too many, no number, past `u32`'s bound. Oracle:
    /// docs/boot/testd.md ("Asked on its line"): `flow` and `flowed` each
    /// name a device by its network and its name, a space between, and
    /// nothing else; `awaited` the same device, then a number and seconds.
    #[test]
    fn a_flow_names_one_device_by_its_network_and_its_name() {
        let sensor = vpn_s_sensor();
        assert_eq!(
            command("flow vpn sensor-hall\r"),
            Some(Command::Flow(sensor.clone()))
        );
        assert_eq!(
            command("flowed vpn sensor-hall"),
            Some(Command::Flowed(sensor.clone()))
        );
        assert_eq!(
            command("awaited vpn sensor-hall 0 4294967295\r"),
            Some(Command::Awaited(Awaited {
                device: sensor,
                from: 0,
                within: 4_294_967_295,
            }))
        );
        for line in [
            "flow",
            "flowed",
            "flow vpn",
            "flow vpn ",
            "flow  sensor-hall",
            "flowed vpn sensor-hall again",
            "flow vpn\tsensor-hall",
            "flow vpn sensor\thall",
            "awaited",
            "awaited vpn sensor-hall",
            "awaited vpn sensor-hall 12",
            "awaited vpn sensor-hall 12 30 again",
            "awaited vpn  12 30",
            "awaited vpn sensor-hall -1 30",
            "awaited vpn sensor-hall 4294967296 30",
            "awaited vpn sensor-hall 12 thirty",
            "awaited vpn sensor-hall 12\t30",
        ] {
            assert_eq!(command(line), None, "{line:?}");
        }
    }

    /// A count asked is read by its reader and said as its line: a unit
    /// with no control group as why it cannot be counted.
    #[test]
    fn a_count_asked_is_said_by_its_reader() {
        let unit = "atomos-no-such-unit.service";
        let woken = crate::woken::said(
            unit,
            crate::woken::measured(
                std::path::Path::new(crate::woken::UNITS),
                std::path::Path::new(crate::woken::PROCESSES),
                unit,
                1,
                crate::woken::paused,
            ),
        );
        assert!(
            woken.starts_with("TESTD woken failed\t")
                && woken.contains("atomos-no-such-unit.service/cgroup.threads"),
            "{woken}"
        );
    }

    #[test]
    fn the_read_outs_and_a_service_s_coverage_are_answered_by_one_call() {
        // Technique: partition of the commands, every line the
        // specification shows. Oracle: docs/boot/testd.md -- `tracked` is
        // answered with one line, the table's two counts or why the kernel
        // does not say them, and `memory` with its lines ended by `TESTD
        // memory done`, `network` with its lines ended by `TESTD network
        // done`; `coverage` of a service that never ran here, that none was
        // recorded; every other line is the daemon's own to answer, and
        // nothing is printed for it here. The machine read is one of no
        // files and of commands that print nothing, so that nothing of the
        // host is read.
        let absent = "/nonexistent/atomos-testd";
        let network = crate::network_state::Network {
            netfilter: absent,
            net: absent,
            ruleset: &["printf", ""],
            neighbours: &["printf", ""],
        };
        let machine = crate::memory::Machine {
            showing: &["printf", ""],
            arcstats: absent,
            meminfo: absent,
            slabinfo: absent,
            root: absent,
            groups: absent,
        };
        // A holder that ends before it holds anything.
        let places = crate::opening::Places {
            observation: absent,
            holder: &["true"],
            ..crate::opening::MACHINE
        };
        for line in documented() {
            let asked = command(&line).expect("a command");
            let said = super::answered(&asked, (&network, &machine), &places);
            match asked {
                Command::ReadOut(ReadOut::Tracked) => assert!(
                    said.starts_with("TESTD tracked ") && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Memory) => assert!(
                    said.starts_with("TESTD memory ") && said.ends_with("TESTD memory done\n"),
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Network) => assert!(
                    said.starts_with("TESTD network tracked failed\t")
                        && said.ends_with("TESTD network done\n"),
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Routes) => assert!(
                    said.starts_with("TESTD routes") && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::Coverage(ask) => assert!(
                    said.starts_with(&atomos_test_world::coverage::unrecorded(&ask.unit, ""))
                        && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::Open { id, .. } => assert!(
                    said.starts_with(&format!("TESTD opened failed {id}\t"))
                        && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::Abandon(key) => assert!(
                    said.starts_with(&format!("TESTD abandoned failed {key}\t"))
                        && said.lines().count() == 1,
                    "{said:?}"
                ),
                _ => assert_eq!(said, "", "{line}"),
            }
            assert!(said.is_empty() || said.ends_with('\n'), "{said:?}");
        }
    }

    #[test]
    fn nothing_else_asks_for_anything() {
        assert_eq!(
            command("ask\r"),
            Some(Command::Round),
            "ended as a terminal ends it"
        );
        for other in [
            "",
            "ASK",
            " ask",
            "asks",
            "break ",
            "mend",
            "ask a b",
            "mend\ta",
            "touch a",
            "reboot now",
            "alone now",
            "lease",
            "lease static",
            "state",
            "state a.service b.service",
            "ready",
            "ready a.service b.service",
            "tracked now",
            "coverage",
            "coverage a.service now",
            "coverage a.service\tsrv/greeter",
            "woken",
            "woken atomos-node-health.service",
            "woken atomos-node-health.service 0",
            "woken a/b 600",
            "woken .. 600",
            "woken atomos-node-health.service 600 now",
            "sample now",
            "endured all",
            "at external",
            "at external nowhere",
            "at  203.0.113.3",
            "at external 203.0.113.3 now",
            "gone",
            "gone ntp",
            "back dns now",
            "gone DHCP",
            "mark now",
            "restart",
            "restart ",
            "restart a b",
            "open",
            "open de.ts13.atomos.Calculator",
            "open de.ts13.atomos.Calculator ",
            "open  Calculator",
            "abandon",
            "abandon left ctrl",
            "reloaded",
            "reloaded a b",
        ] {
            assert_eq!(command(other), None, "{other:?}");
        }
    }

    /// Requirement Q-187 (asked on its line, where whoever runs the machine
    /// has one): without a line -- a harness that gave the daemon none --
    /// nothing is asked, and the daemon goes on at once. Oracle:
    /// docs/boot/testd.md, "Asked on its line".
    #[test]
    fn without_a_line_nothing_is_asked_and_the_daemon_goes_on() {
        assert!(
            !super::present(),
            "no machine the tests run on has the daemon's line"
        );
        super::serve(None, |command| panic!("{command:?} asked on no line"));
    }

    /// Requirement decision 0277 §3: state transition of the daemon's
    /// steps -- marked, a mark that could not be read keeping the one
    /// before, a unit restarted and one not. Oracle: the line format of
    /// docs/boot/testd.md.
    #[test]
    fn a_mark_keeps_the_journal_s_end_and_a_restart_says_whether_it_was_done() {
        let mut stepping = Stepping::default();
        assert_eq!(stepping.marked(), None);
        let never = |_: &str| -> Result<(), String> { panic!("nothing is restarted") };
        // Each mark syncs the journal first (`--sync`, the first and the
        // third run), then reads its end: a cursor the first time, none the
        // second.
        let (_directory, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case $1 in --sync) ;; *) case $n in 2) echo '-- cursor: s=1;i=2' ;; *) echo 'no \
             cursor' ;; esac ;; esac",
        );
        assert_eq!(
            stepping.answered(StepCommand::Mark, &journalctl, &never),
            "TESTD marked"
        );
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
        let refused = stepping.answered(StepCommand::Mark, &journalctl, &never);
        assert!(refused.starts_with("TESTD marked\t"), "{refused}");
        assert!(refused.contains("said no cursor"), "{refused}");
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
        let restart = |unit: &str| -> Result<(), String> {
            if unit == "readings.service" {
                Ok(())
            } else {
                Err(format!("{unit} not loaded"))
            }
        };
        let none = "/nonexistent/journalctl";
        assert_eq!(
            stepping.answered(
                StepCommand::Restart("readings.service".to_owned()),
                none,
                &restart
            ),
            "TESTD restarted readings.service"
        );
        assert_eq!(
            stepping.answered(StepCommand::Restart("x.service".to_owned()), none, &restart),
            "TESTD restarted x.service\tx.service not loaded"
        );
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
    }
}
