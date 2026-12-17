// SPDX-License-Identifier: Apache-2.0

//! The clients that hold a lease, written into the program's table
//! (decision 0086): `atomos-ingress clients <attachment>...`, the one
//! long-running process of the ingress program's, which holds no
//! capability at all.
//!
//! Kea's lease file holds what DHCP clients send -- a hostname, a client
//! identifier -- so it is read here, by a process that can write the
//! clients' table and nothing else: no capability, no address family, the
//! table opened through its pin by the permission of the program's group
//! ([`layout::PINS`](crate::xdp::layout::PINS)), and Kea's state read by
//! its group's. It never loads, attaches or detaches anything.
//!
//! A client is known on a network where it holds a lease in the subnet the
//! network's Kea serves, as [`leases::read`] reads that Kea's files
//! ([`leases::of`]): its key is the network's number and its hardware
//! address ([`loader::source`]). Each round makes the table hold those, and
//! no other -- one already there keeps its budget's state -- then waits
//! until a Kea writes its leases again ([`Watch`], inotify on Kea's state
//! directory, or on the directory above it until the first Kea makes it),
//! or until the first lease it read ends: no round runs while nothing
//! changes.
//!
//! It tells systemd it is ready once the table holds what Kea's files say
//! (`READY=1`), and that it is alive at every round and every half of the
//! watchdog's time (`WATCHDOG=1`): a writer that hangs is killed and started
//! again, as one that fails is, after a wait that grows. Where it is not
//! running the table keeps what it was last told, and a client whose lease
//! ends meanwhile stays known until it runs again.
//!
//! [`loader::source`]: crate::xdp::loader::source

use std::collections::BTreeSet;
use std::io::Write;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::{Priority, said};

use crate::program::{Asked, Context, say};
use crate::xdp::leases::{self, Held};
use crate::xdp::{Attachment, Protection, loader, read};

/// The clients' table, as the program keys it: the kernel's through
/// [`Pinned`](crate::xdp::loader::Pinned), or a test's stand-in.
pub trait Table {
    /// What it fails with.
    type Error: std::error::Error + 'static;

    /// The keys it holds.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say them.
    fn keys(&mut self) -> Result<BTreeSet<[u8; 12]>, Self::Error>;

    /// A key made known; one known already keeps its state.
    ///
    /// # Errors
    ///
    /// Where the kernel does not write it: the table is full.
    fn insert(&mut self, key: [u8; 12]) -> Result<(), Self::Error>;

    /// A key known no more; one not known is no failure.
    ///
    /// # Errors
    ///
    /// Where the kernel does not take it away.
    fn remove(&mut self, key: [u8; 12]) -> Result<(), Self::Error>;
}

/// What tells a round when to run.
pub trait Watch {
    /// Back once something Kea writes changed, or once `longest` has passed
    /// where there is one.
    ///
    /// # Errors
    ///
    /// Where the waiting itself failed.
    fn wait(&mut self, longest: Option<Duration>) -> std::io::Result<()>;
}

/// What systemd is told of the writer, and how often it is to hear that it
/// is alive.
pub trait Supervisor {
    /// `state` told: `READY=1`, `WATCHDOG=1`.
    fn tell(&mut self, state: &str);

    /// How long systemd waits to hear that it is alive, where it watches.
    fn watchdog(&self) -> Option<Duration>;
}

/// systemd, as the writer's unit names it: `NOTIFY_SOCKET` and
/// `WATCHDOG_USEC`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Systemd {
    /// The socket it is told on, none where nobody listens.
    pub socket: Option<String>,
    /// How long it waits to hear that the writer is alive.
    pub watchdog: Option<Duration>,
}

impl Systemd {
    /// As the environment the process was started in names it.
    #[must_use]
    pub fn of_the_process() -> Self {
        Self::named(
            std::env::var("NOTIFY_SOCKET").ok(),
            std::env::var("WATCHDOG_USEC").ok().as_deref(),
        )
    }

    /// As `socket` and `watchdog`, `NOTIFY_SOCKET`'s and `WATCHDOG_USEC`'s
    /// values, name it: a watchdog of microseconds, none where it is not a
    /// number above nought.
    fn named(socket: Option<String>, watchdog: Option<&str>) -> Self {
        Self {
            socket,
            watchdog: watchdog
                .and_then(|micros| micros.parse().ok())
                .filter(|micros| *micros > 0)
                .map(Duration::from_micros),
        }
    }
}

impl Supervisor for Systemd {
    fn tell(&mut self, state: &str) {
        // A word systemd does not take is the watchdog's to notice.
        let _ = atomos_journal::notify::notify(self.socket.as_deref(), state);
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

/// The clients that hold a lease on the networks of `served`, as each
/// network's Kea's files in Kea's state directory `kea` say at `now`.
#[must_use]
pub fn held(served: &[Attachment], kea: &Path, now: u64) -> Held {
    let mut out = Held::default();
    for attachment in served {
        let files = leases::files(&leases::of(kea, &attachment.interface));
        let one = leases::read(&leases::load(&files), now);
        for (subnet, clients) in one.clients {
            out.clients.entry(subnet).or_default().extend(clients);
        }
        out.until = match (out.until, one.until) {
            (Some(first), Some(other)) => Some(first.min(other)),
            (first, other) => first.or(other),
        };
    }
    out
}

/// The keys the table is to hold: each hardware address holding a lease in
/// the subnet of one of `served`, under that network's number.
#[must_use]
pub fn wanted(served: &[Attachment], held: &Held) -> BTreeSet<[u8; 12]> {
    let mut out = BTreeSet::new();
    for attachment in served {
        let Some(subnet) = attachment.subnet else {
            continue;
        };
        for hardware in held.clients.get(&u32::from(subnet)).into_iter().flatten() {
            out.insert(loader::source(attachment.number, *hardware));
        }
    }
    out
}

/// The table made to hold `wanted` and no other key: how many were made
/// known, and how many known no more.
///
/// # Errors
///
/// The table's, where one was not written: every other is.
pub fn written<T: Table>(
    table: &mut T,
    wanted: &BTreeSet<[u8; 12]>,
) -> Result<[usize; 2], T::Error> {
    let there = table.keys()?;
    let mut failed = None;
    let mut done = [0, 0];
    for gone in there.difference(wanted) {
        match table.remove(*gone) {
            Ok(()) => done[1] += 1,
            Err(error) => failed = failed.or(Some(error)),
        }
    }
    for new in wanted.difference(&there) {
        match table.insert(*new) {
            Ok(()) => done[0] += 1,
            Err(error) => failed = failed.or(Some(error)),
        }
    }
    failed.map_or(Ok(done), Err)
}

/// The attachments `words` names: one or more, each limiting DHCP, no
/// network twice.
fn asked(words: &[String]) -> Result<Vec<Attachment>, Asked> {
    if words.is_empty() {
        return Err(Asked::Usage);
    }
    let mut out: Vec<Attachment> = Vec::new();
    for word in words {
        let attachment = read(word)?;
        if !attachment.protections.contains(&Protection::Dhcp) {
            return Err(Asked::Unlimited(word.clone()));
        }
        if out.iter().any(|each| each.number == attachment.number) {
            return Err(Asked::Twice(word.clone()));
        }
        out.push(attachment);
    }
    Ok(out)
}

/// The networks of `served` told their clients: a round, then a wait, for
/// ever -- or for `rounds`, a test's -- through `table` and `watch`, telling
/// `supervisor` once the table is told whole and at every wake, and saying
/// what goes wrong to `journal`: 1 where it could not wait, 0 after its
/// rounds.
pub fn run<T: Table, W: Watch>(
    served: &[Attachment],
    context: &Context,
    (table, watch, supervisor): (&mut T, &mut W, &mut dyn Supervisor),
    journal: &mut dyn Write,
    rounds: Option<u64>,
) -> u8 {
    // What went wrong last, said once for as long as it does.
    let mut failing: Option<String> = None;
    let mut ready = false;
    let mut round = 0_u64;
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let held = held(served, &context.kea, now);
        let wanted = wanted(served, &held);
        match written(table, &wanted) {
            Ok(_) => {
                if failing.take().is_some() || !ready {
                    say(
                        journal,
                        Priority::Info,
                        format!(
                            "the ingress program knows the {} clients that hold a lease",
                            wanted.len()
                        ),
                    );
                }
                if !ready {
                    supervisor.tell("READY=1");
                    ready = true;
                }
            }
            Err(error) => {
                let why = said(&error);
                if failing.as_ref() != Some(&why) {
                    say(
                        journal,
                        Priority::Error,
                        format!(
                            "the ingress program is not told every client that holds a lease, \
                             and holds one it is not told to a newcomer's budgets: {why}"
                        ),
                    );
                    failing = Some(why);
                }
            }
        }
        round += 1;
        if rounds.is_some_and(|rounds| round >= rounds) {
            return 0;
        }
        let until = held
            .until
            .map(|until| Duration::from_secs(until.saturating_sub(now)));
        let beat = supervisor.watchdog().map(|watchdog| watchdog / 2);
        let longest = match (until, beat) {
            (Some(until), Some(beat)) => Some(until.min(beat)),
            (until, beat) => until.or(beat),
        };
        if let Err(error) = watch.wait(longest) {
            say(
                journal,
                Priority::Error,
                format!(
                    "Kea's leases cannot be watched, and the clients that hold one are no \
                     longer told: {}",
                    said(&error)
                ),
            );
            return 1;
        }
        if beat.is_some() {
            supervisor.tell("WATCHDOG=1");
        }
    }
}

/// `clients <attachment>...` on the machine: [`run`] on the attachments
/// `words` names, its rounds woken by [`Inotify`] on Kea's state directory
/// of `context`, and `supervisor` told -- for ever, or for a test's
/// `rounds`. 2 where it was asked wrongly, 1 where the directory cannot be
/// watched.
pub fn serve<T: Table>(
    words: &[String],
    context: &Context,
    (table, supervisor): (&mut T, &mut dyn Supervisor),
    journal: &mut dyn Write,
    rounds: Option<u64>,
) -> u8 {
    let served = match asked(words) {
        Ok(served) => served,
        Err(why) => {
            say(journal, Priority::Error, said(&why));
            return 2;
        }
    };
    match Inotify::on(&context.kea) {
        Ok(mut watch) => run(
            &served,
            context,
            (table, &mut watch, supervisor),
            journal,
            rounds,
        ),
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "Kea's leases in {} cannot be watched, and the clients that hold one are \
                     not told: {}",
                    context.kea.display(),
                    said(&error)
                ),
            );
            1
        }
    }
}

/// Kea's state directory watched by inotify(7): what it writes, renames
/// and removes there -- and, until the first Kea makes it and it is the
/// writer's to read, the directory above it, for its making and for its
/// owner and mode: systemd makes it as root's, then hands it to Kea's
/// account (the router's boot, 2026-12-16, read it in between).
#[derive(Debug)]
pub struct Inotify {
    descriptor: OwnedFd,
    directory: PathBuf,
    watching: bool,
}

impl Inotify {
    /// What is written in `directory` watched, or its making where it is
    /// not there yet.
    ///
    /// # Errors
    ///
    /// Where the kernel watches neither it nor the directory above it.
    pub fn on(directory: &Path) -> std::io::Result<Self> {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
        let descriptor = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        let mut watch = Self {
            descriptor,
            directory: directory.to_path_buf(),
            watching: false,
        };
        if !watch.watched()? {
            let above = directory.parent().unwrap_or(Path::new("/"));
            inotify::add_watch(
                &watch.descriptor,
                above,
                WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::ATTRIB,
            )?;
        }
        Ok(watch)
    }

    /// The directory watched, where it is there now and the writer may read
    /// it: whether it is.
    fn watched(&mut self) -> std::io::Result<bool> {
        use rustix::fs::inotify::{self, WatchFlags};
        if self.watching {
            return Ok(true);
        }
        match inotify::add_watch(
            &self.descriptor,
            &self.directory,
            WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO,
        ) {
            Ok(_) => {
                self.watching = true;
                Ok(true)
            }
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

impl Watch for Inotify {
    fn wait(&mut self, longest: Option<Duration>) -> std::io::Result<()> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let timeout = longest.map(|longest| Timespec {
            tv_sec: i64::try_from(longest.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(longest.subsec_nanos()),
        });
        let mut watched = [PollFd::new(&self.descriptor, PollFlags::IN)];
        poll(&mut watched, timeout.as_ref())?;
        // Whatever it was, the next round reads every file again: the
        // events are drained, not read, until none is left.
        let mut drained = [0_u8; 4096];
        while rustix::io::read(self.descriptor.as_fd(), &mut drained).is_ok_and(|read| read > 0) {}
        // Made meanwhile: watched from now on.
        self.watched().map(drop)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use super::{Inotify, Supervisor, Systemd, Table, Watch, held, run, serve, wanted, written};
    use crate::program::Context;
    use crate::xdp::leases::Held;
    use crate::xdp::loader::source;
    use crate::xdp::read;

    /// A stand-in table, which refuses what it is told to.
    #[derive(Debug, Default)]
    struct Stand {
        keys: BTreeSet<[u8; 12]>,
        refusing: BTreeSet<&'static str>,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct Refused(&'static str);

    impl Table for Stand {
        type Error = Refused;

        fn keys(&mut self) -> Result<BTreeSet<[u8; 12]>, Refused> {
            if self.refusing.contains("keys") {
                return Err(Refused("no keys"));
            }
            Ok(self.keys.clone())
        }

        fn insert(&mut self, key: [u8; 12]) -> Result<(), Refused> {
            if self.refusing.contains("insert") {
                return Err(Refused("the table is full"));
            }
            self.keys.insert(key);
            Ok(())
        }

        fn remove(&mut self, key: [u8; 12]) -> Result<(), Refused> {
            if self.refusing.contains("remove") {
                return Err(Refused("not removed"));
            }
            self.keys.remove(&key);
            Ok(())
        }
    }

    /// A watch that is back at once, saying how long it was asked to wait.
    #[derive(Debug, Default)]
    struct Asked {
        longest: Vec<Option<Duration>>,
        fails: bool,
    }

    impl Watch for Asked {
        fn wait(&mut self, longest: Option<Duration>) -> std::io::Result<()> {
            self.longest.push(longest);
            if self.fails {
                return Err(std::io::Error::other("no watch"));
            }
            Ok(())
        }
    }

    const ONE: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const TWO: [u8; 6] = [2, 0, 0, 0, 0, 2];

    fn holding() -> Held {
        Held {
            clients: BTreeMap::from([
                (
                    u32::from_be_bytes([192, 168, 10, 0]),
                    BTreeSet::from([ONE, TWO]),
                ),
                (u32::from_be_bytes([10, 30, 0, 0]), BTreeSet::from([ONE])),
            ]),
            until: Some(5),
        }
    }

    #[test]
    fn a_client_is_known_on_each_network_it_holds_a_lease_on() {
        let served = [
            read("1:lan=early,dhcp@192.168.10.0").expect("an attachment"),
            read("2:voice/30=dhcp@10.30.0.0").expect("an attachment"),
            read("3:wan=early").expect("an attachment"),
            read("4:guests=dhcp@10.40.0.0").expect("an attachment"),
        ];
        assert_eq!(
            wanted(&served, &holding()),
            BTreeSet::from([source(1, ONE), source(1, TWO), source(2, ONE)])
        );
        assert_eq!(source(1, ONE), [1, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn the_table_holds_what_is_wanted_and_no_other() {
        let mut table = Stand {
            keys: BTreeSet::from([source(1, ONE), source(9, TWO)]),
            ..Stand::default()
        };
        let wanted = BTreeSet::from([source(1, ONE), source(1, TWO)]);
        assert_eq!(written(&mut table, &wanted).ok(), Some([1, 1]));
        assert_eq!(table.keys, wanted);
        for refusing in ["keys", "insert", "remove"] {
            let mut table = Stand {
                keys: BTreeSet::from([source(9, TWO)]),
                refusing: BTreeSet::from([refusing]),
            };
            assert!(written(&mut table, &wanted).is_err(), "{refusing}");
        }
    }

    /// What a stand-in systemd was told, and its watchdog.
    #[derive(Debug, Default)]
    struct Told {
        states: Vec<String>,
        watchdog: Option<Duration>,
    }

    impl Supervisor for Told {
        fn tell(&mut self, state: &str) {
            self.states.push(state.to_owned());
        }

        fn watchdog(&self) -> Option<Duration> {
            self.watchdog
        }
    }

    fn context(root: &std::path::Path) -> Context {
        Context {
            object: root.join("ingress.o"),
            pins: root.join("bpf"),
            interfaces: root.join("net"),
            protected: root.join("protected"),
            packets: root.join("packet"),
            settling: std::time::Duration::ZERO,
            kea: root.join("kea"),
        }
    }

    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,\
                          fqdn_rev,hostname,state,user_context,pool_id";

    /// `lan`'s Kea's leases under `root`: one, of `ONE`, held for long.
    fn leased(root: &std::path::Path) {
        let lease = "192.168.10.100,02:00:00:00:00:01,,43200,99999999999,3232238080,0,0,,0,,0";
        std::fs::create_dir_all(root.join("kea")).expect("Kea's directory");
        std::fs::write(
            crate::xdp::leases::of(&root.join("kea"), "lan"),
            format!("{HEADER}\n{lease}\n"),
        )
        .expect("the leases");
    }

    fn ran(
        words: &[&str],
        table: &mut Stand,
        (watch, told): (&mut Asked, &mut Told),
        rounds: u64,
    ) -> (u8, String) {
        let root = tempfile::tempdir().expect("a directory");
        leased(root.path());
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        let served = super::asked(&words).expect("asked rightly");
        let mut journal = Vec::new();
        let code = run(
            &served,
            &context(root.path()),
            (table, watch, told),
            &mut journal,
            Some(rounds),
        );
        (code, String::from_utf8(journal).expect("text"))
    }

    #[test]
    fn each_network_s_clients_are_read_from_its_kea_s_files() {
        let root = tempfile::tempdir().expect("a directory");
        leased(root.path());
        let voice = "10.30.0.7,02:00:00:00:00:02,,43200,5000,169738240,0,0,,0,,0";
        std::fs::write(
            crate::xdp::leases::of(&root.path().join("kea"), "voice"),
            format!("{HEADER}\n{voice}\n"),
        )
        .expect("the leases");
        let served = [
            read("1:lan=dhcp@192.168.10.0").expect("an attachment"),
            read("2:voice/30=dhcp@10.30.0.0").expect("an attachment"),
            read("4:guests=dhcp@10.40.0.0").expect("an attachment"),
        ];
        let found = held(&served, &root.path().join("kea"), 1_000);
        assert_eq!(
            found.clients,
            BTreeMap::from([
                (3_232_238_080, BTreeSet::from([ONE])),
                (169_738_240, BTreeSet::from([TWO])),
            ])
        );
        // The first lease to end, of all the networks' files.
        assert_eq!(found.until, Some(5_000));
        assert_eq!(
            held(&served[2..], &root.path().join("kea"), 0),
            Held::default()
        );
    }

    #[test]
    fn each_round_tells_the_table_and_waits_until_the_first_lease_ends() {
        let mut table = Stand::default();
        let mut watch = Asked::default();
        let mut told = Told::default();
        let (code, journal) = ran(
            &["1:lan=dhcp@192.168.10.0"],
            &mut table,
            (&mut watch, &mut told),
            2,
        );
        assert_eq!(code, 0, "{journal}");
        assert_eq!(table.keys, BTreeSet::from([source(1, ONE)]));
        // Said once, at the first round: the second changed nothing.
        assert_eq!(
            journal,
            "<6>atomos-ingress: the ingress program knows the 1 clients that hold a lease\n"
        );
        assert_eq!(watch.longest.len(), 1);
        assert!(watch.longest[0].is_some_and(|longest| longest > Duration::from_secs(3600)));
        // Ready once, after the first round; no watchdog, so no beat.
        assert_eq!(told.states, ["READY=1"]);
    }

    #[test]
    fn a_watched_writer_says_it_is_alive_at_every_half_of_the_watchdog_s_time() {
        let mut watch = Asked::default();
        let mut told = Told {
            watchdog: Some(Duration::from_secs(60)),
            ..Told::default()
        };
        let (code, _) = ran(
            &["1:lan=dhcp@192.168.10.0"],
            &mut Stand::default(),
            (&mut watch, &mut told),
            3,
        );
        assert_eq!(code, 0);
        assert_eq!(watch.longest, [Some(Duration::from_secs(30)); 2]);
        assert_eq!(told.states, ["READY=1", "WATCHDOG=1", "WATCHDOG=1"]);
        // No lease to wait for: the watchdog's half alone.
        let root = tempfile::tempdir().expect("a directory");
        let served = [read("1:lan=dhcp@192.168.10.0").expect("an attachment")];
        let mut watch = Asked::default();
        run(
            &served,
            &context(root.path()),
            (&mut Stand::default(), &mut watch, &mut told),
            &mut Vec::new(),
            Some(2),
        );
        assert_eq!(watch.longest, [Some(Duration::from_secs(30))]);
        // Neither: no end to the wait.
        let mut unwatched = Told::default();
        let mut watch = Asked::default();
        run(
            &served,
            &context(root.path()),
            (&mut Stand::default(), &mut watch, &mut unwatched),
            &mut Vec::new(),
            Some(2),
        );
        assert_eq!(watch.longest, [None]);
    }

    #[test]
    fn systemd_is_told_on_its_socket_and_its_watchdog_read_from_the_environment() {
        let root = tempfile::tempdir().expect("a directory");
        let path = root.path().join("notify");
        let listening = std::os::unix::net::UnixDatagram::bind(&path).expect("a socket");
        let mut systemd = Systemd {
            socket: path.to_str().map(str::to_owned),
            watchdog: Some(Duration::from_secs(1)),
        };
        systemd.tell("READY=1");
        let mut heard = [0_u8; 16];
        let length = listening.recv(&mut heard).expect("heard");
        assert_eq!(&heard[..length], b"READY=1");
        assert_eq!(systemd.watchdog(), Some(Duration::from_secs(1)));
        // Nobody to tell: nothing is.
        Systemd::default().tell("READY=1");
        // The test runner is no unit of systemd's: neither is named.
        let process = Systemd::of_the_process();
        assert_eq!(process.watchdog, None);
        // Named as systemd names them: microseconds, and none of nought or
        // of what is no number.
        let named = Systemd::named(Some("/run/notify".to_owned()), Some("60000000"));
        assert_eq!(named.socket.as_deref(), Some("/run/notify"));
        assert_eq!(named.watchdog, Some(Duration::from_mins(1)));
        for unwatched in [Some("0"), Some("soon"), None] {
            assert_eq!(
                Systemd::named(None, unwatched).watchdog,
                None,
                "{unwatched:?}"
            );
        }
    }

    #[test]
    fn a_table_that_refuses_is_said_once_and_again_once_it_takes() {
        let mut table = Stand {
            refusing: BTreeSet::from(["insert"]),
            ..Stand::default()
        };
        let mut told = Told::default();
        let (code, journal) = ran(
            &["1:lan=dhcp@192.168.10.0"],
            &mut table,
            (&mut Asked::default(), &mut told),
            3,
        );
        assert_eq!(code, 0);
        assert_eq!(journal.matches("the table is full").count(), 1, "{journal}");
        assert!(journal.starts_with("<3>atomos-ingress: the ingress program is not told"));
        // Never told whole: never ready.
        assert!(told.states.is_empty(), "{:?}", told.states);
    }

    #[test]
    fn a_watch_that_fails_ends_the_run() {
        let (code, journal) = ran(
            &["1:lan=dhcp@192.168.10.0"],
            &mut Stand::default(),
            (
                &mut Asked {
                    fails: true,
                    ..Asked::default()
                },
                &mut Told::default(),
            ),
            9,
        );
        assert_eq!(code, 1);
        assert!(journal.contains("cannot be watched"), "{journal}");
    }

    #[test]
    fn what_is_asked_wrongly_is_refused() {
        for (words, said) in [
            (&[][..], "is started by its units"),
            (&["lan"], "is no attachment"),
            (&["1:lan=early"], "limits no DHCP"),
            (
                &["1:lan=dhcp@192.168.10.0", "1:voice=dhcp@10.30.0.0"],
                "is given twice",
            ),
        ] {
            let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            let root = tempfile::tempdir().expect("a directory");
            let mut journal = Vec::new();
            let code = serve(
                &words,
                &context(root.path()),
                (&mut Stand::default(), &mut Told::default()),
                &mut journal,
                Some(1),
            );
            let journal = String::from_utf8(journal).expect("text");
            assert_eq!(code, 2, "{words:?}");
            assert!(journal.contains(said), "{journal}");
        }
    }

    #[test]
    fn the_machine_s_rounds_are_woken_by_kea_s_directory() {
        let root = tempfile::tempdir().expect("a directory");
        leased(root.path());
        let words = ["1:lan=dhcp@192.168.10.0".to_owned()];
        let mut journal = Vec::new();
        let mut told = Told::default();
        let code = serve(
            &words,
            &context(root.path()),
            (&mut Stand::default(), &mut told),
            &mut journal,
            Some(1),
        );
        assert_eq!(code, 0);
        assert_eq!(told.states, ["READY=1"]);
        // Neither Kea's directory nor the one above it.
        let mut elsewhere = context(root.path());
        elsewhere.kea = root.path().join("none").join("kea");
        let mut journal = Vec::new();
        let code = serve(
            &words,
            &elsewhere,
            (&mut Stand::default(), &mut Told::default()),
            &mut journal,
            None,
        );
        assert_eq!(code, 1);
        let journal = String::from_utf8(journal).expect("text");
        assert!(journal.contains("cannot be watched"), "{journal}");
    }

    #[test]
    fn the_watch_is_back_once_kea_writes_or_its_time_has_passed() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut watch = Inotify::on(directory.path()).expect("watched");
        // Nothing written: back once its time has passed.
        watch.wait(Some(Duration::ZERO)).expect("back");
        std::fs::write(directory.path().join("kea-leases4-lan.csv"), "written").expect("written");
        // Written: back at once, the events drained.
        watch.wait(None).expect("back");
        watch.wait(Some(Duration::ZERO)).expect("back");
        assert!(Inotify::on(&directory.path().join("none").join("kea")).is_err());
    }

    #[test]
    fn a_directory_not_there_yet_is_watched_for_from_above_until_it_is_made() {
        let directory = tempfile::tempdir().expect("a directory");
        let kea = directory.path().join("kea");
        let mut watch = Inotify::on(&kea).expect("watched from above");
        watch.wait(Some(Duration::ZERO)).expect("back");
        std::fs::create_dir(&kea).expect("made by the first Kea");
        // Its making wakes the watch, which watches it from then on.
        watch.wait(None).expect("back");
        std::fs::write(kea.join("kea-leases4-lan.csv"), "written").expect("written");
        watch.wait(None).expect("back");
        // Made as somebody else's first, then handed over: watched once it
        // is the writer's to read.
        let handed = directory.path().join("handed");
        std::fs::create_dir(&handed).expect("made");
        std::fs::set_permissions(&handed, std::fs::Permissions::from_mode(0o000))
            .expect("nobody's yet");
        let mut watch = Inotify::on(&handed).expect("watched from above");
        assert!(!watch.watching);
        std::fs::set_permissions(&handed, std::fs::Permissions::from_mode(0o750))
            .expect("handed over");
        watch.wait(None).expect("back");
        assert!(watch.watching);
        // A directory that is a file is watched as one: no events.
        let file = directory.path().join("file");
        std::fs::write(&file, "").expect("a file");
        assert!(Inotify::on(&file.join("kea")).is_err());
    }
}
