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
//! ([`layout::PINS`](atomos_ingress_definition::layout::PINS)), and Kea's state read by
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
//! (`READY=1`), and keeps systemd's watch by one
//! [`atomos_journal::notify::Watch`]: alive while it works, at rest once half
//! the watchdog's time passed with nothing written and no lease ended, and
//! watched again before the round a change brings. A writer that hangs in a
//! round is killed and started again, as one that fails is, after a wait
//! that grows. Where it is not running the table keeps what it was last
//! told, and a client whose lease ends meanwhile stays known until it runs
//! again.
//!
//! [`loader::source`]: crate::xdp::loader::source

#![expect(
    clippy::disallowed_types,
    reason = "a watch of its own of the leases' directory, its mask named until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
)]

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_error::said;
use atomos_ingress_definition::attachment::Attachment;
use atomos_ingress_definition::leases::{self, Held};
use atomos_journal::Priority;
use atomos_journal::message::ingress::{
    LEASE_HOLDERS_NOT_TOLD, LEASE_HOLDERS_TOLD, LEASES_NOT_WATCHED,
};
use atomos_journal::notify::{Supervisor, last_words};

use crate::program::{Context, attachments, unrun};
use crate::xdp::loader;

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

/// What tells a round when to run, and the clock it waits by.
pub trait Watch {
    /// Back once something Kea writes changed, or once `longest` has passed
    /// where there is one: whether something changed.
    ///
    /// # Errors
    ///
    /// Where the waiting itself failed.
    fn wait(&mut self, longest: Option<Duration>) -> Result<bool, std::io::Error>;

    /// The moment now, on the clock the waits are measured by.
    fn now(&self) -> Instant;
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

/// The networks of `served` told their clients: a round, then a wait until
/// something Kea writes changed or the first lease ended, for ever -- or for
/// `rounds`, a test's -- through `table` and `watch`, telling `supervisor`
/// once the table is told whole and keeping its watch, and saying what goes
/// wrong to `journal`: 1 where it could not wait, 0 after its rounds.
pub fn run<T: Table, W: Watch>(
    served: &[Attachment],
    context: &Context,
    (table, watch, supervisor): (&mut T, &mut W, &mut dyn Supervisor),
    journal: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> u8 {
    // What went wrong last, said once for as long as it does.
    let mut failing: Option<String> = None;
    let mut ready = false;
    let mut round = 0_u64;
    let mut watched = atomos_journal::notify::Watch::of(supervisor, watch.now());
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let held = held(served, &context.kea, now);
        let wanted = wanted(served, &held);
        match written(table, &wanted) {
            Ok(_) => {
                if failing.take().is_some() || !ready {
                    journal.say(
                        Priority::Info,
                        &LEASE_HOLDERS_TOLD,
                        format_args!(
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
                    journal.say(
                        Priority::Error,
                        &LEASE_HOLDERS_NOT_TOLD,
                        format_args!(
                            "the ingress program is not told every client that holds a lease: \
                             {why}"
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
        // When the first lease ends, on the waits' clock: past what the
        // clock holds, never.
        let ends = held.until.and_then(|until| {
            watch
                .now()
                .checked_add(Duration::from_secs(until.saturating_sub(now)))
        });
        loop {
            let waiting = watch.now();
            let bound = watched.until(supervisor, waiting, ends);
            let longest = [ends, bound]
                .into_iter()
                .flatten()
                .min()
                .map(|at| at.saturating_duration_since(waiting));
            let changed = match watch.wait(longest) {
                Ok(changed) => changed,
                Err(error) => {
                    // Its last words, after systemd is told it stops: they go
                    // by its stream and keep its unit, though it ends at once
                    // (decision 0256 §1).
                    last_words(supervisor, || {
                        journal.say(
                            Priority::Error,
                            &LEASES_NOT_WATCHED,
                            format_args!(
                                "Kea's leases in {} cannot be watched any longer: {}",
                                context.kea.display(),
                                said(&error)
                            ),
                        );
                    });
                    return 1;
                }
            };
            let woken = watch.now();
            // A round is due for a change or a lease ended; the watchdog's
            // half alone brings none.
            let due = changed || ends.is_some_and(|ends| woken >= ends);
            watched.woken(supervisor, woken, due);
            if due {
                break;
            }
        }
    }
}

/// `clients ATTACHMENT...` on the machine: [`run`] on the attachments
/// `invocation`, the tree's reading of the command line, names -- each
/// limiting DHCP, which the tree holds them to --, its rounds woken by
/// [`Inotify`] on Kea's state directory of `context`, and `supervisor`
/// told -- for ever, or for a test's `rounds`. 1 where the directory
/// cannot be watched, or where the units name one network twice, said;
/// the usage status, said, where none is.
pub fn serve<T: Table>(
    invocation: &Invocation,
    context: &Context,
    (table, supervisor): (&mut T, &mut dyn Supervisor),
    journal: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> u8 {
    let served = match attachments(invocation) {
        Ok(served) => served,
        Err(why) => return unrun(&why, journal),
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
            journal.say(
                Priority::Error,
                &LEASES_NOT_WATCHED,
                format_args!(
                    "Kea's leases in {} cannot be watched: {}",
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
    pub fn on(directory: &Path) -> Result<Self, std::io::Error> {
        use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};
        #[expect(
            clippy::disallowed_methods,
            reason = "a watch of its own of the leases' directory, granted until 04-servingusers4 takes it onto atomos-event-loop's FileWatch (ci/owners.tsv, roadmap M22.622)"
        )]
        let descriptor = inotify::init(CreateFlags::NONBLOCK)?;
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
    fn watched(&mut self) -> Result<bool, std::io::Error> {
        use atomos_syscall::fs::inotify::{self, WatchFlags};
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
            Err(atomos_syscall_process::Errno::NOENT | atomos_syscall_process::Errno::ACCESS) => {
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }
}

impl Watch for Inotify {
    fn wait(&mut self, longest: Option<Duration>) -> Result<bool, std::io::Error> {
        use atomos_syscall::event::{PollFd, PollFlags, poll};
        use atomos_syscall::time::Timespec;
        let timeout = longest.map(Timespec::from);
        let mut watched = [PollFd::new(&self.descriptor, PollFlags::IN)];
        let changed = poll(&mut watched, timeout.as_ref())? > 0;
        // Whatever it was, the next round reads every file again: the
        // events are read away, until none is left.
        atomos_syscall::fs::inotify::drained(&self.descriptor, drop)?;
        // Made meanwhile: watched from now on.
        self.watched().map(|_| changed)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    use atomos_arguments::Invocation;
    use atomos_ingress_definition::attachment::read;
    use atomos_ingress_definition::leases::Held;
    use atomos_journal::message::ingress::{
        INGRESS_ASKED_WRONGLY, LEASE_HOLDERS_NOT_TOLD, LEASE_HOLDERS_TOLD, LEASES_NOT_WATCHED,
    };
    use atomos_journal::notify::{RESTING, Told};
    use atomos_journal::{Priority, Recording};

    use super::{Inotify, Table, Watch, held, run, serve, wanted, written};
    use crate::command_line::COMMAND_LINE;
    use crate::program::Context;
    use crate::xdp::loader::source;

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

    /// A watch on a clock of its own, saying how long it was asked to wait:
    /// back at once where its next answer is a change, and -- the clock
    /// moved by the whole wait -- once `longest` has passed where it is
    /// none; a change where it has no answers left.
    #[derive(Debug)]
    struct Asked {
        longest: Vec<Option<Duration>>,
        changes: std::collections::VecDeque<bool>,
        fails: bool,
        clock: Instant,
    }

    impl Default for Asked {
        fn default() -> Self {
            Self {
                longest: Vec::new(),
                changes: std::collections::VecDeque::new(),
                fails: false,
                clock: Instant::now(),
            }
        }
    }

    impl Watch for Asked {
        fn wait(&mut self, longest: Option<Duration>) -> std::io::Result<bool> {
            self.longest.push(longest);
            if self.fails {
                return Err(std::io::Error::other("no watch"));
            }
            let changed = self.changes.pop_front().unwrap_or(true);
            if !changed {
                self.clock += longest.expect("a wait that ends");
            }
            Ok(changed)
        }

        fn now(&self) -> Instant {
            self.clock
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

    fn context(root: &std::path::Path) -> Context {
        Context {
            object: root.join("ingress.o"),
            pins: root.join("bpf"),
            interfaces: root.join("net"),
            protected: root.join("protected"),
            cards: root.join("cards"),
            packets: root.join("packet"),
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
            atomos_ingress_definition::leases::of(&root.join("kea"), "lan"),
            format!("{HEADER}\n{lease}\n"),
        )
        .expect("the leases");
    }

    fn ran(
        words: &[&str],
        table: &mut Stand,
        (watch, told): (&mut Asked, &mut Told),
        rounds: u64,
    ) -> (u8, Recording) {
        let root = tempfile::tempdir().expect("a directory");
        leased(root.path());
        let served = crate::program::attachments(&invoked(words)).expect("asked rightly");
        let mut journal = Recording::default();
        let code = run(
            &served,
            &context(root.path()),
            (table, watch, told),
            &mut journal,
            Some(rounds),
        );
        (code, journal)
    }

    #[test]
    fn each_network_s_clients_are_read_from_its_kea_s_files() {
        let root = tempfile::tempdir().expect("a directory");
        leased(root.path());
        let voice = "10.30.0.7,02:00:00:00:00:02,,43200,5000,169738240,0,0,,0,,0";
        std::fs::write(
            atomos_ingress_definition::leases::of(&root.path().join("kea"), "voice"),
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
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(table.keys, BTreeSet::from([source(1, ONE)]));
        // Said once, at the first round: the second changed nothing.
        assert_eq!(journal.said(), ["lease-holders-told"]);
        let told_of = journal.of(&LEASE_HOLDERS_TOLD);
        assert_eq!(told_of[0].priority, Priority::Info);
        assert!(told_of[0].text.contains(" 1 "), "{journal:?}");
        assert_eq!(watch.longest.len(), 1);
        assert!(watch.longest[0].is_some_and(|longest| longest > Duration::from_secs(3600)));
        // Ready once, after the first round; no watchdog, so no beat.
        assert_eq!(told.states(), ["READY=1"]);
    }

    /// Verifies: REQ-OBSERVE-392. Technique: state-transition. Oracle:
    /// specification, `atomos_journal::notify::Watch`.
    ///
    /// Watched, the writer waits half the watchdog's time at the most; a
    /// wait that ends there with nothing written rests, and runs no round
    /// for it; the next waits only for Kea and the first lease's end, and
    /// what they bring has it watched again before the round. Kea's change
    /// before the half is told nothing.
    #[test]
    fn a_watched_writer_rests_unwoken_and_is_watched_again_before_its_round() {
        let mut watch = Asked {
            changes: [false, true, true].into(),
            ..Asked::default()
        };
        let mut told = Told::watched(Duration::from_mins(1));
        let mut table = Stand::default();
        let (code, journal) = ran(
            &["1:lan=dhcp@192.168.10.0"],
            &mut table,
            (&mut watch, &mut told),
            3,
        );
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(watch.longest[0], Some(Duration::from_secs(30)));
        // At rest: the lease's end alone, far away.
        assert!(
            watch.longest[1].is_some_and(|longest| longest > Duration::from_secs(3600)),
            "{:?}",
            watch.longest
        );
        assert_eq!(watch.longest[2], Some(Duration::from_secs(30)));
        assert_eq!(watch.longest.len(), 3);
        assert_eq!(
            told.states(),
            ["READY=1", RESTING, "WATCHDOG_USEC=60000000"]
        );
        // Three rounds, the rest's wait none of them: said once.
        assert_eq!(journal.said(), ["lease-holders-told"]);
        // No lease to wait for: resting, no end to the wait.
        let root = tempfile::tempdir().expect("a directory");
        let served = [read("1:lan=dhcp@192.168.10.0").expect("an attachment")];
        let mut watch = Asked {
            changes: [false].into(),
            ..Asked::default()
        };
        run(
            &served,
            &context(root.path()),
            (
                &mut Stand::default(),
                &mut watch,
                &mut Told::watched(Duration::from_mins(1)),
            ),
            &mut Vec::new(),
            Some(2),
        );
        assert_eq!(watch.longest, [Some(Duration::from_secs(30)), None]);
        // Unwatched: no end to the wait.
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
        assert_eq!(unwatched.states(), ["READY=1"]);
    }

    /// Verifies: REQ-OBSERVE-392. Technique: boundary. Oracle:
    /// specification.
    ///
    /// The first lease's end brings a round as a change does, and is no
    /// rest: a wait that ends at it -- before the watchdog's half -- has
    /// the round run unwatched by any word, and one that ends at it while
    /// the writer rests has it watched again first.
    #[test]
    fn a_lease_s_end_brings_a_round_as_a_change_does() {
        let root = tempfile::tempdir().expect("a directory");
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let lease = format!(
            "192.168.10.100,02:00:00:00:00:01,,43200,{},3232238080,0,0,,0,,0",
            wall + 3600
        );
        std::fs::create_dir_all(root.path().join("kea")).expect("Kea's directory");
        std::fs::write(
            atomos_ingress_definition::leases::of(&root.path().join("kea"), "lan"),
            format!("{HEADER}\n{lease}\n"),
        )
        .expect("the leases");
        let served = [read("1:lan=dhcp@192.168.10.0").expect("an attachment")];
        let mut watch = Asked {
            changes: [false, false].into(),
            ..Asked::default()
        };
        let mut told = Told::watched(Duration::from_secs(3600) * 24);
        run(
            &served,
            &context(root.path()),
            (&mut Stand::default(), &mut watch, &mut told),
            &mut Vec::new(),
            Some(2),
        );
        // The lease's hour, within the watchdog's twelve: one wait, ended
        // at the lease, and a round.
        assert_eq!(watch.longest.len(), 1, "{:?}", watch.longest);
        assert!(
            watch.longest[0].is_some_and(|longest| longest <= Duration::from_secs(3600)),
            "{:?}",
            watch.longest
        );
        assert_eq!(told.states(), ["READY=1"]);
        let mut watch = Asked {
            changes: [false, false].into(),
            ..Asked::default()
        };
        let mut told = Told::watched(Duration::from_mins(1));
        run(
            &served,
            &context(root.path()),
            (&mut Stand::default(), &mut watch, &mut told),
            &mut Vec::new(),
            Some(2),
        );
        assert_eq!(watch.longest.len(), 2, "{:?}", watch.longest);
        assert_eq!(
            told.states(),
            ["READY=1", RESTING, "WATCHDOG_USEC=60000000"]
        );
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
        // Said once for the three rounds it lasted, with its cause.
        assert_eq!(journal.said(), ["lease-holders-not-told"]);
        let refused = journal.of(&LEASE_HOLDERS_NOT_TOLD);
        assert_eq!(refused[0].priority, Priority::Error);
        assert!(
            refused[0].text.ends_with(": the table is full"),
            "{journal:?}"
        );
        // Never told whole: never ready.
        assert!(told.states().is_empty(), "{:?}", told.states());
    }

    #[test]
    fn a_watch_that_fails_ends_the_run() {
        let mut told = Told::default();
        let (code, journal) = ran(
            &["1:lan=dhcp@192.168.10.0"],
            &mut Stand::default(),
            (
                &mut Asked {
                    fails: true,
                    ..Asked::default()
                },
                &mut told,
            ),
            9,
        );
        assert_eq!(code, 1);
        assert_eq!(journal.said(), ["lease-holders-told", "leases-not-watched"]);
        let unwatched = journal.of(&LEASES_NOT_WATCHED);
        assert_eq!(unwatched[0].priority, Priority::Error);
        assert!(unwatched[0].text.ends_with(": no watch"), "{journal:?}");
        // systemd told it stops before its last line, which the process's
        // journal then says by its stream (decision 0256 §1).
        assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
    }

    /// The invocation `clients` with `attachments` is, as its tree reads
    /// it.
    fn invoked(attachments: &[&str]) -> Invocation {
        let words: Vec<&str> = std::iter::once("clients")
            .chain(attachments.iter().copied())
            .collect();
        atomos_testkit::command_line::started(&COMMAND_LINE, &words)
            .unwrap_or_else(|why| panic!("{why}"))
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- one network twice,
    /// which the tree reads, and none, which only a hand-made invocation
    /// is. Oracle: specification (the coordinator's ruling of 2026-12-27:
    /// the network the units name twice a failed run, its one sentence at
    /// error; none the usage status; nothing told).
    #[test]
    fn what_is_asked_wrongly_is_refused() {
        let none = Invocation {
            path: vec![COMMAND_LINE.root, &crate::command_line::CLIENTS],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        let twice = invoked(&["1:lan=dhcp@192.168.10.0", "1:voice=dhcp@10.30.0.0"]);
        for (invocation, why, status) in [
            (&none, crate::program::Asked::Usage, 2),
            (
                &twice,
                crate::program::Asked::Twice("1:voice=dhcp@10.30.0.0".to_owned()),
                1,
            ),
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let mut journal = Recording::default();
            let mut told = Told::default();
            let code = serve(
                invocation,
                &context(root.path()),
                (&mut Stand::default(), &mut told),
                &mut journal,
                Some(1),
            );
            assert_eq!(code, status, "{journal:?}");
            assert_eq!(journal.said(), ["ingress-asked-wrongly"]);
            let asked = journal.of(&INGRESS_ASKED_WRONGLY);
            assert_eq!(asked[0].priority, Priority::Error);
            assert_eq!(asked[0].text, atomos_error::said(&why));
            assert!(told.states().is_empty(), "{told:?}");
        }
    }

    #[test]
    fn the_machine_s_rounds_are_woken_by_kea_s_directory() {
        let root = tempfile::tempdir().expect("a directory");
        leased(root.path());
        let invocation = invoked(&["1:lan=dhcp@192.168.10.0"]);
        let mut journal = Vec::new();
        let mut told = Told::default();
        let code = serve(
            &invocation,
            &context(root.path()),
            (&mut Stand::default(), &mut told),
            &mut journal,
            Some(1),
        );
        assert_eq!(code, 0);
        assert_eq!(told.states(), ["READY=1"]);
        // Neither Kea's directory nor the one above it.
        let mut elsewhere = context(root.path());
        elsewhere.kea = root.path().join("none").join("kea");
        let mut journal = Recording::default();
        let code = serve(
            &invocation,
            &elsewhere,
            (&mut Stand::default(), &mut Told::default()),
            &mut journal,
            None,
        );
        assert_eq!(code, 1);
        assert_eq!(journal.said(), ["leases-not-watched"]);
        let unwatched = journal.of(&LEASES_NOT_WATCHED);
        assert_eq!(unwatched[0].priority, Priority::Error);
        assert!(
            unwatched[0]
                .text
                .contains(&elsewhere.kea.display().to_string()),
            "{journal:?}"
        );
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
