// SPDX-License-Identifier: GPL-3.0-or-later

//! A source of the tests' own: a machine of four processors, its
//! processes, interfaces, disks and file systems scripted, each reading
//! the last a step further, and the signals it is sent recorded and
//! answered as a test chooses. Its processes hang under their parents --
//! `systemd` over the session and the remote shell, the kernel's thread
//! keeper over a worker -- and give their details, memory maps and open
//! files: another person's are refused, an ended one's are gone, and each
//! listing read gives a little more dirty memory than the last.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use atomos_syscall_process::Errno;
use atomos_system_monitor_model::accounts::{Accounts, UserDatabase};
use atomos_system_monitor_model::file_systems::FileSystem;
use atomos_system_monitor_model::open_files::{Kind, OpenFile};
use atomos_system_monitor_model::proc::cpu::{Cpus, Ticks};
use atomos_system_monitor_model::proc::diskstats::Disk;
use atomos_system_monitor_model::proc::io::Io;
use atomos_system_monitor_model::proc::maps::Map;
use atomos_system_monitor_model::proc::meminfo::Memory;
use atomos_system_monitor_model::proc::net_dev::Interface;
use atomos_system_monitor_model::proc::stat::{Stat, State};
use atomos_system_monitor_model::proc::uptime::Uptime;
use atomos_system_monitor_model::reader;
use atomos_system_monitor_model::sample::{
    Details, Extra, FileSystems, Found, Names, ProcessFiles, ProcessSample, Sample, Source, Wanted,
};
use atomos_system_monitor_model::signal::{self, Action, Target};
use atomos_user_database::multiplexer::{Holding, Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};

/// The person's own user ID on the scripted machine.
pub(crate) const ADA: u32 = 1000;

/// Another person's.
pub(crate) const BOB: u32 = 1001;

/// The process that ends after the fourth reading.
pub(crate) const CARGO: u32 = 1305;

/// The person's browser, which lives throughout.
pub(crate) const FIREFOX: u32 = 1290;

/// The person's shell, whose memory maps are named so that the one order
/// of names and a collation of code points put them apart.
pub(crate) const SHELL: u32 = 812;

/// The files the shell's maps are of, as written into its maps.
pub(crate) const SHELL_MAPPED: [&str; 7] = [
    "/opt/b",
    "/opt/B",
    "/opt/a",
    "/opt/\u{C9}",
    "/opt/e",
    "/opt/file10",
    "/opt/file2",
];

/// The kernel's thread keeper.
pub(crate) const KTHREADD: u32 = 2;

/// Another person's remote shell.
pub(crate) const SSHD: u32 = 2001;

/// A process of the person's whose name and arguments are written as
/// Pango markup would be, which the window must show as written.
pub(crate) const FORGED: u32 = 3000;

/// Its name and its command line.
pub(crate) const MARKUP: &str = "<i>forged</i> & <b>";

/// The boot, in seconds after the epoch: 2025-03-01 08:00 in the zone the
/// test runs in, in an earlier year than any run of the tests, so that the
/// processes' start is written as a date alone, the same whenever and
/// wherever the tests run -- the window writes it in the zone it runs in,
/// and 08:00 UTC was the last day of February at UTC-12, which failed the
/// goldens under the flakes stage's zones.
pub(crate) fn boot() -> u64 {
    glib::DateTime::from_local(2025, 3, 1, 8, 0, 0.0)
        .ok()
        .and_then(|boot| u64::try_from(boot.to_unix()).ok())
        .unwrap_or_else(|| panic!("2025-03-01 08:00 is a time in every zone"))
}

/// The scripted machine's accounts, named by a user database of the
/// test's own as the reader names a machine's.
fn accounts() -> Named {
    let directory = atomos_testkit::shallow::directory("system-monitor-accounts")
        .expect("a directory for the database's socket");
    let multiplexer = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("root", 0), user("ada", 1000), user("bob", 1001)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let mut accounts = Accounts::default();
    accounts.ask(
        &[0, 1000, 1001].into_iter().collect(),
        &Database::at(multiplexer.socket().to_path_buf(), WITHIN),
    );
    Named::Asked(Arc::new(accounts))
}

/// The scripted machine's accounts' names: those asked once of a database
/// of the test's own, or asked at every table of a database the test
/// holds.
#[derive(Debug)]
pub(crate) enum Named {
    /// Asked once.
    Asked(Arc<Accounts>),
    /// Asked at every table, as the reader asks a machine's.
    Database(UserDatabase),
}

impl Names for Named {
    fn named(&self, uids: &BTreeSet<u32>) -> Arc<Accounts> {
        match self {
            Self::Asked(accounts) => Arc::clone(accounts),
            Self::Database(database) => database.named(uids),
        }
    }
}

/// A user database the test holds: its socket's directory, and the
/// multiplexer that holds every call until the test lets it go.
#[derive(Debug)]
pub(crate) struct HeldDatabase {
    /// The directory of its socket.
    _directory: atomos_testkit::shallow::Directory,
    /// The multiplexer.
    pub(crate) multiplexer: Multiplexer,
    /// Its hold.
    pub(crate) holding: Holding,
}

/// What the source was asked to send, and what it answers.
#[derive(Debug, Default)]
pub(crate) struct Signals {
    /// Every signal sent, in order.
    pub(crate) sent: Vec<(u32, Action)>,
    /// What the next signals are answered with; sent where none.
    pub(crate) refusal: Option<signal::Error>,
}

/// The scripted machine.
#[derive(Debug)]
pub(crate) struct Scripted {
    /// The readings made, shared with the process files.
    readings: Arc<AtomicU64>,
    /// Whether a reading fails.
    unreadable: bool,
    /// The file systems.
    mounts: Arc<Mounts>,
    /// The reading that panics, where one does.
    panics_at: Option<u64>,
    /// The time between two readings, in centiseconds.
    spacing: u64,
    /// The processes each reading leaves out.
    omitted: usize,
    /// The ticks a second the System Monitor itself takes, where the
    /// machine lists it.
    own_share: Option<u64>,
    /// Whether the machine runs the process named as markup.
    forged: bool,
    /// One process's own files.
    files: Arc<Files>,
    /// The extras each reading was asked for, in order.
    pub(crate) wanted: Arc<Mutex<Vec<Wanted>>>,
    /// The processors.
    cpus: usize,
    /// The accounts' names.
    names: Arc<Named>,
    /// The signals, shared with the test.
    pub(crate) signals: Arc<Mutex<Signals>>,
}

impl Scripted {
    /// The machine of four processors.
    pub(crate) fn new() -> Self {
        Self::with_cpus(4)
    }

    /// The machine of `cpus` processors.
    pub(crate) fn with_cpus(cpus: usize) -> Self {
        let readings = Arc::new(AtomicU64::new(0));
        Self {
            files: Arc::new(Files::of(&readings)),
            readings,
            unreadable: false,
            mounts: Arc::new(Mounts::default()),
            panics_at: None,
            spacing: 100,
            omitted: 0,
            own_share: None,
            forged: false,
            wanted: Arc::default(),
            cpus,
            names: Arc::new(accounts()),
            signals: Arc::default(),
        }
    }

    /// A machine whose user database does not answer: its processes are
    /// shown by their users' numbers.
    pub(crate) fn unnamed() -> Self {
        let directory = atomos_testkit::shallow::directory("system-monitor-unnamed")
            .expect("a directory with no database's socket");
        let mut accounts = Accounts::default();
        accounts.ask(
            &[0, 1000, 1001].into_iter().collect(),
            &Database::at(directory.path().join("io.systemd.Multiplexer"), WITHIN),
        );
        Self {
            names: Arc::new(Named::Asked(Arc::new(accounts))),
            ..Self::new()
        }
    }

    /// A machine whose user database answers a record of ada's that
    /// systemd's rules refuse: her processes are shown by her number, and
    /// every other user by name.
    pub(crate) fn refused() -> Self {
        let directory = atomos_testkit::shallow::directory("system-monitor-refused")
            .expect("a directory for the database's socket");
        let multiplexer = Multiplexer::serving(
            &directory.path().join("io.systemd.Multiplexer"),
            Records {
                users: vec![user("root", 0), user("-", ADA), user("bob", BOB)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let mut accounts = Accounts::default();
        accounts.ask(
            &[0, ADA, BOB].into_iter().collect(),
            &Database::at(multiplexer.socket().to_path_buf(), WITHIN),
        );
        Self {
            names: Arc::new(Named::Asked(Arc::new(accounts))),
            ..Self::new()
        }
    }

    /// A machine whose user database holds every call until the test lets
    /// it go, as one stalled behind its socket's service does: each table
    /// waits for its names.
    pub(crate) fn names_held() -> (Self, HeldDatabase) {
        let directory = atomos_testkit::shallow::directory("system-monitor-held")
            .expect("a directory for the database's socket");
        let multiplexer = Multiplexer::serving(
            &directory.path().join("io.systemd.Multiplexer"),
            Records {
                users: vec![user("root", 0), user("ada", ADA), user("bob", BOB)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let holding = multiplexer.hold();
        let database = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
        let machine = Self {
            names: Arc::new(Named::Database(UserDatabase::new(database))),
            ..Self::new()
        };
        (
            machine,
            HeldDatabase {
                _directory: directory,
                multiplexer,
                holding,
            },
        )
    }

    /// A machine whose state cannot be read.
    pub(crate) fn unreadable() -> Self {
        Self {
            unreadable: true,
            ..Self::new()
        }
    }

    /// A machine whose file systems cannot be read.
    pub(crate) fn file_systems_unreadable() -> Self {
        Self {
            mounts: Arc::new(Mounts {
                unreadable: true,
                held: None,
            }),
            ..Self::new()
        }
    }

    /// A machine whose file systems do not answer until the test lets go
    /// of the [`Hold`] it is handed, as a hard-mounted NFS share whose
    /// server is gone.
    pub(crate) fn file_systems_held() -> (Self, Arc<Hold>) {
        let hold = Arc::new(Hold::default());
        let machine = Self {
            mounts: Arc::new(Mounts {
                unreadable: false,
                held: Some(Arc::clone(&hold)),
            }),
            ..Self::new()
        };
        (machine, hold)
    }

    /// A machine whose reading `step` panics.
    pub(crate) fn panicking_at(step: u64) -> Self {
        Self {
            panics_at: Some(step),
            ..Self::new()
        }
    }

    /// A machine read every `spacing` centiseconds.
    pub(crate) fn spaced(spacing: u64) -> Self {
        Self {
            spacing,
            ..Self::new()
        }
    }

    /// A machine of more processes than a reading holds, `omitted` of
    /// them left out.
    pub(crate) fn omitting(omitted: usize) -> Self {
        Self {
            omitted,
            ..Self::new()
        }
    }

    /// A machine whose details and listings panic as they are read.
    pub(crate) fn listings_panicking() -> Self {
        let machine = Self::new();
        Self {
            files: Arc::new(Files {
                panics: true,
                ..Files::of(&machine.readings)
            }),
            ..machine
        }
    }

    /// A machine whose memory maps are not read until the test lets go of
    /// the [`Hold`] it is handed, as a browser's maps take the kernel a
    /// while to write.
    pub(crate) fn maps_held() -> (Self, Arc<Hold>) {
        let hold = Arc::new(Hold::default());
        let machine = Self::new();
        let machine = Self {
            files: Arc::new(Files {
                held: Some(Arc::clone(&hold)),
                ..Files::of(&machine.readings)
            }),
            ..machine
        };
        (machine, hold)
    }

    /// A machine that lists the System Monitor itself, taking `share` ticks
    /// a second of the processors' four hundred.
    pub(crate) fn busy_self(share: u64) -> Self {
        Self {
            own_share: Some(share),
            ..Self::new()
        }
    }

    /// A machine that runs a process of the person's named and run with
    /// [`MARKUP`].
    pub(crate) fn forged() -> Self {
        Self {
            forged: true,
            ..Self::new()
        }
    }

    /// What each reading was asked for, as the test reads it.
    pub(crate) fn wanted(&self) -> Arc<Mutex<Vec<Wanted>>> {
        Arc::clone(&self.wanted)
    }

    /// The processes of reading `step`, the extras `wanted` asks for, in
    /// the order of their IDs as the kernel lists them; none where
    /// `processes` is not asked.
    fn listed_processes(&self, step: u64, wanted: Wanted, processes: bool) -> Vec<ProcessSample> {
        let own = self.own_share.map(|share| {
            process(
                std::process::id(),
                1,
                "atomos-system-monitor",
                ADA,
                share,
                50 << 20,
                step,
                wanted,
            )
        });
        let mut listed: Vec<ProcessSample> = [
            process(1, 0, "systemd", 0, 0, 12 << 20, step, wanted),
            process(KTHREADD, 0, "kthreadd", 0, 0, 0, step, wanted),
            process(40, KTHREADD, "kworker/0:1", 0, 1, 0, step, wanted),
            process(SHELL, 1, "gnome-shell", ADA, 30, 420 << 20, step, wanted),
            process(FIREFOX, SHELL, "firefox", ADA, 60, 1 << 30, step, wanted),
            process(CARGO, SHELL, "cargo", ADA, 5, 90 << 20, step, wanted),
            process(SSHD, 1, "sshd", BOB, 10, 8 << 20, step, wanted),
            process(2200, SSHD, "bash", BOB, 0, 5 << 20, step, wanted),
        ]
        .into_iter()
        .chain(own)
        .chain(self.forged.then(|| {
            let mut forged = process(FORGED, SHELL, MARKUP, ADA, 1, 1 << 20, step, wanted);
            forged.arguments = MARKUP.split(' ').map(str::to_owned).collect();
            forged
        }))
        // The build ends after the fourth reading.
        .filter(|process| processes && (process.stat.pid != CARGO || step <= 4))
        .collect();
        listed.sort_by_key(|process| process.stat.pid);
        listed
    }

    /// The signals sent, as the test reads them.
    pub(crate) fn signals(&self) -> Arc<Mutex<Signals>> {
        Arc::clone(&self.signals)
    }
}

/// The signals' record, its lock taken.
pub(crate) fn sent(signals: &Mutex<Signals>) -> Vec<(u32, Action)> {
    signals
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .sent
        .clone()
}

/// Has the next signals answered with `refusal`.
pub(crate) fn refuse(signals: &Mutex<Signals>, refusal: Option<signal::Error>) {
    signals
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .refusal = refusal;
}

/// A process of the script, under `parent`, at reading `step`: `share`
/// ticks a second of the processors, `memory` bytes resident beyond what
/// it shares, the extras `wanted` asks for.
#[expect(
    clippy::too_many_arguments,
    reason = "a process of the script is written in one line of the table"
)]
fn process(
    pid: u32,
    parent: u32,
    name: &str,
    uid: u32,
    share: u64,
    memory: u64,
    step: u64,
    wanted: Wanted,
) -> ProcessSample {
    let state = if share > 0 {
        State::Running
    } else {
        State::Sleeping
    };
    let extra = |extra: Extra| wanted.extras.contains(extra);
    ProcessSample {
        stat: Stat {
            pid,
            name: name.to_owned(),
            state,
            parent,
            user_ticks: share * step,
            system_ticks: 0,
            priority: 20,
            nice: if uid == BOB { 5 } else { 0 },
            start_ticks: u64::from(pid) * 10,
        },
        uid,
        virtual_size: memory * 4 + (64 << 20),
        resident: memory + 4096,
        shared: 4096,
        io: (uid == ADA).then_some(Io {
            read_bytes: 1_000_000 * step * u64::from(pid % 3),
            write_bytes: 250_000 * step * u64::from(pid % 2),
        }),
        arguments: vec![format!("/usr/bin/{name}"), "--scripted".to_owned()],
        extras: Found {
            writable: extra(Extra::Writable).then_some(memory / 2),
            security_context: extra(Extra::SecurityContext).then(|| "unconfined".to_owned()),
            waiting_channel: (extra(Extra::WaitingChannel) && state == State::Sleeping)
                .then(|| "do_epoll_wait".to_owned()),
            control_group: extra(Extra::ControlGroup).then(|| format!("0::/scripted/{name}.scope")),
        },
    }
}

impl Source for Scripted {
    fn sample(&mut self, wanted: &Wanted) -> Result<Sample, reader::Error> {
        self.wanted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(*wanted);
        let processes = wanted.processes;
        if self.unreadable {
            return Err(reader::Error::Unreadable {
                path: PathBuf::from("/proc/stat"),
                source: Errno::ACCESS,
            });
        }
        // Ordering: Relaxed -- a count whose own value is all that is read, here and by
        // the process files; no other data is published through it.
        let step = self.readings.fetch_add(1, Ordering::Relaxed) + 1;
        assert_ne!(
            self.panics_at,
            Some(step),
            "the scripted reading {step} panics"
        );
        // Each second, a hundred ticks a processor, a quarter of them busy
        // on the first, more on each next, and ten more every third second,
        // so that a graph is no flat line.
        let each: Vec<Ticks> = (0..self.cpus as u64)
            .map(|cpu| Ticks {
                busy: (25 + 15 * cpu) * step + 10 * (step / 3),
                idle: (75 - 15 * cpu) * step - 10 * (step / 3),
            })
            .collect();
        let total = each
            .iter()
            .fold(Ticks { busy: 0, idle: 0 }, |sum, cpu| Ticks {
                busy: sum.busy + cpu.busy,
                idle: sum.idle + cpu.idle,
            });
        Ok(Sample {
            uptime: Uptime {
                centiseconds: self.spacing * step,
            },
            cpus: Cpus {
                total,
                each,
                boot: boot(),
            },
            memory: Memory {
                total: 16 << 30,
                available: 10 << 30,
                buffers: 1 << 30,
                cached: 3 << 30,
                reclaimable: 1 << 29,
                swap_total: 4 << 30,
                swap_free: 3 << 30,
            },
            interfaces: vec![Interface {
                name: "enp1s0".to_owned(),
                received: 2_500_000 * step + 1_000_000 * (step / 4),
                sent: 400_000 * step,
            }],
            disks: vec![Disk {
                major: 259,
                minor: 0,
                name: "nvme0n1".to_owned(),
                sectors_read: 20_000 * step + 4_000 * (step / 5),
                sectors_written: 6_000 * step,
            }],
            processes: self.listed_processes(step, *wanted, processes),
            omitted: if processes { self.omitted } else { 0 },
        })
    }

    fn mounts(&self) -> Arc<dyn FileSystems> {
        Arc::clone(&self.mounts) as Arc<dyn FileSystems>
    }

    fn process_files(&self) -> Arc<dyn ProcessFiles> {
        Arc::clone(&self.files) as Arc<dyn ProcessFiles>
    }

    fn send(&self, target: &Target, action: Action) -> Result<(), signal::Error> {
        let mut signals = self.signals.lock().unwrap_or_else(PoisonError::into_inner);
        signals.sent.push((target.pid, action));
        signals.refusal.map_or(Ok(()), Err)
    }

    fn own_uid(&self) -> u32 {
        ADA
    }

    fn names(&self) -> Arc<dyn Names> {
        Arc::clone(&self.names) as Arc<dyn Names>
    }
}

/// The scripted machine's process files: each read counted, and gone
/// once the build ends after the fourth reading of the machine.
#[derive(Debug)]
pub(crate) struct Files {
    /// The machine's readings so far.
    readings: Arc<AtomicU64>,
    /// The details and listings read so far.
    listings: AtomicU64,
    /// Whether a details or listing read panics.
    panics: bool,
    /// The gate a memory maps' read waits at, where one does.
    held: Option<Arc<Hold>>,
}

impl Files {
    /// The process files of the machine whose readings are `readings`.
    fn of(readings: &Arc<AtomicU64>) -> Self {
        Self {
            readings: Arc::clone(readings),
            listings: AtomicU64::new(0),
            panics: false,
            held: None,
        }
    }

    /// The process `target` names, at the last reading: gone where it has
    /// ended, refused where it is another person's and `own` is asked;
    /// counts the read, and panics where the machine's listings do.
    fn listed(&self, target: &Target, own: bool) -> Result<u64, reader::Error> {
        assert!(!self.panics, "the scripted listing panics");
        // Ordering: Relaxed -- counts whose own values are all that is read; no other
        // data is published through them.
        let reads = self.listings.fetch_add(1, Ordering::Relaxed) + 1;
        if target.pid == CARGO && self.readings.load(Ordering::Relaxed) > 4 {
            return Err(reader::Error::Gone { pid: target.pid });
        }
        if own && target.uid != ADA {
            return Err(reader::Error::Refused { pid: target.pid });
        }
        Ok(reads)
    }
}

impl ProcessFiles for Files {
    fn details(&self, target: &Target) -> Result<Details, reader::Error> {
        self.listed(target, false)?;
        // A kernel thread has no memory of its own, and here no security
        // context either, as on a kernel without a security module.
        if target.pid == KTHREADD {
            return Ok(Details {
                found: Found {
                    writable: None,
                    security_context: None,
                    waiting_channel: Some("kthreadd".to_owned()),
                    control_group: Some("0::/".to_owned()),
                },
            });
        }
        Ok(Details {
            found: Found {
                writable: Some(64 << 20),
                security_context: Some("unconfined".to_owned()),
                waiting_channel: Some("do_epoll_wait".to_owned()),
                control_group: Some(format!("0::/scripted/{}.scope", target.name)),
            },
        })
    }

    fn memory_maps(&self, target: &Target) -> Result<Vec<Map>, reader::Error> {
        if let Some(hold) = &self.held {
            hold.wait();
        }
        let reads = self.listed(target, true)?;
        let map = |start: u64, pages: u64, permissions: &str, path: &str, dirty: u64| Map {
            start,
            end: start + pages * 4096,
            permissions: permissions.to_owned(),
            offset: 0,
            device: "103:02".to_owned(),
            inode: if path.is_empty() { 0 } else { 393_224 },
            path: path.to_owned(),
            private_clean: 8192,
            private_dirty: dirty,
            shared_clean: 4096,
            shared_dirty: 0,
        };
        if target.pid == SHELL {
            return Ok(SHELL_MAPPED
                .iter()
                .zip(0..)
                .map(|(path, index)| map(0x7f00_0000_0000 + index * 0x1_0000, 1, "r--p", path, 0))
                .collect());
        }
        Ok(vec![
            map(
                0x5555_5555_4000,
                16,
                "r-xp",
                &format!("/usr/bin/{}", target.name),
                0,
            ),
            map(0x7f00_0000_0000, 64, "rw-p", "", 4096 * reads),
            map(
                0x7fff_f7a0_0000,
                4,
                "r--p",
                "/usr/lib/x86_64-linux-gnu/libc.so.6",
                0,
            ),
        ])
    }

    fn open_files(&self, target: &Target) -> Result<Vec<OpenFile>, reader::Error> {
        let reads = self.listed(target, true)?;
        Ok(vec![
            OpenFile {
                descriptor: 0,
                kind: Kind::File,
                object: "/dev/null".to_owned(),
            },
            OpenFile {
                descriptor: 3,
                kind: Kind::LocalSocket,
                object: "/run/user/1000/bus".to_owned(),
            },
            OpenFile {
                descriptor: 12,
                kind: Kind::Ipv4,
                object: "198.51.100.7:51022 \u{2192} 192.0.2.4:443".to_owned(),
            },
            OpenFile {
                descriptor: 20 + u32::try_from(reads).unwrap_or(u32::MAX),
                kind: Kind::Pipe,
                object: "pipe:[52211]".to_owned(),
            },
        ])
    }
}

/// A gate a scripted reading -- of the file systems, or of a process's
/// memory maps -- waits at until it is let go.
#[derive(Debug, Default)]
pub(crate) struct Hold {
    /// Whether it was let go.
    released: Mutex<bool>,
    /// Where the reading waits.
    changed: Condvar,
}

impl Hold {
    /// Lets every reading waiting at the gate, and every later one, go on.
    pub(crate) fn release(&self) {
        *self.released.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
    }

    /// Waits until the gate is let go.
    fn wait(&self) {
        let mut released = self.released.lock().unwrap_or_else(PoisonError::into_inner);
        while !*released {
            released = self
                .changed
                .wait(released)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The scripted machine's file systems.
#[derive(Debug, Default)]
pub(crate) struct Mounts {
    /// Whether they cannot be read.
    unreadable: bool,
    /// The gate a reading waits at, where one does.
    held: Option<Arc<Hold>>,
}

impl FileSystems for Mounts {
    fn file_systems(&self, all: bool) -> Result<Vec<FileSystem>, reader::Error> {
        if let Some(hold) = &self.held {
            hold.wait();
        }
        if self.unreadable {
            return Err(reader::Error::Unreadable {
                path: PathBuf::from("/srv/archive"),
                source: Errno::ACCESS,
            });
        }
        let file_system =
            |device: &str, directory: &str, kind: &str, total: u64, used: u64| FileSystem {
                device: device.to_owned(),
                directory: PathBuf::from(directory),
                kind: kind.to_owned(),
                total,
                free: total - used,
                // ext4 keeps a twentieth for the root's own use; ZFS and
                // FAT keep none.
                available: total - used - if kind == "ext4" { total / 20 } else { 0 },
                used,
            };
        let mut found = vec![
            file_system("rpool/home", "/home", "zfs", 400 << 30, 120 << 30),
            file_system("/dev/nvme0n1p2", "/", "ext4", 100 << 30, 60 << 30),
            file_system("/dev/nvme0n1p1", "/boot/efi", "vfat", 512 << 20, 40 << 20),
        ];
        if all {
            found.push(file_system("tmpfs", "/run", "tmpfs", 1 << 30, 2 << 20));
        }
        Ok(found)
    }
}
