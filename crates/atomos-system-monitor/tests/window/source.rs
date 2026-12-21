// SPDX-License-Identifier: GPL-3.0-or-later

//! A source of the tests' own: a machine of four processors, its
//! processes, interfaces, disks and file systems scripted, each reading
//! the last a step further, and the signals it is sent recorded and
//! answered as a test chooses.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use atomos_syscall_process::Errno;
use atomos_system_monitor_model::accounts::{self, Accounts};
use atomos_system_monitor_model::file_systems::FileSystem;
use atomos_system_monitor_model::proc::cpu::{Cpus, Ticks};
use atomos_system_monitor_model::proc::diskstats::Disk;
use atomos_system_monitor_model::proc::io::Io;
use atomos_system_monitor_model::proc::meminfo::Memory;
use atomos_system_monitor_model::proc::net_dev::Interface;
use atomos_system_monitor_model::proc::stat::{Stat, State};
use atomos_system_monitor_model::proc::uptime::Uptime;
use atomos_system_monitor_model::reader;
use atomos_system_monitor_model::sample::{FileSystems, ProcessSample, Sample, Source};
use atomos_system_monitor_model::signal::{self, Action, Target};

/// The person's own user ID on the scripted machine.
pub(crate) const ADA: u32 = 1000;

/// Another person's.
pub(crate) const BOB: u32 = 1001;

/// The process that ends after the fourth reading.
pub(crate) const CARGO: u32 = 1305;

/// The scripted machine's accounts.
const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/sh\n\
ada:x:1000:1000:Ada:/home/ada:/bin/bash\n\
bob:x:1001:1001:Bob:/home/bob:/bin/bash\n";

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
    /// The readings made.
    readings: u64,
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
    /// The processors.
    cpus: usize,
    /// The accounts.
    accounts: Accounts,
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
        Self {
            readings: 0,
            unreadable: false,
            mounts: Arc::new(Mounts::default()),
            panics_at: None,
            spacing: 100,
            omitted: 0,
            cpus,
            accounts: accounts::read(PASSWD),
            signals: Arc::default(),
        }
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

/// A process of the script at reading `step`: `share` ticks a second of
/// the processors, `memory` bytes resident beyond what it shares.
fn process(pid: u32, name: &str, uid: u32, share: u64, memory: u64, step: u64) -> ProcessSample {
    ProcessSample {
        stat: Stat {
            pid,
            name: name.to_owned(),
            state: if share > 0 {
                State::Running
            } else {
                State::Sleeping
            },
            user_ticks: share * step,
            system_ticks: 0,
            start_ticks: u64::from(pid) * 10,
        },
        uid,
        resident: memory + 4096,
        shared: 4096,
        io: (uid == ADA).then_some(Io {
            read_bytes: 1_000_000 * step * u64::from(pid % 3),
            write_bytes: 250_000 * step * u64::from(pid % 2),
        }),
        arguments: vec![format!("/usr/bin/{name}"), "--scripted".to_owned()],
    }
}

impl Source for Scripted {
    fn sample(&mut self, processes: bool) -> Result<Sample, reader::Error> {
        if self.unreadable {
            return Err(reader::Error::Unreadable {
                path: PathBuf::from("/proc/stat"),
                source: Errno::ACCESS,
            });
        }
        self.readings += 1;
        let step = self.readings;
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
            cpus: Cpus { total, each },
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
            processes: [
                process(1, "systemd", 0, 0, 12 << 20, step),
                process(812, "gnome-shell", ADA, 30, 420 << 20, step),
                process(1290, "firefox", ADA, 60, 1 << 30, step),
                process(1305, "cargo", ADA, 5, 90 << 20, step),
                process(2001, "sshd", BOB, 10, 8 << 20, step),
                process(2200, "bash", BOB, 0, 5 << 20, step),
            ]
            .into_iter()
            // The build ends after the fourth reading.
            .filter(|process| processes && (process.stat.pid != CARGO || step <= 4))
            .collect(),
            omitted: if processes { self.omitted } else { 0 },
        })
    }

    fn mounts(&self) -> Arc<dyn FileSystems> {
        Arc::clone(&self.mounts) as Arc<dyn FileSystems>
    }

    fn send(&self, target: &Target, action: Action) -> Result<(), signal::Error> {
        let mut signals = self.signals.lock().unwrap_or_else(PoisonError::into_inner);
        signals.sent.push((target.pid, action));
        signals.refusal.map_or(Ok(()), Err)
    }

    fn own_uid(&self) -> u32 {
        ADA
    }

    fn accounts(&self) -> &Accounts {
        &self.accounts
    }
}

/// A gate a scripted file systems' reading waits at until it is let go.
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
    fn file_systems(&self) -> Result<Vec<FileSystem>, reader::Error> {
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
                available: total - used,
                used,
            };
        Ok(vec![
            file_system("rpool/home", "/home", "zfs", 400 << 30, 120 << 30),
            file_system("/dev/nvme0n1p2", "/", "ext4", 100 << 30, 60 << 30),
            file_system("/dev/nvme0n1p1", "/boot/efi", "vfat", 512 << 20, 40 << 20),
        ])
    }
}
