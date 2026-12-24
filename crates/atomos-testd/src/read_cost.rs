// SPDX-License-Identifier: Apache-2.0

//! `read-cost`: what reading the system costs a machine that reads it from
//! its slot, through dm-verity (decision 0061) -- the guest's half of
//! [measurement 0196](../../../docs/measurements/0196-the-system-read-from-its-slot.md).
//!
//! An operator's test runs it once the machine has settled, as root, as the
//! daemon runs every command. It says, on the file it is given -- the
//! console, where the harness reads the serial line -- in lines of their own
//! beginning [`MARK`]:
//!
//! - **the boot**, once the target the machine starts into is active, as
//!   systemd timed it: firmware, loader, the kernel with
//!   `atomos-init`, and the moments `multi-user.target` and
//!   `graphical.target` were reached, each on the kernel's monotonic clock;
//! - **the memory after the boot**: the page cache and its neighbours from
//!   `/proc/meminfo`, and what each device the system is read through --
//!   the dm-verity device and the slot and hash partitions under it -- has
//!   been asked to read since the kernel started;
//! - **the cold start of each program it is given**, three rounds: the page
//!   cache dropped, then the program timed from the moment it is started,
//!   with what the devices read meanwhile -- run to its end, or to its
//!   readiness: a system service until its manager has it started, a
//!   program of a person's session until its first window's first frame is
//!   shown ([`Start`]);
//! - **random reads of 4 KiB**: pages drawn uniformly over the regular files
//!   under a directory, by a seeded generator so that every packing of the
//!   same tree is asked the same pages where the same files are mapped (the
//!   mapped ones are left out before the draw); at most one in any mebibyte of a
//!   file, so that no read finds the block an earlier one decompressed --
//!   squashfs's largest is a mebibyte -- and none in a file a process has
//!   mapped, whose pages dropping the cache keeps. Each read is a miss of
//!   the page cache, timed alone; the processor time the reading thread
//!   spent, the page cache it grew by and what the devices read are said
//!   for all of them together, the files' openings -- their paths walked
//!   and their inodes read anew -- among it.
//!
//! What dropping the cache leaves is said where it matters: squashfs's own
//! cache of three fragment blocks and of its metadata, and dm-bufio's of
//! the hash tree's blocks, which `drop_caches` does not reach, and the
//! pages of every mapped file. dm-verity hashes in a worker of the kernel's,
//! so the reading thread's processor time is the decompression's and the
//! file system's, not the hashing's.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_testd::wayland_log::{Frames, Message};

/// What begins every line the subcommand says, so that the harness finds
/// them among the console's.
pub(crate) const MARK: &str = "SLOT-READS";

/// The size of a read, and of a page: the unit a page-cache miss is.
const PAGE: u64 = 4096;

/// The span within a file in which at most one read is drawn: squashfs's
/// largest block, so that no read finds what an earlier one decompressed
/// whatever the image was packed with.
const SPAN: u64 = 1 << 20;

/// How often each program is started cold.
const ROUNDS: u32 = 3;

/// How many draws a read may take before the tree is said to hold too few
/// pages apart for the reads asked: sixteen times the reads.
const DRAWS_PER_READ: usize = 16;

/// How many read times one line carries, so that no line is longer than a
/// console takes at once.
const TIMES_A_LINE: usize = 64;

/// How long the target the machine starts into is waited for.
const SETTLING: Duration = Duration::from_secs(300);

/// How long `systemctl` is given to say the boot's times.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long a program started cold is given to end by itself: a program
/// that does not -- a name that opens a window, a server not told to say
/// its version -- is ended then and said `timed-out`, and the rest of the
/// boot's answers are still given.
const STARTING: Duration = Duration::from_secs(30);

/// What systemd says of the boot as a whole: each a moment on the kernel's
/// monotonic clock, in microseconds, the firmware's and the loader's before
/// the kernel's start and so counted backwards from it.
const BOOT: &str = "FirmwareTimestampMonotonic,LoaderTimestampMonotonic,\
                    InitRDTimestampMonotonic,UserspaceTimestampMonotonic,\
                    FinishTimestampMonotonic";

/// The targets whose reaching is said.
const TARGETS: [&str; 2] = ["multi-user.target", "graphical.target"];

/// What of `/proc/meminfo` is said: the page cache and what it competes
/// with, in kibibytes.
const MEMORY: [&str; 8] = [
    "MemTotal",
    "MemFree",
    "MemAvailable",
    "Buffers",
    "Cached",
    "Shmem",
    "Active(file)",
    "Inactive(file)",
];

/// The percentiles said of the read times, in thousandths.
const PERCENTILES: [u32; 5] = [100, 500, 900, 990, 999];

/// What the subcommand is asked: where to read, how often, with which
/// seed, where to say it, and which programs to start.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    under: PathBuf,
    reads: usize,
    seed: u64,
    report: PathBuf,
    /// Each a program to start cold, and what it is timed to.
    programs: Vec<Start>,
}

/// The grammar of the arguments, said where they are refused.
const GRAMMAR: &str = "read-cost: <under> <reads> <seed> <report> \
                       [<program>[,<argument>]... | service:<unit> | \
                       window:<person>:<program>[,<argument>]...]...";

/// A program started cold, and what its start is timed to.
#[derive(Debug, PartialEq, Eq)]
enum Start {
    /// A program and its arguments, run to its end: `<program>[,<argument>]...`.
    Ended(Vec<String>),
    /// A system service, `service:<unit>`, started until its manager has it
    /// started: `systemctl start` returns once the start job is done, which
    /// is when the unit's own type says the service is ready -- `READY=1`
    /// for `Type=notify`, its name on the bus for `Type=dbus`.
    Service(String),
    /// A program of a person's session, `window:<person>:<program>[,<argument>]...`,
    /// started in the person's service manager as an app is, until the
    /// first frame of its first window is shown: the compositor's frame
    /// callback for the first commit of a toplevel's surface with a buffer,
    /// as libwayland's own log says it ([`Frames`]).
    Window {
        /// The person whose session it is started in.
        person: String,
        /// The program and its arguments.
        argv: Vec<String>,
    },
}

impl Start {
    /// A word of the arguments, read as [`GRAMMAR`] says.
    fn read(word: &str) -> Result<Self, String> {
        if let Some(unit) = word.strip_prefix("service:") {
            return if unit.is_empty() {
                Err(format!("read-cost: {word} names no unit"))
            } else {
                Ok(Self::Service(unit.to_owned()))
            };
        }
        if let Some(rest) = word.strip_prefix("window:") {
            return match rest.split_once(':') {
                Some((person, program)) if !person.is_empty() && !program.is_empty() => {
                    Ok(Self::Window {
                        person: person.to_owned(),
                        argv: program.split(',').map(str::to_owned).collect(),
                    })
                }
                _ => Err(format!("read-cost: {word} names no person and program")),
            };
        }
        Ok(Self::Ended(word.split(',').map(str::to_owned).collect()))
    }
}

impl Asked {
    /// [`GRAMMAR`].
    fn read(arguments: &[String]) -> Result<Self, String> {
        let [under, reads, seed, report, programs @ ..] = arguments else {
            return Err(GRAMMAR.to_owned());
        };
        let reads = reads
            .parse::<usize>()
            .ok()
            .filter(|reads| *reads > 0)
            .ok_or_else(|| format!("read-cost: {reads} is no number of reads"))?;
        let seed = seed
            .parse::<u64>()
            .map_err(|_| format!("read-cost: {seed} is no seed"))?;
        Ok(Self {
            under: PathBuf::from(under),
            reads,
            seed,
            report: PathBuf::from(report),
            programs: programs
                .iter()
                .map(|word| Start::read(word))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// Where the machine is read: the roots of `/proc`, `/run` and `/sys`, the file
/// that drops the page cache, the accounts' database, and the programs that
/// ask the managers -- the manager's client, its starter of transient units,
/// and what changes the account a program runs as. A test's own tree and
/// programs stand for them.
#[derive(Debug)]
struct Machine {
    proc: PathBuf,
    run: PathBuf,
    sys: PathBuf,
    drop_caches: PathBuf,
    passwd: PathBuf,
    systemctl: String,
    systemd_run: String,
    setpriv: String,
    settling: Duration,
    starting: Duration,
}

impl Machine {
    /// The machine the daemon runs on.
    fn this() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            run: PathBuf::from("/run"),
            sys: PathBuf::from("/sys"),
            drop_caches: PathBuf::from("/proc/sys/vm/drop_caches"),
            passwd: PathBuf::from("/etc/passwd"),
            systemctl: "systemctl".to_owned(),
            systemd_run: "systemd-run".to_owned(),
            setpriv: "setpriv".to_owned(),
            settling: SETTLING,
            starting: STARTING,
        }
    }

    /// The clean page cache, dentries and inodes dropped: `3`, as `proc(5)`
    /// names it.
    fn drop_caches(&self) -> Result<(), String> {
        std::fs::write(&self.drop_caches, "3\n")
            .map_err(|error| format!("{}: {}", self.drop_caches.display(), said(&error)))
    }

    /// The target the machine starts into, once it is active, and the
    /// graphical session of each account of `sessions` once it is up
    /// ([`Machine::session_active`]), waited for as long as
    /// [`Machine::settling`] allows: what is measured after it is the
    /// machine as it came up, the sessions a window is started in among it,
    /// and not one still starting -- a desktop reaches its default target
    /// before its person's compositor serves. Not `systemctl
    /// is-system-running --wait`, whose start-up holds this daemon's own
    /// unit, which waits for it in turn.
    fn settled(&self, sessions: &[(&str, (u32, u32))]) -> Result<String, String> {
        let default = crate::answer::ran_once(&[&self.systemctl, "get-default"], PATIENCE)?;
        if !default.worked {
            return Err(format!(
                "systemctl get-default failed: {}",
                default.said.trim()
            ));
        }
        let target = default.printed.trim().to_owned();
        let deadline = Instant::now() + self.settling;
        loop {
            let state = crate::answer::ran_once(
                &[&self.systemctl, "show", "--property=ActiveState", &target],
                PATIENCE,
            )?;
            let waiting = if state.printed.trim() == "ActiveState=active" {
                match sessions
                    .iter()
                    .find_map(|account| self.session_active(*account).err())
                {
                    None => return Ok(target),
                    Some(why) => why,
                }
            } else {
                format!("{target} is not active: {}", state.printed.trim())
            };
            if Instant::now() >= deadline {
                return Err(format!("not settled after {:?}: {waiting}", self.settling));
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the target's ActiveState, and of each window start's person's graphical-session.target, every second until they are active; the events would be the units' PropertiesChanged on the system bus and on the person's bus"
            )]
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// The lines `systemctl show` says of the boot and of [`TARGETS`].
    fn boot(&self) -> Result<Vec<String>, String> {
        let manager = crate::answer::ran_once(
            &[&self.systemctl, "show", &format!("--property={BOOT}")],
            PATIENCE,
        )?;
        let mut asked = vec![
            self.systemctl.as_str(),
            "show",
            "--property=Id,ActiveEnterTimestampMonotonic",
        ];
        asked.extend(TARGETS);
        let targets = crate::answer::ran_once(&asked, PATIENCE)?;
        if !(manager.worked && targets.worked) {
            return Err(format!(
                "systemctl show failed: {}{}",
                manager.said.trim(),
                targets.said.trim()
            ));
        }
        let mut lines: Vec<String> = properties(&manager.printed)
            .map(|(key, value)| format!("boot\t{key}\t{value}"))
            .collect();
        lines.extend(reached(&targets.printed));
        Ok(lines)
    }

    /// [`MEMORY`] of `/proc/meminfo`, in kibibytes, by name.
    fn memory(&self) -> Result<BTreeMap<&'static str, u64>, String> {
        let path = self.proc.join("meminfo");
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("{}: {}", path.display(), said(&error)))?;
        Ok(meminfo(&text))
    }

    /// The `major:minor` of each device the system is read through: what
    /// holds the slot's partition `atomos-init` names in
    /// `/run/systemd/volatile-root` -- the dm-verity device the squashfs is
    /// mounted from, which no mount table shows once the root has moved.
    fn system(&self) -> Result<Vec<String>, String> {
        let pointer = self.run.join("systemd/volatile-root");
        let slot = std::fs::read_link(&pointer)
            .ok()
            .and_then(|slot| Some(slot.file_name()?.to_string_lossy().into_owned()))
            .ok_or_else(|| format!("{} names no slot", pointer.display()))?;
        let holders = self.sys.join("dev/block").join(&slot).join("holders");
        let mut numbers: Vec<String> = std::fs::read_dir(&holders)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|holder| {
                let number = self
                    .sys
                    .join("class/block")
                    .join(holder.file_name())
                    .join("dev");
                Some(std::fs::read_to_string(number).ok()?.trim().to_owned())
            })
            .collect();
        numbers.sort_unstable();
        if numbers.is_empty() {
            return Err(format!(
                "nothing holds the slot {slot}: {}",
                holders.display()
            ));
        }
        Ok(numbers)
    }

    /// The devices the system is read through ([`Machine::system`]) and
    /// their slaves -- the slot and the verity partition -- by the kernel's
    /// names, with how many reads and sectors each has done.
    fn devices(&self) -> Result<BTreeMap<String, (u64, u64)>, String> {
        let mut devices = BTreeMap::new();
        for number in self.system()? {
            let device = self.sys.join("dev/block").join(&number);
            let name = std::fs::canonicalize(&device)
                .ok()
                .and_then(|real| {
                    real.file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                })
                .unwrap_or(number);
            devices.insert(name, stat(&device.join("stat"))?);
            for slave in std::fs::read_dir(device.join("slaves"))
                .into_iter()
                .flatten()
                .flatten()
            {
                devices.insert(
                    slave.file_name().to_string_lossy().into_owned(),
                    stat(&slave.path().join("stat"))?,
                );
            }
        }
        Ok(devices)
    }

    /// How long the kernel has run, as `uptime`'s first field says it:
    /// the host's time to the report less this is what came before the
    /// kernel -- the firmware, the loader and the unified kernel image's
    /// load.
    fn uptime(&self) -> Result<String, String> {
        let path = self.proc.join("uptime");
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| Some(text.split_whitespace().next()?.to_owned()))
            .ok_or_else(|| format!("{} says no uptime", path.display()))
    }

    /// The processor time the calling thread has spent, in nanoseconds:
    /// the first field of its `schedstat`.
    fn processor_time(&self) -> Result<u64, String> {
        let path = self.proc.join("thread-self/schedstat");
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| text.split_whitespace().next()?.parse().ok())
            .ok_or_else(|| format!("{} says no processor time", path.display()))
    }

    /// The user and group ids of `person`'s account, as the accounts'
    /// database names it.
    fn account(&self, person: &str) -> Result<(u32, u32), String> {
        let text = std::fs::read_to_string(&self.passwd)
            .map_err(|error| format!("{}: {}", self.passwd.display(), said(&error)))?;
        atomos_accounts::passwd::entries(&text)
            .find(|entry| entry.name == person)
            .map(|entry| (entry.uid, entry.gid))
            .ok_or_else(|| format!("{} names no account {person}", self.passwd.display()))
    }

    /// `argv` as the account of `uid` and `gid` runs it: its user and group,
    /// no supplementary group, and its runtime directory, where its service
    /// manager is found (`XDG_RUNTIME_DIR`, as `pam_systemd` sets it for a
    /// session of its own).
    fn as_the_person(&self, (uid, gid): (u32, u32), argv: &[String]) -> Vec<String> {
        let mut asked = vec![
            self.setpriv.clone(),
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            "--clear-groups".to_owned(),
            "env".to_owned(),
            format!(
                "XDG_RUNTIME_DIR={}",
                self.run.join("user").join(uid.to_string()).display()
            ),
        ];
        asked.extend(argv.iter().cloned());
        asked
    }

    /// `argv` run once as the account of `uid` and `gid`
    /// ([`Machine::as_the_person`]).
    fn ran_as(&self, account: (u32, u32), argv: &[&str]) -> Result<crate::answer::Ran, String> {
        let words: Vec<String> = argv.iter().map(|word| (*word).to_owned()).collect();
        let asked = self.as_the_person(account, &words);
        let argv: Vec<&str> = asked.iter().map(String::as_str).collect();
        crate::answer::ran_once(&argv, PATIENCE)
    }

    /// Whether the graphical session of `person`, of `account`, is up: its
    /// service manager's `graphical-session.target` active, which the
    /// session reaches once its compositor serves (`systemd.special(7)`).
    fn session_active(&self, (person, account): (&str, (u32, u32))) -> Result<(), String> {
        let ran = self.ran_as(
            account,
            &[
                self.systemctl.as_str(),
                "--user",
                "is-active",
                "graphical-session.target",
            ],
        )?;
        if ran.worked {
            Ok(())
        } else {
            Err(format!(
                "the graphical session of {person} is {}",
                one_line(&ran.said)
            ))
        }
    }

    /// Every app of the session of `account` stopped: the units of its
    /// service manager [`APPS`] names.
    fn apps_stopped(&self, account: (u32, u32)) -> Result<(), String> {
        let ran = self.ran_as(account, &[self.systemctl.as_str(), "--user", "stop", APPS])?;
        if ran.worked {
            Ok(())
        } else {
            Err(format!("{APPS} not stopped: {}", one_line(&ran.said)))
        }
    }

    /// Every file a process of the machine has mapped, by the path its
    /// `maps` names: their pages stay when the cache is dropped.
    fn mapped(&self) -> HashSet<PathBuf> {
        std::fs::read_dir(&self.proc)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
            })
            .filter_map(|entry| std::fs::read_to_string(entry.path().join("maps")).ok())
            .flat_map(|maps| maps_paths(&maps))
            .collect()
    }
}

/// `read-cost`, as the daemon is run: what [`measured`] says, written to
/// the report, or why it could not be.
pub(crate) fn read_cost(arguments: &[String]) -> ExitCode {
    crate::exited("read-cost", reported(arguments, &Machine::this()))
}

/// The arguments read, the machine measured, and every line written to
/// the report at once, after the last read: nothing is said while a time
/// is taken.
fn reported(arguments: &[String], machine: &Machine) -> Result<(), String> {
    let asked = Asked::read(arguments)?;
    let mut lines = measured(&asked, machine)?;
    lines.push(format!("uptime\tat-report\t{}", machine.uptime()?));
    let mut text = String::new();
    for line in lines.iter().map(String::as_str).chain(["end"]) {
        text.push_str(MARK);
        text.push('\t');
        text.push_str(line);
        text.push('\n');
    }
    written(
        || {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&asked.report)
        },
        text.as_bytes(),
    )
    .map_err(|error| format!("{}: {}", asked.report.display(), said(&error)))
}

/// How often the report is opened again after a hangup.
const REOPENINGS: u32 = 3;

/// `text` written whole to what `open` opens, opened again where a write
/// fails with `EIO`: a getty starting on the serial line hangs up every
/// description of the console open before it (`vhangup(2)`), and one
/// opened after it writes. A failed write wrote nothing, so the text goes
/// on where it stopped, in one piece on the line.
fn written<W: std::io::Write>(
    mut open: impl FnMut() -> Result<W, std::io::Error>,
    text: &[u8],
) -> Result<(), std::io::Error> {
    let mut at = 0;
    let mut reopened = 0;
    let mut file = open()?;
    while at < text.len() {
        match file.write(&text[at..]) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(wrote) => at += wrote,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.raw_os_error() == Some(EIO) && reopened < REOPENINGS => {
                reopened += 1;
                file = open()?;
            }
            Err(error) => return Err(error),
        }
    }
    file.flush()
}

/// `EIO`, what a write to a hung-up terminal fails with.
const EIO: i32 = 5;

/// What reading the system costs the machine, as [`MARK`]'s lines say it,
/// without the mark.
fn measured(asked: &Asked, machine: &Machine) -> Result<Vec<String>, String> {
    let sessions: Vec<(&str, (u32, u32))> = asked
        .programs
        .iter()
        .filter_map(|start| match start {
            Start::Window { person, .. } => Some((person.as_str(), machine.account(person).ok()?)),
            Start::Ended(_) | Start::Service(_) => None,
        })
        .collect();
    let state = machine.settled(&sessions)?;
    let mut lines = machine.boot()?;
    lines.push(format!("boot\tdefault\t{state}"));
    lines.extend(
        machine
            .memory()?
            .iter()
            .map(|(key, value)| format!("memory\tafter-boot\t{key}\t{value}")),
    );
    lines.extend(
        machine.devices()?.iter().map(|(name, (reads, sectors))| {
            format!("device\tafter-boot\t{name}\t{reads}\t{sectors}")
        }),
    );
    for (index, program) in asked.programs.iter().enumerate() {
        for round in 1..=ROUNDS {
            lines.push(match program {
                Start::Ended(argv) => started(argv, round, machine)?,
                Start::Service(unit) => service_started(unit, round, machine)?,
                Start::Window { person, argv } => {
                    window_shown((person, argv), (index, round), machine)?
                }
            });
        }
    }
    lines.extend(read_randomly(asked, machine)?);
    Ok(lines)
}

/// One cold start of `program`: the cache dropped, the program run to its
/// end with nothing to read or write, and how long that took, how it
/// ended and what the devices read meanwhile.
fn started(program: &[String], round: u32, machine: &Machine) -> Result<String, String> {
    if program.is_empty() {
        return Err("a program to start is named by nothing".to_owned());
    }
    machine.drop_caches()?;
    let before = machine.devices()?;
    let began = Instant::now();
    let argv: Vec<&str> = program.iter().map(String::as_str).collect();
    let ended = crate::answer::start(&argv).map(|running| running.waited(machine.starting));
    let took = nanoseconds(began.elapsed());
    let read = difference(&before, &machine.devices()?);
    // A program the image does not have is said so, and the rest is
    // measured: one wrong name does not cost a boot its other answers.
    let ended = match ended {
        Ok(Some(status)) => status
            .code()
            .map_or_else(|| "signalled".to_owned(), |code| code.to_string()),
        Ok(None) => "timed-out".to_owned(),
        Err(why) => format!("unstartable: {why}"),
    };
    Ok(format!(
        "start\t{}\t{round}\t{took}\t{ended}\t{read}",
        program.join(" ")
    ))
}

/// The system service `unit` stopped, and left stopped: its manager's stop
/// done and the unit then `inactive` or `failed`, not started again
/// meanwhile by a socket, a path or a unit that wants it -- whose start
/// would return at once and be timed as a start it was not. Why not,
/// where it is not: `not stopped:` and what the manager said, `still` and
/// the state it is in, or why its state could not be read.
fn stopped(unit: &str, machine: &Machine) -> Result<(), String> {
    let stop = crate::answer::ran_once(&[&machine.systemctl, "stop", unit], PATIENCE)?;
    if !stop.worked {
        return Err(format!("not stopped: {}", stop.said));
    }
    let state = crate::answer::ran_once(
        &[&machine.systemctl, "show", "--property=ActiveState", unit],
        PATIENCE,
    )?;
    match (state.worked, state.printed.trim()) {
        (true, "ActiveState=inactive" | "ActiveState=failed") => Ok(()),
        (true, now) => Err(format!(
            "still {} after its stop",
            now.strip_prefix("ActiveState=").unwrap_or(now)
        )),
        (false, _) => Err(format!("its state not read after its stop: {}", state.said)),
    }
}

/// One cold start of the system service `unit` to its readiness: the
/// service stopped and left stopped ([`stopped`]), the cache dropped, then
/// `systemctl start` timed to its return -- the start job done, which is
/// when the unit's type says the service is ready -- and what the devices
/// read meanwhile. Its outcome is `ready`, `timed-out`, or `failed:` and
/// why: what the manager said, or why the service was not stopped, in
/// which case it is not started and nothing is read (`-`).
fn service_started(unit: &str, round: u32, machine: &Machine) -> Result<String, String> {
    if let Err(why) = stopped(unit, machine) {
        return Ok(format!(
            "ready\tservice:{unit}\t{round}\t0\tfailed: {}\t-",
            one_line(&why)
        ));
    }
    machine.drop_caches()?;
    let before = machine.devices()?;
    let started = timed(&[&machine.systemctl, "start", unit], machine.starting);
    let read = difference(&before, &machine.devices()?);
    let (took, outcome) = match started {
        Ok((Some(status), took, _)) if status.success() => (took, "ready".to_owned()),
        Ok((Some(_), took, words)) => (took, format!("failed: {}", one_line(&words))),
        Ok((None, took, _)) => (took, "timed-out".to_owned()),
        Err(why) => (Duration::ZERO, format!("failed: {}", one_line(&why))),
    };
    Ok(format!(
        "ready\tservice:{unit}\t{round}\t{}\t{outcome}\t{read}",
        nanoseconds(took)
    ))
}

/// `argv` run to its end, `patience` at most, and timed from its start to
/// its end as [`crate::answer::Running::waited`] tells it, to within a
/// tenth of a millisecond: how it ended -- none where it had not, and it
/// is killed -- how long that took, and what it said on its standard
/// error, read as it ran so that no pipe it writes fills.
fn timed(
    argv: &[&str],
    patience: Duration,
) -> Result<(Option<std::process::ExitStatus>, Duration, String), String> {
    use std::io::Read as _;

    let began = Instant::now();
    let mut running = crate::answer::talk_to(argv)?;
    let errors = running.errors().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut words = String::new();
            let _ = pipe.read_to_string(&mut words);
            words
        })
    });
    let mut output = running.output().ok_or("no standard output to read")?;
    std::thread::spawn(move || std::io::copy(&mut output, &mut std::io::sink()));
    let ended = running.waited(patience);
    let took = began.elapsed();
    let words = errors
        .and_then(|reading| reading.join().ok())
        .unwrap_or_default();
    Ok((ended, took, words))
}

/// The units of a person's apps, by the name systemd's integration of
/// desktop environments gives them -- `app-[<launcher>-]<ApplicationID>[@<RANDOM>].service`
/// -- and atomos's own apps' units follow: stopped by it, every app of the
/// session stops, and nothing else of it -- its bus, its sound server and
/// the rest of `app.slice` stay.
const APPS: &str = "app-*.service";

/// One cold start of `argv` in `person`'s session to its first frame: the
/// person's graphical session up, every app of it stopped -- so that the
/// program starts as its first instance, with no other app's pages kept by
/// their mapping -- the cache dropped, then the program started in the
/// person's service manager in `app.slice`, as an app is, named as [`APPS`]
/// names an app, with libwayland's log of its messages on its standard
/// error (`WAYLAND_DEBUG=client`), read as it is written, and timed from
/// its start to the line that says its first window's first frame was
/// shown ([`Frames`]); what the devices read meanwhile; and the session's
/// apps stopped again. Its outcome is [`first_frame`]'s, or `unstartable:`
/// and why.
fn window_shown(
    (person, argv): (&str, &[String]),
    (index, round): (usize, u32),
    machine: &Machine,
) -> Result<String, String> {
    let named = format!("window:{person}:{}", argv.join(" "));
    let unstartable = |why: String| format!("ready\t{named}\t{round}\t0\tunstartable: {why}\t-");
    let account = match machine.account(person) {
        Ok(account) => account,
        Err(why) => return Ok(unstartable(why)),
    };
    if let Err(why) = machine
        .session_active((person, account))
        .and_then(|()| machine.apps_stopped(account))
    {
        return Ok(unstartable(why));
    }
    machine.drop_caches()?;
    let before = machine.devices()?;
    let mut asked = vec![
        machine.systemd_run.clone(),
        "--user".to_owned(),
        "--pipe".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
        "--slice=app.slice".to_owned(),
        format!("--unit=app-atomos-read-cost-{index}-{round}"),
        "--setenv=WAYLAND_DEBUG=client".to_owned(),
        "--".to_owned(),
    ];
    asked.extend(argv.iter().cloned());
    let began = Instant::now();
    let shown = first_frame(&machine.as_the_person(account, &asked), machine.starting);
    let read = difference(&before, &machine.devices()?);
    let (took, outcome) = match (shown, machine.apps_stopped(account)) {
        (Ok((outcome, at)), Ok(())) => (at - began, outcome),
        (Ok((outcome, at)), Err(why)) => (at - began, format!("{outcome}, not stopped: {why}")),
        (Err(why), _) => return Ok(unstartable(why)),
    };
    Ok(format!(
        "ready\t{named}\t{round}\t{}\t{outcome}\t{read}",
        nanoseconds(took)
    ))
}

/// What the reader of a program's standard error saw first: a window's
/// first frame, or the end of what it said before any, with the last line
/// it said that was no message of libwayland's -- why it ended, where it
/// said it.
#[derive(Debug)]
enum Seen {
    Frame,
    Ended(String),
}

/// `asked` started, its standard error read a line at a time as it is
/// written into [`Frames`], until a frame is shown, its standard error
/// ends, or `patience` has passed: its outcome as [`told`] says it, and
/// when that was known. Whatever it says after is read and let go of,
/// so that no pipe it writes fills; it runs until the caller stops it, and
/// its starter is ended as it is dropped.
fn first_frame(asked: &[String], patience: Duration) -> Result<(String, Instant), String> {
    use std::io::BufRead as _;

    let argv: Vec<&str> = asked.iter().map(String::as_str).collect();
    let mut running = crate::answer::talk_to(&argv)?;
    let errors = running.errors().ok_or("no standard error to read")?;
    let (shown, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut frames = Frames::default();
        let mut last_words = String::new();
        let mut told = false;
        for line in std::io::BufReader::new(errors)
            .split(b'\n')
            .map_while(Result::ok)
        {
            let line = String::from_utf8_lossy(&line);
            if told {
                continue;
            }
            if frames.seen(&line) {
                told = shown.send(Seen::Frame).is_ok();
            } else if Message::logged(&line).is_none() && !line.trim().is_empty() {
                last_words = line.into_owned();
            }
        }
        if !told {
            let _ = shown.send(Seen::Ended(last_words));
        }
    });
    let mut output = running.output().ok_or("no standard output to read")?;
    std::thread::spawn(move || std::io::copy(&mut output, &mut std::io::sink()));
    let seen = seen.recv_timeout(patience);
    let at = Instant::now();
    Ok((told(seen), at))
}

/// A window's start's outcome, as [`first_frame`]'s reader told it, or did
/// not: `ready`; `ended`, with `:` and the last words where it said any;
/// `timed-out` where nothing was told within the start's patience; and
/// `failed:` where the reader ended without a word -- only its panic does
/// -- which is no start's time, and is said, not taken for a time-out.
fn told(seen: Result<Seen, std::sync::mpsc::RecvTimeoutError>) -> String {
    use std::sync::mpsc::RecvTimeoutError;

    match seen {
        Ok(Seen::Frame) => "ready".to_owned(),
        Ok(Seen::Ended(words)) if words.trim().is_empty() => "ended".to_owned(),
        Ok(Seen::Ended(words)) => format!("ended: {}", one_line(&words)),
        Err(RecvTimeoutError::Timeout) => "timed-out".to_owned(),
        Err(RecvTimeoutError::Disconnected) => {
            "failed: the reader of its log ended without a word".to_owned()
        }
    }
}

/// What a program said, on one field of the report: as a claim's failure
/// says it ([`crate::answer::complaint`]: its lines joined, kept short),
/// its tabs as spaces.
fn one_line(text: &str) -> String {
    crate::answer::complaint(text).replace('\t', " ")
}

/// The random reads: the tree walked, the pages drawn, the cache dropped,
/// each page read and timed; then what it all cost.
fn read_randomly(asked: &Asked, machine: &Machine) -> Result<Vec<String>, String> {
    let mapped = machine.mapped();
    let (layer, all) = of_the_system(regular_files(&asked.under)?);
    let others = all - layer.len();
    let files: Vec<(PathBuf, u64)> = layer
        .into_iter()
        .filter(|(path, _)| !mapped.contains(path))
        .collect();
    let drawn: Vec<(&Path, u64)> = drawn(&files, asked.reads, asked.seed)?
        .into_iter()
        .filter_map(|(index, page)| Some((files.get(index)?.0.as_path(), page)))
        .collect();

    machine.drop_caches()?;
    let memory = machine.memory()?;
    let devices = machine.devices()?;
    let processor = machine.processor_time()?;
    let mut buffer = [0_u8; 4096];
    // Opened before its time is taken: the open reads the file's inode and
    // directory, squashfs's metadata, which no packing of the data changes.
    let mut times: Vec<u64> = drawn
        .iter()
        .filter_map(|(path, page)| {
            let file = std::fs::File::open(path).ok()?;
            let began = Instant::now();
            file.read_at(&mut buffer, page * PAGE).ok()?;
            Some(nanoseconds(began.elapsed()))
        })
        .collect();
    let failed = drawn.len() - times.len();
    let processor = machine.processor_time()?.saturating_sub(processor);
    let grown = cached(&machine.memory()?).saturating_sub(cached(&memory));
    let read = difference(&devices, &machine.devices()?);

    let pages: u64 = files.iter().map(|(_, size)| pages(*size)).sum();
    let mut lines = vec![
        format!("reads\tfiles\t{}", files.len()),
        format!("reads\tpages\t{pages}"),
        format!("reads\tmapped-files\t{}", mapped.len()),
        format!("reads\tother-layers-files\t{others}"),
        format!("reads\tdone\t{}", times.len()),
        format!("reads\tfailed\t{failed}"),
        format!("reads\tprocessor-ns\t{processor}"),
        format!("reads\tcache-grew-kB\t{grown}"),
        format!("reads\tdevices\t{read}"),
    ];
    lines.extend(
        times
            .chunks(TIMES_A_LINE)
            .map(|chunk| format!("read-ns\t{}", joined(chunk))),
    );
    times.sort_unstable();
    lines.extend(summary(&times));
    Ok(lines)
}

/// `Key=Value` lines, as `systemctl show` says them.
fn properties(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|line| line.split_once('='))
}

/// The moment each target `systemctl show` was asked of was reached, by
/// its `Id`: its blocks are said in turn, an empty line between them.
fn reached(text: &str) -> Vec<String> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut id = None;
            let mut entered = None;
            for (key, value) in properties(block) {
                match key {
                    "Id" => id = Some(value),
                    "ActiveEnterTimestampMonotonic" => entered = Some(value),
                    _ => {}
                }
            }
            Some(format!("boot\t{}\t{}", id?, entered?))
        })
        .collect()
}

/// [`MEMORY`] of a `/proc/meminfo`, in kibibytes.
fn meminfo(text: &str) -> BTreeMap<&'static str, u64> {
    text.lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let key = MEMORY.iter().find(|wanted| **wanted == key)?;
            Some((*key, rest.split_whitespace().next()?.parse().ok()?))
        })
        .collect()
}

/// What the page cache holds, by [`meminfo`].
fn cached(memory: &BTreeMap<&'static str, u64>) -> u64 {
    memory.get("Cached").copied().unwrap_or_default()
}

/// A block device's reads and sectors read: the first and third field of
/// its `stat` (the kernel's `Documentation/block/stat.rst`).
fn stat(path: &Path) -> Result<(u64, u64), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("{}: {}", path.display(), said(&error)))?;
    let fields: Vec<u64> = text
        .split_whitespace()
        .take(3)
        .filter_map(|field| field.parse().ok())
        .collect();
    match fields[..] {
        [reads, _, sectors] => Ok((reads, sectors)),
        _ => Err(format!("{} is no block device's stat", path.display())),
    }
}

/// What each device read between two looks, as `name=reads/sectors`,
/// joined by commas.
fn difference(
    before: &BTreeMap<String, (u64, u64)>,
    after: &BTreeMap<String, (u64, u64)>,
) -> String {
    after
        .iter()
        .map(|(name, (reads, sectors))| {
            let (was_reads, was_sectors) = before.get(name).copied().unwrap_or_default();
            format!(
                "{name}={}/{}",
                reads.saturating_sub(was_reads),
                sectors.saturating_sub(was_sectors)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The files a process maps, by the path each line of its `maps` names in
/// its sixth field; none that has been deleted.
fn maps_paths(maps: &str) -> Vec<PathBuf> {
    maps.lines()
        .filter_map(|line| {
            let path = line.splitn(6, char::is_whitespace).nth(5)?.trim_start();
            (path.starts_with('/') && !path.ends_with(" (deleted)")).then(|| PathBuf::from(path))
        })
        .collect()
}

/// Every regular file under `under`, by path, with its size and the device
/// it says it is on, in the order of their paths, whatever order the
/// directories list them in, so that the same tree is drawn from the same
/// way. Directories are followed on `under`'s own file system alone.
fn regular_files(under: &Path) -> Result<Vec<(PathBuf, u64, u64)>, String> {
    let device = std::fs::symlink_metadata(under)
        .map_err(|error| format!("{}: {}", under.display(), said(&error)))?
        .dev();
    let mut files = Vec::new();
    let mut directories = vec![under.to_path_buf()];
    while let Some(directory) = directories.pop() {
        let entries = std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| Some((entry.path(), entry.metadata().ok()?)));
        for (path, metadata) in entries {
            if metadata.is_dir() && metadata.dev() == device {
                directories.push(path);
            } else if metadata.is_file() && metadata.len() > 0 {
                files.push((path, metadata.len(), metadata.dev()));
            }
        }
    }
    files.sort_unstable();
    Ok(files)
}

/// The files of the system's layer, and how many files there were in all:
/// an overlay gives each file of a lower layer a device of that layer's own
/// (`Documentation/filesystems/overlayfs.rst`, "Inode properties"), not the
/// device the layer is mounted from, so the system's is the device most of
/// the files are on -- the writable layer holds a handful, the test's own
/// parts among them. Of two as common, the lower number.
fn of_the_system(files: Vec<(PathBuf, u64, u64)>) -> (Vec<(PathBuf, u64)>, usize) {
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for (_, _, device) in &files {
        *counts.entry(*device).or_default() += 1;
    }
    let most = counts
        .iter()
        .max_by_key(|(device, count)| (**count, std::cmp::Reverse(**device)))
        .map(|(device, _)| *device);
    let all = files.len();
    let layer = files
        .into_iter()
        .filter(|(_, _, device)| Some(*device) == most)
        .map(|(path, size, _)| (path, size))
        .collect();
    (layer, all)
}

/// How many pages a file of `size` bytes spans.
fn pages(size: u64) -> u64 {
    size.div_ceil(PAGE)
}

/// `reads` pages drawn uniformly over the pages of `files`, by file index
/// and page: `SplitMix64` ([`splitmix64`]) seeded with `seed` gives every
/// draw, mapped onto
/// the pages by Lemire's multiplication; a draw in the same [`SPAN`]-aligned
/// mebibyte of a file as one already drawn is drawn again -- squashfs's
/// blocks are aligned to their size, so no two draws share a block.
fn drawn(files: &[(PathBuf, u64)], reads: usize, seed: u64) -> Result<Vec<(usize, u64)>, String> {
    let mut ends = Vec::with_capacity(files.len());
    let mut total = 0_u64;
    for (_, size) in files {
        total += pages(*size);
        ends.push(total);
    }
    let mut state = seed;
    let mut spans = HashSet::new();
    let mut drawn = Vec::with_capacity(reads);
    for _ in 0..reads.saturating_mul(DRAWS_PER_READ) {
        if drawn.len() == reads || total == 0 {
            break;
        }
        let page = u64::try_from((u128::from(splitmix64(&mut state)) * u128::from(total)) >> 64)
            .unwrap_or_default();
        let index = ends.partition_point(|end| *end <= page);
        let first = index
            .checked_sub(1)
            .and_then(|before| ends.get(before))
            .copied()
            .unwrap_or_default();
        let within = page - first;
        if spans.insert((index, within * PAGE / SPAN)) {
            drawn.push((index, within));
        }
    }
    if drawn.len() < reads {
        return Err(format!(
            "the files hold {} pages a mebibyte apart, not the {reads} reads asked",
            drawn.len()
        ));
    }
    Ok(drawn)
}

/// `SplitMix64` (Steele, Lea and Flood, 2014): the next number of the
/// sequence `state` is at, and `state` moved on.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^ (mixed >> 31)
}

/// A duration in whole nanoseconds.
fn nanoseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Numbers joined by commas.
fn joined(numbers: &[u64]) -> String {
    numbers
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The fewest, the most, the mean and [`PERCENTILES`] of sorted times, each
/// a line: a percentile by nearest rank, the smallest time at least that
/// share of the times are no larger than.
fn summary(sorted: &[u64]) -> Vec<String> {
    let (Some(fewest), Some(most)) = (sorted.first(), sorted.last()) else {
        return Vec::new();
    };
    let count = u64::try_from(sorted.len()).unwrap_or(u64::MAX);
    let mean = sorted.iter().sum::<u64>() / count;
    let mut lines = vec![
        format!("read-summary\tmin\t{fewest}"),
        format!("read-summary\tmean\t{mean}"),
        format!("read-summary\tmax\t{most}"),
    ];
    for thousandths in PERCENTILES {
        let rank = (count * u64::from(thousandths)).div_ceil(1000).max(1);
        let at = usize::try_from(rank - 1).unwrap_or_default();
        lines.push(format!(
            "read-summary\tp{thousandths}\t{}",
            sorted.get(at).copied().unwrap_or(*most)
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{
        Asked, MARK, Machine, PAGE, SPAN, Seen, Start, difference, drawn, maps_paths, meminfo,
        of_the_system, pages, reached, regular_files, reported, service_started, splitmix64, stat,
        summary, told, window_shown, written,
    };

    /// A test's machine: `/proc` and `/sys` as a tree of the test's own,
    /// with the slot `8:2` held by the dm-verity device `253:0` over `vda2`
    /// and `vda3`, and a manager that says `manager_says` -- a shell
    /// script, as `systemctl show` prints.
    fn machine(at: &Path, manager_says: &str) -> Machine {
        machine_as(at, (manager_says, 0), "active")
    }

    /// What the test's manager says of the two targets, for `printf`.
    const TARGETS_SAY: &str = "Id=multi-user.target\\nActiveEnterTimestampMonotonic=9000\\n\\n\
                               Id=graphical.target\\nActiveEnterTimestampMonotonic=9500\\n";

    /// [`machine`], its manager ending its answer about the boot with
    /// `ends` and its default target in `state`.
    fn machine_as(at: &Path, (manager_says, ends): (&str, u8), state: &str) -> Machine {
        let proc = at.join("proc");
        std::fs::create_dir_all(proc.join("self")).expect("proc");
        std::fs::create_dir_all(proc.join("thread-self")).expect("thread-self");
        std::fs::create_dir_all(proc.join("41")).expect("a process");
        std::fs::write(
            proc.join("meminfo"),
            "MemTotal:        3000000 kB\nMemFree:  100 kB\nCached:  2000 kB\nSwapCached: 7 kB\n",
        )
        .expect("meminfo");
        let run = at.join("run");
        std::fs::create_dir_all(run.join("systemd")).expect("run");
        std::os::unix::fs::symlink("/dev/block/8:2", run.join("systemd/volatile-root"))
            .expect("the slot named");
        std::fs::write(proc.join("thread-self/schedstat"), "1500 20 3\n").expect("schedstat");
        std::fs::write(proc.join("uptime"), "12.34 40.00\n").expect("uptime");
        let sys = at.join("sys");
        let dm = sys.join("devices/virtual/block/dm-0");
        for slave in ["vda2", "vda3"] {
            std::fs::create_dir_all(dm.join("slaves").join(slave)).expect("a slave");
            std::fs::write(dm.join("slaves").join(slave).join("stat"), "5 0 40 0\n")
                .expect("its stat");
        }
        std::fs::write(dm.join("stat"), "  10  0  80  3 0 0 0\n").expect("dm's stat");
        std::fs::create_dir_all(sys.join("dev/block")).expect("dev/block");
        std::os::unix::fs::symlink(&dm, sys.join("dev/block/253:0")).expect("its link");
        std::fs::create_dir_all(sys.join("dev/block/8:2/holders/dm-0")).expect("its holder");
        std::fs::create_dir_all(sys.join("class/block/dm-0")).expect("dm-0's class");
        std::fs::write(sys.join("class/block/dm-0/dev"), "253:0\n").expect("its number");
        let systemctl = at.join("systemctl");
        // A person's manager says the graphical session is up -- but not
        // once `asleep` is there -- and stops the session's apps and notes
        // in whose runtime directory -- but not the person `bob`'s, under
        // that of 1001, nor anyone's once `refuse` is there; and once
        // `vanish` is there, the program that changes the account is gone
        // after it. The services `broken` and `stuck` neither start nor
        // stop, `slow` takes ten minutes to start, `respawning` is active
        // again after its stop, and the state of `unreadable` cannot be
        // read; once `vanishing` has stopped, and once the state of
        // `fleeting` has been read, the manager's client is gone.
        atomos_testkit::executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\ncase \"$XDG_RUNTIME_DIR $*\" in\n\
                 *get-default) echo graphical.target;;\n\
                 *ActiveState\\ respawning.service) echo ActiveState=active;;\n\
                 *ActiveState\\ unreadable.service) echo 'Failed to connect to bus' >&2; exit 1;;\n\
                 *ActiveState\\ broken.service) echo ActiveState=failed;;\n\
                 *ActiveState\\ fleeting.service) rm {systemctl}; echo ActiveState=inactive;;\n\
                 *ActiveState\\ *.service) echo ActiveState=inactive;;\n\
                 *ActiveState*) echo ActiveState={state};;\n\
                 *--property=Id*) printf '{TARGETS_SAY}';;\n\
                 *--user\\ is-active\\ graphical-session.target)\n\
                 if [ -e {asleep} ]; then echo inactive; exit 3; fi; echo active;;\n\
                 */user/1001\\ --user\\ stop\\ app-\\*.service) echo 'Access denied' >&2; exit 1;;\n\
                 *--user\\ stop\\ app-\\*.service)\n\
                 if [ -e {refuse} ]; then echo 'Access denied' >&2; exit 1; fi\n\
                 if [ -e {vanish} ]; then rm {setpriv}; fi\n\
                 echo \"$XDG_RUNTIME_DIR\" >> {stopped};;\n\
                 *start\\ broken.service) echo 'Job for broken.service failed.' >&2; exit 1;;\n\
                 *stop\\ stuck.service) echo 'Job for stuck.service\tfailed.' >&2; exit 1;;\n\
                 *start\\ slow.service) exec sleep 600;;\n\
                 *stop\\ vanishing.service) rm {systemctl};;\n\
                 *start\\ *.service|*stop\\ *.service) ;;\n\
                 *) printf '{manager_says}'; exit {ends};;\nesac\n",
                stopped = at.join("stopped").display(),
                refuse = at.join("refuse").display(),
                asleep = at.join("asleep").display(),
                vanish = at.join("vanish").display(),
                setpriv = at.join("setpriv").display(),
                systemctl = at.join("systemctl").display(),
            ),
            0o755,
        );
        // What changes the account: the options before the program left
        // out, as the test cannot change its own.
        let setpriv = at.join("setpriv");
        atomos_testkit::executable::write(
            &setpriv,
            "#!/bin/sh\nwhile case \"$1\" in --*) true;; *) false;; esac; do shift; done\n\
             exec \"$@\"\n",
            0o755,
        );
        // The starter of transient units: the program after `--`, with the
        // variable `--setenv` names.
        let systemd_run = at.join("systemd-run");
        atomos_testkit::executable::write(
            &systemd_run,
            "#!/bin/sh\nwhile [ \"$1\" != -- ]; do\n\
             case \"$1\" in --setenv=*) export \"${1#--setenv=}\";; esac; shift\ndone\n\
             shift\nexec \"$@\"\n",
            0o755,
        );
        let passwd = at.join("passwd");
        std::fs::write(
            &passwd,
            "root:x:0:0:root:/root:/bin/sh\nada:x:1000:1000:Ada:/home/ada:/bin/sh\n\
             bob:x:1001:1001:Bob:/home/bob:/bin/sh\n",
        )
        .expect("the accounts");
        Machine {
            proc,
            run,
            sys,
            drop_caches: at.join("drop_caches"),
            passwd,
            systemctl: systemctl.display().to_string(),
            systemd_run: systemd_run.display().to_string(),
            setpriv: setpriv.display().to_string(),
            settling: std::time::Duration::from_millis(1500),
            starting: std::time::Duration::from_secs(2),
        }
    }

    /// A tree of `n` files of `size` bytes each, under `at/tree`.
    fn tree(at: &Path, n: usize, size: usize) -> PathBuf {
        let tree = at.join("tree");
        std::fs::create_dir_all(tree.join("sub")).expect("the tree");
        for i in 0..n {
            std::fs::write(tree.join("sub").join(format!("{i:03}")), vec![1_u8; size])
                .expect("a file");
        }
        tree
    }

    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    // Requirement: the subcommand's arguments as docs/boot/testd.md states
    // them. Technique: partition (well formed, too few, no number, nought
    // reads, no seed). Oracle: the grammar.
    #[test]
    fn the_arguments_are_read_as_their_grammar_says_and_refused_otherwise() {
        assert_eq!(
            Asked::read(&arguments(&[
                "/usr",
                "8",
                "3",
                "/dev/console",
                "/bin/a,--version",
                "/bin/b"
            ])),
            Ok(Asked {
                under: PathBuf::from("/usr"),
                reads: 8,
                seed: 3,
                report: PathBuf::from("/dev/console"),
                programs: vec![
                    Start::Ended(vec!["/bin/a".to_owned(), "--version".to_owned()]),
                    Start::Ended(vec!["/bin/b".to_owned()])
                ],
            })
        );
        assert!(
            Asked::read(&arguments(&["/usr", "8", "3"])).is_err_and(|why| why.contains("<under>"))
        );
        assert!(
            Asked::read(&arguments(&["/usr", "x", "3", "/r"]))
                .is_err_and(|why| why.contains("x is no number"))
        );
        assert!(
            Asked::read(&arguments(&["/usr", "0", "3", "/r"]))
                .is_err_and(|why| why.contains("0 is no number"))
        );
        assert!(
            Asked::read(&arguments(&["/usr", "1", "-3", "/r"]))
                .is_err_and(|why| why.contains("-3 is no seed"))
        );
    }

    // Requirement: the boot's moments as systemd states them. Technique:
    // partition (a target with both fields, one without its moment).
    // Oracle: systemctl(1)'s `show` output, blocks parted by an empty line.
    #[test]
    fn each_target_is_said_with_the_moment_it_was_reached() {
        assert_eq!(
            reached(
                "Id=multi-user.target\nNames=multi-user.target\nActiveEnterTimestampMonotonic=12\n\n\
                 Id=graphical.target\n"
            ),
            vec!["boot\tmulti-user.target\t12".to_owned()]
        );
    }

    // Requirement: the page cache and its neighbours as the kernel states
    // them. Technique: partition (asked keys, an unasked key, an unreadable
    // value). Oracle: proc_meminfo(5).
    #[test]
    fn only_the_memory_asked_for_is_read_in_kibibytes() {
        let read = meminfo("Cached:  12 kB\nSwapCached: 5 kB\nMemFree: x kB\nBuffers:\n");
        assert_eq!(read.into_iter().collect::<Vec<_>>(), vec![("Cached", 12)]);
    }

    // Requirement: a device's reads and sectors are read from its `stat`
    // as `Documentation/block/stat.rst` lays it out. Technique: example
    // and partition (a whole line, a short one, none). Oracle: the first
    // and third fields; an error where they are not there.
    #[test]
    fn a_device_s_reads_and_sectors_are_its_first_and_third_fields() {
        let at = tempfile::TempDir::new().expect("a directory");
        let file = at.path().join("stat");
        std::fs::write(&file, " 4 1 64 9 0\n").expect("a stat");
        assert_eq!(stat(&file), Ok((4, 64)));
        std::fs::write(&file, "4 1\n").expect("a short stat");
        assert!(stat(&file).is_err_and(|why| why.contains("no block device's stat")));
        assert!(stat(&at.path().join("none")).is_err());
    }

    // Requirement: what a device read between two looks. Technique:
    // partition (a device seen before, one new). Oracle: subtraction.
    #[test]
    fn what_each_device_read_is_the_difference_of_two_looks() {
        let before = [("dm-0".to_owned(), (1, 8))].into_iter().collect();
        let after = [("dm-0".to_owned(), (3, 24)), ("vda3".to_owned(), (2, 16))]
            .into_iter()
            .collect();
        assert_eq!(difference(&before, &after), "dm-0=2/16,vda3=2/16");
    }

    // Requirement: files whose pages dropping the cache keeps are left
    // out. Technique: partition (a file, an anonymous map, a deleted file,
    // a path with a space). Oracle: proc_pid_maps(5).
    #[test]
    fn a_mapped_file_is_named_by_its_path_and_a_deleted_one_is_not() {
        let maps = "7f-8f r--p 00000000 fe:00 12 /usr/lib/libc.so.6\n\
                    7f-8f rw-p 00000000 00:00 0 \n\
                    7f-8f r--p 00000000 fe:00 13      /usr/lib/a b.so\n\
                    7f-8f r--p 00000000 fe:00 14 /tmp/x (deleted)\n";
        assert_eq!(
            maps_paths(maps),
            vec![
                PathBuf::from("/usr/lib/libc.so.6"),
                PathBuf::from("/usr/lib/a b.so")
            ]
        );
    }

    // Requirement: the tree is drawn from in an order that does not depend
    // on the directories' listing. Technique: partition (a file, an empty
    // file, a directory, a link). Oracle: the paths' order.
    #[test]
    fn the_regular_files_are_listed_by_path_without_empty_ones_or_links() {
        let at = tempfile::TempDir::new().expect("a directory");
        let tree = tree(at.path(), 3, 10);
        std::fs::write(tree.join("empty"), b"").expect("an empty file");
        std::os::unix::fs::symlink(tree.join("sub/000"), tree.join("link")).expect("a link");
        let device = std::fs::metadata(&tree).expect("the tree").dev();
        let listed = regular_files(&tree).expect("listed");
        let names: Vec<String> = listed
            .iter()
            .map(|(path, size, on)| {
                assert_eq!(*on, device, "{}", path.display());
                format!(
                    "{}:{size}",
                    path.strip_prefix(&tree).expect("under").display()
                )
            })
            .collect();
        assert_eq!(names, vec!["sub/000:10", "sub/001:10", "sub/002:10"]);
        assert!(regular_files(&at.path().join("none")).is_err());
    }

    // Requirement: the system's files are told from the writable layer's
    // by the device an overlay gives each layer. Technique: partition (a
    // majority, a tie, nothing). Oracle: overlayfs.rst's inode properties
    // and the rule stated in `of_the_system`.
    #[test]
    fn the_system_s_layer_is_the_device_most_files_are_on() {
        let file = |name: &str, device: u64| (PathBuf::from(name), 1, device);
        assert_eq!(
            of_the_system(vec![file("/a", 7), file("/b", 9), file("/c", 7)]),
            (vec![(PathBuf::from("/a"), 1), (PathBuf::from("/c"), 1)], 3)
        );
        assert_eq!(
            of_the_system(vec![file("/a", 9), file("/b", 7)]),
            (vec![(PathBuf::from("/b"), 1)], 2)
        );
        assert_eq!(of_the_system(Vec::new()), (Vec::new(), 0));
    }

    // Requirement: SplitMix64 as published. Technique: known answer.
    // Oracle: the reference implementation's first outputs for seed 0
    // (Vigna, splitmix64.c).
    #[test]
    fn splitmix64_gives_the_reference_sequence() {
        let mut state = 0;
        assert_eq!(splitmix64(&mut state), 0xE220_A839_7B1D_CDAF);
        assert_eq!(splitmix64(&mut state), 0x6E78_9E6A_A1B9_65F4);
    }

    proptest! {
        // Requirement: every read is a page of a file, at most one within
        // a mebibyte of a file, and the same seed draws the same pages.
        // Technique: property. Oracle: the invariants stated in `drawn`.
        #[test]
        fn drawn_pages_lie_in_their_files_a_mebibyte_apart_and_repeat_by_seed(
            sizes in proptest::collection::vec(1_u64..(8 << 20), 1..20),
            seed in any::<u64>(),
            reads in 1_usize..8,
        ) {
            let files: Vec<(PathBuf, u64)> = sizes
                .iter()
                .enumerate()
                .map(|(i, size)| (PathBuf::from(format!("/f{i}")), *size))
                .collect();
            let capacity: u64 = sizes.iter().map(|size| size.div_ceil(SPAN)).sum();
            match drawn(&files, reads, seed) {
                Ok(picked) => {
                    prop_assert_eq!(picked.len(), reads);
                    let mut spans = std::collections::HashSet::new();
                    for (index, page) in &picked {
                        prop_assert!(*page < pages(files[*index].1));
                        prop_assert!(spans.insert((*index, page * PAGE / SPAN)));
                    }
                    prop_assert_eq!(drawn(&files, reads, seed), Ok(picked));
                }
                Err(why) => {
                    // Refused where the files hold too few mebibytes for
                    // the reads, or sixteen draws a read found too few.
                    prop_assert!(why.contains("pages a mebibyte apart"));
                    prop_assert!(capacity < u64::try_from(reads * super::DRAWS_PER_READ).unwrap_or(u64::MAX));
                }
            }
        }
    }

    // Requirement: a draw is uniform over the pages, not over the files.
    // Technique: statistical (a large and a small file). Oracle: the
    // share of pages, within four standard deviations.
    #[test]
    fn a_file_is_drawn_in_proportion_to_its_pages() {
        let files = vec![
            (PathBuf::from("/large"), 3000 * SPAN),
            (PathBuf::from("/small"), 1000 * SPAN),
        ];
        let picked = drawn(&files, 400, 7).expect("drawn");
        let large = picked.iter().filter(|(index, _)| *index == 0).count();
        // Binomial, n = 400, p = 3/4: a mean of 300 and a deviation of 8.7.
        assert!((265..=335).contains(&large), "{large} of 400");
    }

    // Requirement: a tree without pages is said to be one. Technique:
    // boundary (no files). Oracle: the error `drawn` names.
    #[test]
    fn no_pages_are_too_few_for_any_read() {
        assert!(drawn(&[], 1, 0).is_err_and(|why| why.contains("hold 0 pages")));
    }

    // Requirement: the read times' distribution. Technique: known answer.
    // Oracle: nearest-rank percentiles of 1..=1000, and none of nothing.
    #[test]
    fn the_summary_says_nearest_rank_percentiles() {
        let sorted: Vec<u64> = (1..=1000).collect();
        assert_eq!(
            summary(&sorted),
            vec![
                "read-summary\tmin\t1",
                "read-summary\tmean\t500",
                "read-summary\tmax\t1000",
                "read-summary\tp100\t100",
                "read-summary\tp500\t500",
                "read-summary\tp900\t900",
                "read-summary\tp990\t990",
                "read-summary\tp999\t999",
            ]
        );
        assert_eq!(
            summary(&[5]).get(3).map(String::as_str),
            Some("read-summary\tp100\t5")
        );
        assert_eq!(summary(&[]), Vec::<String>::new());
    }

    /// The `ready` lines of a report, each as the kind of its start, its
    /// round and its outcome.
    fn readiness<'line>(lines: &[&'line str]) -> Vec<(&'line str, &'line str, &'line str)> {
        lines
            .iter()
            .filter_map(|line| {
                let fields: Vec<&str> = line.strip_prefix("ready\t")?.split('\t').collect();
                let kind = fields[0].split(':').next().unwrap_or(fields[0]);
                Some((kind, fields[1], fields[3]))
            })
            .collect()
    }

    // Requirement: starts to readiness said on the report beside a start
    // to its end, each three rounds, in the order they were named.
    // Technique: state transition on a test's machine and managers.
    // Oracle: the report's grammar in docs/boot/testd.md.
    #[test]
    fn the_report_says_every_start_in_the_order_it_was_named() {
        let at = tempfile::TempDir::new().expect("a directory");
        let machine = machine(at.path(), "x=1\\n");
        let tree = tree(at.path(), 4, 9000);
        let report = at.path().join("report");
        let shows = app(at.path(), "shows", (":", SHOWN, "exec sleep 600"));
        let said = reported(
            &arguments(&[
                &tree.display().to_string(),
                "2",
                "11",
                &report.display().to_string(),
                "service:unbound.service",
                &format!("window:ada:{shows}"),
                "/bin/true",
            ]),
            &machine,
        );
        assert_eq!(said, Ok(()));
        let report = std::fs::read_to_string(&report).expect("the report");
        let lines: Vec<&str> = report
            .lines()
            .filter_map(|line| line.strip_prefix(MARK)?.strip_prefix('\t'))
            .collect();
        assert_eq!(
            readiness(&lines),
            [
                ("service", "1", "ready"),
                ("service", "2", "ready"),
                ("service", "3", "ready"),
                ("window", "1", "ready"),
                ("window", "2", "ready"),
                ("window", "3", "ready"),
            ],
            "{report}"
        );
        let first_start = lines.iter().position(|line| line.starts_with("start\t"));
        let first_ready = lines.iter().position(|line| line.starts_with("ready\t"));
        assert!(first_ready < first_start, "in the order named:\n{report}");
    }

    // Requirement: the whole measurement said on the report, in order, the
    // cache dropped as proc(5) says. Technique: state transition (boot,
    // starts, reads, end) on a test's machine. Oracle: the report's
    // grammar in docs/boot/testd.md.
    #[test]
    fn the_report_says_the_boot_the_starts_and_the_reads_and_ends() {
        let at = tempfile::TempDir::new().expect("a directory");
        let machine = machine(
            at.path(),
            "FirmwareTimestampMonotonic=0\\nUserspaceTimestampMonotonic=4000\\n",
        );
        let tree = tree(at.path(), 4, 9000);
        std::fs::write(
            machine.proc.join("41/maps"),
            format!("7f-8f r--p 0 fe:00 1 {}\n", tree.join("sub/003").display()),
        )
        .expect("a process's maps");
        let report = at.path().join("report");
        let said = reported(
            &arguments(&[
                &tree.display().to_string(),
                "3",
                "11",
                &report.display().to_string(),
                "/bin/true",
                "/bin/sh,-c,exit 3",
                "/no/such/program",
            ]),
            &machine,
        );
        assert_eq!(said, Ok(()));
        assert_eq!(
            std::fs::read_to_string(&machine.drop_caches).expect("dropped"),
            "3\n"
        );
        let report = std::fs::read_to_string(&report).expect("the report");
        let lines: Vec<&str> = report
            .lines()
            .map(|line| {
                line.strip_prefix(MARK)
                    .and_then(|line| line.strip_prefix('\t'))
                    .expect("marked")
            })
            .collect();
        for expected in [
            "boot\tFirmwareTimestampMonotonic\t0",
            "boot\tUserspaceTimestampMonotonic\t4000",
            "boot\tmulti-user.target\t9000",
            "boot\tgraphical.target\t9500",
            "boot\tdefault\tgraphical.target",
            "memory\tafter-boot\tCached\t2000",
            "memory\tafter-boot\tMemTotal\t3000000",
            "device\tafter-boot\tdm-0\t10\t80",
            "device\tafter-boot\tvda2\t5\t40",
            "reads\tfiles\t3",
            "reads\tpages\t9",
            "reads\tmapped-files\t1",
            "reads\tother-layers-files\t0",
            "reads\tdone\t3",
            "reads\tfailed\t0",
            "reads\tprocessor-ns\t0",
            "reads\tcache-grew-kB\t0",
            "uptime\tat-report\t12.34",
        ] {
            assert!(lines.contains(&expected), "{expected:?} in\n{report}");
        }
        assert!(
            lines.contains(&"reads\tdevices\tdm-0=0/0,vda2=0/0,vda3=0/0"),
            "{report}"
        );
        let starts: Vec<&&str> = lines
            .iter()
            .filter(|line| line.starts_with("start\t"))
            .collect();
        assert_eq!(starts.len(), 9, "three rounds of three programs:\n{report}");

        assert!(starts[0].starts_with("start\t/bin/true\t1\t"), "{report}");
        assert!(
            starts[0].ends_with("\t0\tdm-0=0/0,vda2=0/0,vda3=0/0"),
            "{report}"
        );
        assert!(
            starts[5].starts_with("start\t/bin/sh -c exit 3\t3\t"),
            "{report}"
        );
        assert!(starts[5].contains("\t3\tdm-0="), "{report}");
        // One the image does not have is said so, and the rest measured.
        assert!(
            starts[8].starts_with("start\t/no/such/program\t3\t")
                && starts[8].contains("\tunstartable: "),
            "{report}"
        );
        let times = lines
            .iter()
            .find_map(|line| line.strip_prefix("read-ns\t"))
            .expect("the read times");
        assert_eq!(times.split(',').count(), 3);
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("read-summary\tp999\t"))
        );
        assert_eq!(lines.last(), Some(&"end"));
    }

    // Requirement: a program named to start cold that does not end by
    // itself costs the boot none of its other answers. Technique:
    // partition (a program that never ends within its time). Oracle: its
    // start is said `timed-out` once the time it is given has passed, and
    // well before the program itself would have ended.
    #[test]
    fn a_program_that_does_not_end_is_said_timed_out() {
        let at = tempfile::TempDir::new().expect("a directory");
        let machine = self::machine(at.path(), "x=1\\n");
        let began = std::time::Instant::now();
        let line = super::started(&["/bin/sleep".to_owned(), "600".to_owned()], 1, &machine)
            .expect("the start measured");
        let took = began.elapsed();
        assert!(
            line.starts_with("start\t/bin/sleep 600\t1\t") && line.contains("\ttimed-out\t"),
            "{line}"
        );
        assert!(
            took >= machine.starting && took < atomos_testkit::timeout::Timeout::Start.duration(),
            "{took:?}"
        );
    }

    // Requirement: a measurement that cannot be taken says why rather
    // than a partial report. Technique: partition (an unwritable report, a
    // manager that fails, a target or a person's session never up within
    // its time, a program that cannot start, a cache that cannot
    // be dropped, too few pages, unreadable processor time or uptime, a
    // device without its `stat`, a slot nothing holds or none named, no
    // program named). Oracle: each error names what failed.
    #[test]
    fn what_cannot_be_measured_is_said_and_nothing_is_reported() {
        // As the daemon runs it: arguments it cannot read end it in failure.
        assert_eq!(super::read_cost(&[]), std::process::ExitCode::FAILURE);
        let at = tempfile::TempDir::new().expect("a directory");
        let tree = tree(at.path(), 2, 100);
        let report = at.path().join("report").display().to_string();
        let under = tree.display().to_string();
        let run = |machine: &Machine, programs: &[&str], reads: &str| {
            let mut words = vec![under.as_str(), reads, "1", report.as_str()];
            words.extend(programs);
            reported(&arguments(&words), machine)
        };

        let machine = machine(&at.path().join("first"), "x=1\\n");
        assert!(run(&machine, &[], "3").is_err_and(|why| why.contains("not the 3 reads asked")));
        let unwritable = at.path().join("no/report").display().to_string();
        assert!(
            reported(&arguments(&[&under, "1", "1", &unwritable]), &machine)
                .is_err_and(|why| why.contains("no/report"))
        );
        assert!(!Path::new(&report).exists());

        let refused = Machine {
            drop_caches: at.path().join("no/drop_caches"),
            ..machine
        };
        assert!(run(&refused, &[], "1").is_err_and(|why| why.contains("drop_caches")));
        let absent = Machine {
            systemctl: "/no/systemctl".to_owned(),
            ..refused
        };
        assert!(run(&absent, &[], "1").is_err_and(|why| why.contains("/no/systemctl")));
        // A manager that cannot say the boot's times, and a target never
        // reached within the time it is given.
        let failing = machine_as(&at.path().join("failing"), ("x=1\\n", 1), "active");
        assert!(run(&failing, &[], "1").is_err_and(|why| why.contains("systemctl show failed")));
        // A manager that cannot say the target it starts into.
        let silent = machine_as(&at.path().join("silent"), ("x=1\\n", 0), "active");
        atomos_testkit::executable::write(
            &silent.systemctl,
            "#!/bin/sh\necho no manager >&2\nexit 1\n",
            0o755,
        );
        assert!(
            run(&silent, &[], "1")
                .is_err_and(|why| { why == "systemctl get-default failed: no manager" })
        );
        let starting = machine_as(&at.path().join("starting"), ("x=1\\n", 0), "activating");
        assert!(run(&starting, &[], "1").is_err_and(|why| {
            why == "not settled after 1.5s: graphical.target is not active: ActiveState=activating"
        }));
        // A person's graphical session a window is to be started in, never
        // up within the time: the target alone does not settle the machine.
        let asleep = self::machine(&at.path().join("asleep"), "x=1\\n");
        std::fs::write(at.path().join("asleep/asleep"), "").expect("the session down");
        assert!(
            run(&asleep, &["window:ada:/bin/true"], "1").is_err_and(|why| {
                why == "not settled after 1.5s: the graphical session of ada is inactive"
            })
        );

        let machine = self::machine(&at.path().join("second"), "x=1\\n");
        std::fs::write(machine.proc.join("uptime"), "").expect("emptied");
        assert!(run(&machine, &[], "1").is_err_and(|why| why.contains("says no uptime")));
        std::fs::remove_file(machine.proc.join("thread-self/schedstat")).expect("removed");
        assert!(run(&machine, &[], "1").is_err_and(|why| why.contains("no processor time")));
        std::fs::remove_file(machine.sys.join("devices/virtual/block/dm-0/stat")).expect("removed");
        assert!(run(&machine, &["/bin/true"], "1").is_err_and(|why| why.contains("253:0/stat")));
        std::fs::remove_dir_all(machine.sys.join("class/block")).expect("removed");
        assert!(
            run(&machine, &[], "1").is_err_and(|why| why.contains("nothing holds the slot 8:2"))
        );
        std::fs::remove_file(machine.run.join("systemd/volatile-root")).expect("removed");
        assert!(run(&machine, &[], "1").is_err_and(|why| why.contains("names no slot")));
        std::fs::remove_file(machine.proc.join("meminfo")).expect("removed");
        assert!(run(&machine, &[], "1").is_err_and(|why| why.contains("meminfo")));
        assert!(
            super::started(&[], 1, &machine).is_err_and(|why| why.contains("named by nothing"))
        );
    }

    /// A console as a getty leaves it: each write's outcome scripted --
    /// how many bytes it takes, or the error it fails with -- and what it
    /// took kept in `line`, shared by every opening.
    struct Console<'a> {
        line: &'a std::cell::RefCell<Vec<u8>>,
        outcomes: &'a std::cell::RefCell<std::collections::VecDeque<Result<usize, i32>>>,
    }

    impl std::io::Write for Console<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            match self.outcomes.borrow_mut().pop_front() {
                Some(Ok(most)) => {
                    let took = most.min(bytes.len());
                    self.line.borrow_mut().extend_from_slice(&bytes[..took]);
                    Ok(took)
                }
                Some(Err(errno)) => Err(std::io::Error::from_raw_os_error(errno)),
                None => {
                    self.line.borrow_mut().extend_from_slice(bytes);
                    Ok(bytes.len())
                }
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `written` makes of `outcomes`: the line, how often it opened,
    /// and its result; an opening past `openable` fails.
    fn written_through(
        outcomes: &[Result<usize, i32>],
        openable: u32,
    ) -> (String, u32, std::io::Result<()>) {
        let line = std::cell::RefCell::new(Vec::new());
        let outcomes = std::cell::RefCell::new(outcomes.iter().copied().collect());
        let mut opened = 0;
        let result = written(
            || {
                opened += 1;
                if opened > openable {
                    return Err(std::io::Error::from_raw_os_error(6));
                }
                Ok(Console {
                    line: &line,
                    outcomes: &outcomes,
                })
            },
            b"SLOT-READS\tend\n",
        );
        (
            String::from_utf8_lossy(&line.into_inner()).into_owned(),
            opened,
            result,
        )
    }

    // Requirement: the report reaches the serial line whole although a
    // getty hangs the console up while it is written. Technique: fault
    // injection over a scripted console (partial writes, an interrupted
    // write, hangups, a refused opening, other errors). Oracle: the line
    // holds the text exactly once, in order, wherever a hangup came; what
    // cannot be written is an error, never a partial report taken for a
    // whole one.
    #[test]
    fn the_report_survives_a_hangup_and_says_what_it_cannot_survive() {
        let whole = "SLOT-READS\tend\n";
        let (line, opened, result) = written_through(&[Ok(3), Err(4), Err(5), Ok(4)], 9);
        assert!(result.is_ok());
        assert_eq!((line.as_str(), opened), (whole, 2));

        let (line, opened, result) = written_through(&[Err(5), Err(5), Err(5), Err(5)], 9);
        assert_eq!(result.map_err(|error| error.raw_os_error()), Err(Some(5)));
        assert_eq!((line.as_str(), opened), ("", 4));

        let (_, _, result) = written_through(&[Ok(2), Err(5)], 1);
        assert_eq!(result.map_err(|error| error.raw_os_error()), Err(Some(6)));
        let (_, _, result) = written_through(&[Err(28)], 9);
        assert_eq!(result.map_err(|error| error.raw_os_error()), Err(Some(28)));
        let (_, _, result) = written_through(&[Ok(0)], 9);
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WriteZero)
        );
        let (_, opened, result) = written_through(&[], 0);
        assert!(result.is_err() && opened == 1);
    }

    // Requirement: what each program is timed to, as docs/boot/testd.md
    // states the words. Technique: partition (a program run to its end, a
    // service, a window, each readiness form without its parts). Oracle:
    // the grammar.
    #[test]
    fn a_start_is_read_as_its_end_a_service_s_readiness_or_a_window_s_first_frame() {
        assert_eq!(
            Start::read("/bin/a,-V"),
            Ok(Start::Ended(vec!["/bin/a".to_owned(), "-V".to_owned()]))
        );
        assert_eq!(
            Start::read("service:unbound.service"),
            Ok(Start::Service("unbound.service".to_owned()))
        );
        assert_eq!(
            Start::read("window:ada:/usr/bin/atomos-files,--new-window"),
            Ok(Start::Window {
                person: "ada".to_owned(),
                argv: vec![
                    "/usr/bin/atomos-files".to_owned(),
                    "--new-window".to_owned()
                ],
            })
        );
        assert!(Start::read("service:").is_err_and(|why| why.contains("names no unit")));
        for word in ["window:", "window:ada", "window::/bin/a", "window:ada:"] {
            assert!(
                Start::read(word).is_err_and(|why| why.contains("no person and program")),
                "{word}"
            );
        }
        assert!(
            Asked::read(&arguments(&["/usr", "1", "3", "/r", "service:"]))
                .is_err_and(|why| why.contains("service: names no unit"))
        );
    }

    /// A client's log of its first window shown, in the fewest lines
    /// ([`atomos_testd::wayland_log::Frames`]): the toplevel's surface 8,
    /// its frame callback 31 asked, its buffer attached and committed,
    /// the callback done, and what it says after.
    const SHOWN: &str = "\
        [1.000] {Default Queue}  -> xdg_wm_base#5.get_xdg_surface(new id xdg_surface#9, wl_surface#8)\n\
        [1.000] {Default Queue}  -> xdg_surface#9.get_toplevel(new id xdg_toplevel#10)\n\
        [1.005] {Default Queue}  -> wl_surface#8.frame(new id wl_callback#31)\n\
        [1.005] {Default Queue}  -> wl_surface#8.attach(wl_buffer#32, 0, 0)\n\
        [1.005] {Default Queue}  -> wl_surface#8.commit()\n\
        [1.020] {Default Queue} wl_callback#31.done(10)\n\
        [1.021] {Default Queue}  -> wl_surface#8.frame(new id wl_callback#34)\n";

    // Requirement: a window's start says how it came out, and a reader of
    // its log that ended without a word is said as such, never taken for a
    // start that timed out. Technique: partition (a frame; an end without
    // and with last words; nothing within the patience; the reader gone).
    // Oracle: the report's grammar in docs/boot/testd.md.
    #[test]
    fn a_window_s_outcome_is_what_its_reader_told_or_that_it_told_nothing() {
        use std::sync::mpsc::RecvTimeoutError;

        assert_eq!(told(Ok(Seen::Frame)), "ready");
        assert_eq!(told(Ok(Seen::Ended(" \n".to_owned()))), "ended");
        assert_eq!(
            told(Ok(Seen::Ended(
                "cannot open display: wayland-0\n".to_owned()
            ))),
            "ended: cannot open display: wayland-0"
        );
        assert_eq!(told(Err(RecvTimeoutError::Timeout)), "timed-out");
        assert_eq!(
            told(Err(RecvTimeoutError::Disconnected)),
            "failed: the reader of its log ended without a word"
        );
    }

    /// A program for [`window_shown`] in `at`: does `first`, then says
    /// `said` on its standard error where libwayland would log its messages
    /// -- `WAYLAND_DEBUG` is `client` -- then does `then`.
    fn app(at: &Path, name: &str, (first, said, then): (&str, &str, &str)) -> String {
        let path = at.join(name);
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!/bin/sh\n{first}\nif [ \"$WAYLAND_DEBUG\" = client ]; then printf '%s' '{said}' >&2; fi\n{then}\n"
            ),
            0o755,
        );
        path.display().to_string()
    }

    // Requirement: a program of a person's session timed from its start to
    // its first window's first frame, every app of the session stopped
    // before and after, and every way it cannot be said said in its line.
    // Technique: partition (a window shown, a program that ends without
    // one, one that never shows one, no such person, a person whose apps
    // cannot be stopped) over a test's machine and managers. Oracle: the
    // report's grammar in docs/boot/testd.md.
    #[test]
    fn a_window_s_start_is_timed_to_its_first_frame_or_says_why_not() {
        let at = tempfile::TempDir::new().expect("a directory");
        let machine = machine(at.path(), "x=1\\n");
        let shows = app(at.path(), "shows", (":", SHOWN, "exec sleep 600"));
        let line = window_shown(("ada", std::slice::from_ref(&shows)), (4, 2), &machine)
            .expect("measured");
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields[..3],
            ["ready", format!("window:ada:{shows}").as_str(), "2"],
            "{line}"
        );
        assert!(
            fields[3].parse::<u64>().is_ok_and(|took| took > 0),
            "{line}"
        );
        assert_eq!(
            fields[4..],
            ["ready", "dm-0=0/0,vda2=0/0,vda3=0/0"],
            "{line}"
        );
        let runtime = at.path().join("run/user/1000").display().to_string();
        assert_eq!(
            std::fs::read_to_string(at.path().join("stopped")).expect("the apps stopped"),
            format!("{runtime}\n{runtime}\n"),
            "the session's apps stopped before and after, in ada's manager"
        );

        let ends = app(at.path(), "ends", (":", "", "exit 0"));
        let line =
            window_shown(("ada", std::slice::from_ref(&ends)), (0, 1), &machine).expect("measured");
        assert_eq!(line.split('\t').nth(4), Some("ended"), "{line}");
        // One that says why it ends: its last line that is no message of
        // libwayland's, on the report's one line.
        let complains = app(
            at.path(),
            "complains",
            (
                "printf 'early\\n\\tcannot open display: wayland-0\\n\\n' >&2",
                "[1.000]  -> wl_display#1.get_registry(new id wl_registry#2)\n",
                "exit 1",
            ),
        );
        let line = window_shown(("ada", &[complains]), (0, 1), &machine).expect("measured");
        assert_eq!(
            line.split('\t').nth(4),
            Some("ended: cannot open display: wayland-0"),
            "{line}"
        );
        // A session not yet up: no start is asked of it.
        std::fs::write(at.path().join("asleep"), "").expect("the session down");
        let line =
            window_shown(("ada", std::slice::from_ref(&ends)), (0, 2), &machine).expect("measured");
        assert!(
            line.ends_with("\tunstartable: the graphical session of ada is inactive\t-"),
            "{line}"
        );
        std::fs::remove_file(at.path().join("asleep")).expect("the session up again");

        let began = std::time::Instant::now();
        let silent = app(at.path(), "silent", (":", "", "exec sleep 600"));
        let line = window_shown(("ada", &[silent]), (0, 1), &machine).expect("measured");
        assert_eq!(line.split('\t').nth(4), Some("timed-out"), "{line}");
        assert!(began.elapsed() >= machine.starting, "{line}");

        let line =
            window_shown(("eve", &["/bin/true".to_owned()]), (0, 3), &machine).expect("measured");
        assert!(
            line.starts_with("ready\twindow:eve:/bin/true\t3\t0\tunstartable: ")
                && line.ends_with(" names no account eve\t-"),
            "{line}"
        );
        let line =
            window_shown(("bob", &["/bin/true".to_owned()]), (0, 1), &machine).expect("measured");
        assert!(
            line.ends_with("\tunstartable: app-*.service not stopped: Access denied\t-"),
            "{line}"
        );

        // The apps not stopped after a window was shown: said beside it.
        let refuse = at.path().join("refuse");
        let spoils = app(
            at.path(),
            "spoils",
            (
                &format!("touch {}", refuse.display()),
                SHOWN,
                "exec sleep 600",
            ),
        );
        let line = window_shown(("ada", &[spoils]), (0, 1), &machine).expect("measured");
        assert_eq!(
            line.split('\t').nth(4),
            Some("ready, not stopped: app-*.service not stopped: Access denied"),
            "{line}"
        );
        std::fs::remove_file(&refuse).expect("the refusal taken back");

        // The account's changer gone once the apps were stopped: the
        // program is not started.
        std::fs::write(at.path().join("vanish"), "").expect("the changer to go");
        let line = window_shown(("ada", &[shows]), (0, 1), &machine).expect("measured");
        assert!(
            line.split('\t')
                .nth(4)
                .is_some_and(|outcome| outcome.starts_with("unstartable: ")
                    && outcome.contains("could not be started")),
            "{line}"
        );
    }

    // Requirement: the account's database that names the person must be
    // there. Technique: partition (no database). Oracle: the error names
    // the file.
    #[test]
    fn a_person_without_an_accounts_database_is_unstartable() {
        let at = tempfile::TempDir::new().expect("a directory");
        let mut machine = machine(at.path(), "x=1\\n");
        machine.passwd = at.path().join("no-passwd");
        let line =
            window_shown(("ada", &["/bin/true".to_owned()]), (0, 1), &machine).expect("measured");
        assert!(
            line.contains("\tunstartable: ") && line.contains("no-passwd"),
            "{line}"
        );
    }

    // Requirement: a system service timed from its start to its readiness
    // as its manager says it, stopped and left stopped first, and a start
    // or stop its manager refuses, or a unit active again after its stop,
    // said with the manager's words on the line and not started. Technique:
    // partition (started, refused to start, refused to stop, active again,
    // its state unread, a start past its time, the manager's client gone
    // before the state and before the start, no manager). Oracle:
    // systemctl(1)'s exit status and `ActiveState`, and the time it is
    // given.
    #[test]
    fn a_service_s_start_is_timed_to_its_readiness_or_says_why_not() {
        let at = tempfile::TempDir::new().expect("a directory");
        let machine = machine(at.path(), "x=1\\n");
        let line = service_started("unbound.service", 2, &machine).expect("measured");
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            fields[..3],
            ["ready", "service:unbound.service", "2"],
            "{line}"
        );
        assert!(fields[3].parse::<u64>().is_ok(), "{line}");
        assert_eq!(
            fields[4..],
            ["ready", "dm-0=0/0,vda2=0/0,vda3=0/0"],
            "{line}"
        );
        let line = service_started("broken.service", 1, &machine).expect("measured");
        assert_eq!(
            line.split('\t').nth(4),
            Some("failed: Job for broken.service failed."),
            "{line}"
        );
        // Not stopped, active again, its state unread: not started, and
        // nothing read.
        for (unit, why) in [
            ("stuck", "not stopped: Job for stuck.service failed."),
            ("respawning", "still active after its stop"),
            (
                "unreadable",
                "its state not read after its stop: Failed to connect to bus",
            ),
        ] {
            let line = service_started(&format!("{unit}.service"), 1, &machine).expect("measured");
            assert_eq!(
                line.split('\t').collect::<Vec<_>>(),
                [
                    "ready",
                    &format!("service:{unit}.service"),
                    "1",
                    "0",
                    &format!("failed: {why}"),
                    "-"
                ],
                "{line}"
            );
        }
        // A start that does not end within its time.
        let line = service_started("slow.service", 1, &machine).expect("measured");
        assert_eq!(line.split('\t').nth(4), Some("timed-out"), "{line}");
        assert!(
            line.split('\t')
                .nth(3)
                .and_then(|took| took.parse::<u64>().ok())
                .is_some_and(|took| took >= 2_000_000_000),
            "{line}"
        );
        // A manager whose client is gone once the service stopped: its
        // state cannot be asked.
        let line = service_started("vanishing.service", 1, &machine).expect("measured");
        assert!(
            line.split('\t')
                .nth(4)
                .is_some_and(|outcome| outcome.starts_with("failed: ")
                    && outcome.contains("could not be run")),
            "{line}"
        );
        // One whose client is gone once the state was read: the start
        // cannot be.
        let at = tempfile::TempDir::new().expect("a directory");
        let mut machine = self::machine(at.path(), "x=1\\n");
        let line = service_started("fleeting.service", 1, &machine).expect("measured");
        assert!(
            line.split('\t')
                .nth(4)
                .is_some_and(|outcome| outcome.starts_with("failed: ")
                    && outcome.contains("could not be started")),
            "{line}"
        );
        machine.systemctl = at.path().join("no-systemctl").display().to_string();
        let line = service_started("unbound.service", 1, &machine).expect("measured");
        assert!(
            line.split('\t')
                .nth(4)
                .is_some_and(|outcome| outcome.starts_with("failed: ")
                    && outcome.contains("could not be run")),
            "{line}"
        );
    }
}
