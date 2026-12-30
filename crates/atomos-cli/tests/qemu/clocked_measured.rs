// SPDX-License-Identifier: Apache-2.0

//! A measurement (measurement 0401, roadmap M5.198 and M5.239), ignored but
//! by hand: the router of the long run on QEMU's virtual clock, its time
//! from the world's servers over NTS, the world's clock kept to the
//! machine's as `atomos test` keeps it (`atomos_qemu::timekeeping`), its
//! offset and its memory read every 15 s of its own beside chrony's
//! figures, which are cited, never run again (D-20261222-1959); and each
//! look's raw clock, the kernel's own stamp beside the clock it read, and
//! the host's clock beside the world's, which measurement 0414 reads
//! (split from `clocked.rs`, CONTRIBUTING.md §5d rule 10). Each look and
//! the record are said on the test's standard error, the measurement's
//! evidence.

#![expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_journal::message::time::CLOCK_STEPPED;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{self, Network};
use atomos_qemu::timekeeping::WorldClock;
use atomos_statistics::{Level, Sample};
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, enclosing, workspace};
use atomos_testkit::timeout::Timeout;

use super::journal::{entries_read_by_root, keys_agreed_before};
use super::said::the_time_service_s;
use super::{UNITS, monotonic_microseconds, stepped_once};
use crate::acceptance::booted::{reported, tail};
use crate::acceptance::building::{
    built_answering, enrolled_firmware, on_what_it_needs, setup_credential, started_from, wire,
};
use crate::acceptance::kept::{machine_own, with_ssh_forwarded};
use crate::acceptance::pooled::as_root;
use crate::acceptance::prober::the_prober_built;
use crate::acceptance::vaulted::PASSPHRASE;
use crate::acceptance::vm::root_logs_in;
use crate::common::fixtures::{OBSERVED, OBSERVED_ADMIN, formed};
use crate::common::microseconds;

/// The files of the long run's project the router whose time service is
/// measured is formed from ([`OBSERVED`]).
const BEHIND_FILES: [&str; 3] = [
    "atomos.project.yaml",
    "router.atomos.yaml",
    "desk.atomos.yaml",
];

/// The router's cards, by the addresses its file binds: its way out, where
/// the prober stands as the world; the network it serves, which nobody
/// joins; and the one root logs in from.
const OBSERVED_CARDS: [&str; 3] = ["52:54:00:00:33:01", "52:54:00:00:33:02", OBSERVED_ADMIN];

/// The fewest looks the measurement takes: measurement 0120's 280, so that
/// the two compare look for look.
const LOOKS_AT_LEAST: usize = 280;

/// The least of the machine's own time the looks reach after the time
/// service first set the clock, in seconds: measurement 0120's 71 minutes.
const WATCHED_AT_LEAST: u64 = 71 * 60;

/// The units of the time service whose processes and memory are read at
/// each look: the synchronising process (with `atomos-time wait` and
/// `status`, which are no processes of their own between looks), the
/// server of the networks the router provides, and the steerer.
const TIME_UNITS: [&str; 3] = [
    "atomos-time.service",
    "atomos-time-serve.service",
    "atomos-time-steer.service",
];

/// Where the load marks its busy 20 s on the router, there while they last.
const BUSY: &str = "/run/atomos-measured-busy";

/// What root runs on the router for the whole measurement, one session
/// over SSH: a load in the background -- 100 s of the machine's own idle,
/// then 20 s of one processor busy, over and over, measurement 0120's
/// rhythm, its busy 20 s marked by [`BUSY`] -- and the looks, one every 15
/// s of the machine's own: at each, `ready`, then a line from the test,
/// which reads the world's time before it sends it, then the machine's
/// clock at once, then the rest of what it reads -- whether the load is
/// busy, the time service's status, its waiter's word, and for each of
/// [`TIME_UNITS`] its main process and how many processes it holds, with
/// the main process's resident memory -- in all, and its anonymous and
/// file-backed shares and its proportional set, which counts a page
/// shared with others by its share -- and the unit's memory as systemd
/// counts it -- and `looked`. `end` from the test ends it. Single quotes
/// are the command line's: none inside.
fn sampler() -> String {
    let units = TIME_UNITS.join(" ");
    format!(
        "exec bash -c 'exec 2>&1
( while :; do sleep 100; : > {BUSY}; timeout 20 sha256sum /dev/zero; rm -f {BUSY}; done ) >/dev/null 2>&1 &
load=$!
read -r up rest < /proc/uptime; next=$(( 10#${{up/./}} ))
while :; do
  read -r up rest < /proc/uptime; left=$(( next - 10#${{up/./}} ))
  if (( left > 0 )); then sleep $(( left / 100 )).$(( left % 100 / 10 ))$(( left % 10 )); fi
  echo ready
  read -r asked || break
  [ \"$asked\" = end ] && break
  now=$EPOCHREALTIME; echo \"clock $now\"; echo \"atomos-measured $now\" > /dev/kmsg
  if [ -e {BUSY} ]; then echo \"load busy\"; else echo \"load idle\"; fi
  echo \"uptime $(cut -d \" \" -f 1 /proc/uptime)\"
  echo \"raw $(dmesg | grep -F \"atomos-measured $now\" | tail -n 1)\"
  /usr/lib/atomos/atomos-time status
  /usr/lib/atomos/atomos-time wait 0 >/dev/null 2>&1; echo \"waited $?\"
  for unit in {units}; do
    pid=$(systemctl show -P MainPID $unit); group=$(systemctl show -P ControlGroup $unit)
    if [ -n \"$group\" ]; then held=$(wc -l < /sys/fs/cgroup$group/cgroup.procs); else held=0; fi
    echo \"unit $unit $pid $held $(systemctl show -P MemoryCurrent $unit) $(systemctl show -P MemoryPeak $unit)\"
    if [ \"$pid\" != 0 ]; then grep -E \"^(VmRSS|VmHWM|RssAnon|RssFile):\" /proc/$pid/status; grep -E \"^Pss:\" /proc/$pid/smaps_rollup; fi | sed \"s|^|process $unit |\"
  done
  echo looked
  next=$(( next + 1500 ))
done
kill $load; rm -f {BUSY}'"
    )
}

/// The host's own clock now: its time since 1970, in nanoseconds. Each
/// look writes it beside the world's readings, so that the look's record
/// says whether the machine ran ahead of the host or behind it then
/// (measurement 0414).
fn wall_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the host's clock after 1970")
        .as_nanos()
}

/// A unit of the time service at one look.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct TimeUnit {
    /// Its main process, 0 where none runs.
    pid: u32,
    /// How many processes it holds (its control group's `cgroup.procs`).
    processes: u32,
    /// Its memory now and the most it held, as systemd counts it (the
    /// cgroup's `memory.current` and `memory.peak`), in bytes.
    memory: (Option<u64>, Option<u64>),
    /// Its main process's resident memory now and the most it held
    /// (`VmRSS` and `VmHWM`), in kilobytes.
    resident: (Option<u64>, Option<u64>),
    /// Of that now, the anonymous pages, the pages of files -- shared
    /// libraries among them -- and the proportional set (`RssAnon`,
    /// `RssFile`, `Pss`), in kilobytes.
    split: (Option<u64>, Option<u64>, Option<u64>),
}

/// One look at the router's time service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ClockLook {
    /// The machine's clock as it was read, in nanoseconds since 1970.
    clock: i128,
    /// The world's time read before the machine was asked and after its
    /// clock was read, in nanoseconds since 1970: the bracket the reading
    /// lies in.
    world: (i128, i128),
    /// The machine's own time since it booted, in hundredths of a second.
    uptime: u64,
    /// How the time service says the clock stands.
    standing: String,
    /// Whether the load was busy as the clock was read.
    busy: bool,
    /// How far off it thinks the clock, in nanoseconds: positive where it
    /// is behind.
    offset: Option<i64>,
    /// The uncertainty of that.
    uncertainty: Option<i64>,
    /// The root dispersion it would serve with.
    root_dispersion: Option<i64>,
    /// The quorum the clock is set by.
    quorum: u32,
    /// Its sources, and how many of them agree.
    sources: (usize, usize),
    /// What `atomos-time wait 0` exited with: 0 synchronised.
    waited: Option<i32>,
    /// Each of [`TIME_UNITS`], in their order.
    units: Vec<TimeUnit>,
}

impl ClockLook {
    /// The machine's clock less the world's, read at once, and half the
    /// bracket's width with the millisecond the world's time is read to
    /// (QEMU's account), in nanoseconds: half the width whichever way the
    /// two readings lie, since that account goes back by milliseconds at
    /// times (measurement 0401) -- a bracket, then, and no bound.
    fn against_the_world(&self) -> (i128, i128) {
        let (before, after) = self.world;
        (
            self.clock - i128::midpoint(before, after),
            (after - before).abs() / 2 + 1_000_000,
        )
    }

    /// Whether the time service holds the clock synchronised, and its
    /// waiter says so too.
    fn synchronised(&self) -> bool {
        self.standing == "synchronised" && self.waited == Some(0)
    }
}

/// The look the router said in `said`, from its `clock` line to the line
/// before `looked`, the world's time read around it `world`.
fn looked(said: &str, world: (i128, i128)) -> ClockLook {
    let mut look = ClockLook {
        world,
        units: vec![TimeUnit::default(); TIME_UNITS.len()],
        ..ClockLook::default()
    };
    let known = |word: &str| word.parse::<i64>().ok();
    for line in said.lines() {
        let Some((key, rest)) = line.split_once(' ') else {
            continue;
        };
        match key {
            "clock" if look.standing.is_empty() && look.clock == 0 => {
                look.clock =
                    microseconds(rest).unwrap_or_else(|| panic!("no clock in {line:?}")) * 1000;
            }
            "clock" => rest
                .split(' ')
                .next()
                .unwrap_or_default()
                .clone_into(&mut look.standing),
            "load" => look.busy = rest == "busy",
            "uptime" => {
                look.uptime = rest
                    .replace('.', "")
                    .parse()
                    .unwrap_or_else(|_| panic!("no uptime in {line:?}"));
            }
            "offset" => look.offset = known(rest),
            "uncertainty" => look.uncertainty = known(rest),
            "root-dispersion" => look.root_dispersion = known(rest),
            "quorum" => look.quorum = rest.parse().unwrap_or_default(),
            "source" => {
                look.sources.0 += 1;
                if rest.split(' ').nth(2) == Some("agreeing") {
                    look.sources.1 += 1;
                }
            }
            "waited" => look.waited = rest.parse().ok(),
            "unit" | "process" => {
                // systemd's `[not set]`, one reading.
                let rest = rest.replace("[not set]", "-");
                let mut words = rest.split_whitespace();
                let at = words
                    .next()
                    .and_then(|name| TIME_UNITS.iter().position(|unit| *unit == name))
                    .unwrap_or_else(|| panic!("no unit of the time service in {line:?}"));
                let unit = &mut look.units[at];
                let number = |word: Option<&str>| word.and_then(|word| word.parse::<u64>().ok());
                if key == "unit" {
                    let mut count = || {
                        number(words.next())
                            .and_then(|count| u32::try_from(count).ok())
                            .unwrap_or_default()
                    };
                    unit.pid = count();
                    unit.processes = count();
                    unit.memory = (number(words.next()), number(words.next()));
                } else {
                    match words.next() {
                        Some("VmRSS:") => unit.resident.0 = number(words.next()),
                        Some("VmHWM:") => unit.resident.1 = number(words.next()),
                        Some("RssAnon:") => unit.split.0 = number(words.next()),
                        Some("RssFile:") => unit.split.1 = number(words.next()),
                        Some("Pss:") => unit.split.2 = number(words.next()),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    look
}

#[test]
fn a_look_at_the_time_service_is_read_from_what_the_router_says() {
    // Requirement: measurement 0401's record is read from what the router
    // said at each look, every field where it is said. Technique: one look
    // as the sampler prints it, the status as `atomos-time status` prints
    // it. Oracle: the fields written out.
    let said = "clock 1766662200.123456\nload busy\nuptime 912.34\n\
                # atomos-time status (decision 0207)\n\
                clock synchronised\noffset -1500\nuncertainty 250000\nquorum 2\nstratum 2\n\
                reference c0000201\nroot-delay 12000000\nroot-dispersion 3000000\n\
                updated 1766662199000000000\nleap none\n\
                source ptbtime1.ptb.de ptb.de agreeing 1200 300000\n\
                source sth1.nts.netnod.se netnod.se outvoted 9000 310000\n\
                waited 0\n\
                unit atomos-time.service 412 1 3145728 4194304\n\
                process atomos-time.service VmRSS:\t    5120 kB\n\
                process atomos-time.service VmHWM:\t    6144 kB\n\
                process atomos-time.service RssAnon:\t    2048 kB\n\
                process atomos-time.service RssFile:\t    3072 kB\n\
                process atomos-time.service Pss:                3500 kB\n\
                unit atomos-time-serve.service 0 0 [not set] 2097152\n\
                unit atomos-time-steer.service 98 1 524288 1048576\n\
                process atomos-time-steer.service VmRSS:\t    1024 kB\n";
    let look = looked(said, (1_766_662_200_100_000_000, 1_766_662_200_140_000_000));
    assert_eq!(
        look,
        ClockLook {
            clock: 1_766_662_200_123_456_000,
            world: (1_766_662_200_100_000_000, 1_766_662_200_140_000_000),
            uptime: 91_234,
            standing: "synchronised".to_owned(),
            busy: true,
            offset: Some(-1500),
            uncertainty: Some(250_000),
            root_dispersion: Some(3_000_000),
            quorum: 2,
            sources: (2, 1),
            waited: Some(0),
            units: vec![
                TimeUnit {
                    pid: 412,
                    processes: 1,
                    memory: (Some(3_145_728), Some(4_194_304)),
                    resident: (Some(5120), Some(6144)),
                    split: (Some(2048), Some(3072), Some(3500)),
                },
                TimeUnit {
                    memory: (None, Some(2_097_152)),
                    ..TimeUnit::default()
                },
                TimeUnit {
                    pid: 98,
                    processes: 1,
                    memory: (Some(524_288), Some(1_048_576)),
                    resident: (Some(1024), None),
                    split: (None, None, None),
                },
            ],
        }
    );
    assert!(look.synchronised());
    // Against the world: the clock 3.456 ms past the bracket's middle,
    // known within its half, 20 ms, and the account's millisecond.
    assert_eq!(look.against_the_world(), (3_456_000, 21_000_000));
}

/// The router of [`OBSERVED`] -- the long run's, formed from its fixture
/// as `tests/validate.rs` validates it -- built in `at`, the prober in
/// `world_at`: its file, and its own vault and passphrase
/// ([`machine_own`]): what gives the unlock key the test's stand-in for
/// atomos Setup seals to its TPM.
fn observed_and_its_world_built(at: &Path, world_at: &Path) -> (PathBuf, (String, String)) {
    let project = crate::acceptance::projects::with_its_vault(
        crate::acceptance::projects::BEHIND,
        &BEHIND_FILES,
        &at.join("observed"),
    );
    formed(&project, &OBSERVED);
    let router = project.join("router.atomos.yaml");
    std::thread::scope(|all| {
        let world = all.spawn(|| the_prober_built(world_at));
        built_answering(
            at,
            &router.display().to_string(),
            (true, None),
            &[PASSPHRASE],
        );
        world.join().expect("the prober built");
    });
    (router, machine_own(&project, "router"))
}

/// The prober built in `world_at`, standing as the world of the router of
/// `router` and keeping the world's clock to the machine whose hypervisor
/// is `kept`'s (decision 0132), as `atomos test` keeps it on the virtual
/// clock: started held, its clock's port connected once its monitor greets
/// -- every device of a held machine is made by then -- answered from a
/// thread of the test's own by `atomos_qemu::timekeeping`, as `atomos test`
/// answers it, then run.
fn the_world_keeping(world_at: &Path, router: &Path, kept: &machine::Machine) -> Machine {
    let port = world_at.join("clock.sock");
    let described = machine::Machine {
        start: machine::Start::Held,
        ports: vec![machine::Port {
            name: machine::CLOCK_PORT.to_owned(),
            end: machine::End::Socket(port.clone()),
        }],
        ..crate::acceptance::prober::the_world(
            world_at,
            router,
            (
                crate::common::fixtures::WAY_OUT,
                crate::acceptance::router::WORLD_CARD,
            ),
        )
    };
    let prober = Machine::start(
        &enrolled_firmware(&world_at.join("keys"), world_at),
        world_at,
        &described,
    );
    let mut monitor = prober.monitor().expect("the prober's monitor");
    let directory = Directory::open(world_at).expect("the prober's directory");
    let line = std::os::unix::net::UnixStream::connect(
        directory.address(&port).expect("the port's address"),
    )
    .expect("the prober's clock's port, made before its monitor greets");
    let clock = WorldClock::of(
        Directory::open(&kept.directory).expect("the router's directory"),
        kept.monitor.clone(),
    );
    std::thread::spawn(move || {
        // Said where the run is read: a prober that asks on and is answered
        // no more would otherwise fail its claims with no word of why.
        if let Err(error) = atomos_qemu::timekeeping::answer(line, clock) {
            eprintln!(
                "the world's clock is answered no more: {}",
                atomos_error::said(&error)
            );
        }
    });
    monitor
        .execute(r#"{"execute":"cont"}"#)
        .expect("the prober running");
    let standing = prober.until(&["TESTD probing"], Timeout::Boot.duration());
    assert!(
        standing.contains("TESTD probing"),
        "the prober did not stand on its wire:\n{}",
        tail(&standing)
    );
    prober
}

/// The router built in `at`, opened by `own`, on the virtual clock: its
/// processor emulated, one, as measurement 0120's machine; its way out on
/// the wire of the prober in `world_at`, the network it serves on a wire
/// of its own nobody joins, and the network root logs in from `admin` --
/// on the floor its image carries, as it runs the project's Management
/// Plane, as the long run's router does ([`on_what_it_needs`]).
fn observed(
    at: &Path,
    world_at: &Path,
    (vault, own): (&str, &str),
    admin: Network,
) -> machine::Machine {
    on_what_it_needs(
        at,
        machine::Machine {
            accelerator: machine::Accelerator::Emulated,
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                card(
                    OBSERVED_CARDS[0],
                    None,
                    crate::acceptance::prober::the_world_s_wire(world_at),
                ),
                card(OBSERVED_CARDS[1], None, wire(at, 0, true)),
                card(OBSERVED_CARDS[2], None, admin),
            ],
            // The image's key the stand-in for atomos Setup installs its
            // vault with at the first start, sealed to the TPM, the
            // machine then starting again (D-20261224-0120).
            credentials: vec![setup_credential(at, vault, own)],
            ports: vec![asked(at)],
            directory: enclosing(&[world_at, at]),
            ..described(at)
        },
    )
}

/// What the looks found: each look, and the host's time from the first to
/// the turn of the one after the last.
struct Looked {
    /// Each look, in order.
    looks: Vec<ClockLook>,
    /// The host's time from the first look to the turn of the one after
    /// the last, which is not taken.
    host: Duration,
}

/// The looks: the sampler run as root by `root` behind `port`, each look
/// bracketed by the world's time read by `world`, until there are
/// [`LOOKS_AT_LEAST`] and they reach [`WATCHED_AT_LEAST`] past `from`, the
/// machine's monotonic time in microseconds -- within `patience`, past which
/// the session is ended and the test fails. Each look is printed as the
/// router said it, the bracket beside it: the record's evidence.
fn the_looks(
    (port, root): (u16, &Path),
    world: &mut WorldClock,
    from: u64,
    patience: Timeout,
) -> Looked {
    use std::io::{BufRead as _, Write as _};

    let mut session = crate::acceptance::login::ssh_as("root", port, root, &sampler())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
    let mut asking = session.stdin.take().expect("the session's input");
    let mut said = std::io::BufReader::new(session.stdout.take().expect("the session's output"));
    let session = std::sync::Arc::new(std::sync::Mutex::new(session));
    // The session's bound: an event, the looks' end, or the patience past,
    // which ends the session and with it every read below.
    let (ended, ends) = std::sync::mpsc::channel::<()>();
    let outwaited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watching = {
        let session = std::sync::Arc::clone(&session);
        let outwaited = std::sync::Arc::clone(&outwaited);
        std::thread::spawn(move || {
            if ends.recv_timeout(patience.duration()).is_err() {
                outwaited.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = session
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .kill();
            }
        })
    };
    let mut line = String::new();
    let mut next = || {
        line.clear();
        let read = said.read_line(&mut line).expect("the session's output");
        assert!(
            read > 0,
            "the session ended before the looks did{}",
            if outwaited.load(std::sync::atomic::Ordering::SeqCst) {
                format!(
                    ": ended by the test, the looks not done within {:?}",
                    patience.duration()
                )
            } else {
                String::new()
            }
        );
        line.trim_end().to_owned()
    };
    let until = from + WATCHED_AT_LEAST * 1_000_000;
    let mut looks = Vec::new();
    let mut first = None;
    loop {
        let mut readying = next();
        while readying != "ready" {
            eprintln!("{readying}");
            readying = next();
        }
        let reached = looks
            .last()
            .is_some_and(|look: &ClockLook| look.uptime * 10_000 >= until);
        if looks.len() >= LOOKS_AT_LEAST && reached {
            writeln!(asking, "end").expect("asked to end");
            break;
        }
        let before = world.now().expect("the world's time before the look");
        writeln!(asking, "look").expect("a look asked for");
        let clock = next();
        let after = world.now().expect("the world's time after the look");
        let wall = wall_now();
        let started = *first.get_or_insert_with(Instant::now);
        let mut block = vec![clock];
        loop {
            let said = next();
            if said == "looked" {
                break;
            }
            block.push(said);
        }
        let block = block.join("\n");
        let bracket = (
            i128::try_from(before).expect("nanoseconds fit"),
            i128::try_from(after).expect("nanoseconds fit"),
        );
        eprintln!(
            "look {} world {} {} host {} ms wall {wall}\n{block}",
            looks.len(),
            bracket.0,
            bracket.1,
            started.elapsed().as_millis()
        );
        looks.push(looked(&block, bracket));
    }
    let host = first.map_or(Duration::ZERO, |first| first.elapsed());
    drop(asking);
    session_ended(said, (ended, watching), session);
    Looked { looks, host }
}

/// The sampler's session after the looks: what it says after its end,
/// `said`, read to its close, the watch still bounding it -- then the
/// session has ended, the watch is told and joined, and the session's
/// status is taken within an answer's time, which its end takes none of.
fn session_ended(
    mut said: impl std::io::Read,
    (ended, watching): (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>),
    session: std::sync::Arc<std::sync::Mutex<std::process::Child>>,
) {
    let mut rest = String::new();
    let _ = said.read_to_string(&mut rest);
    if !rest.trim().is_empty() {
        eprintln!("{rest}");
    }
    let _ = ended.send(());
    watching.join().expect("the session's watch");
    let mut session = std::sync::Arc::into_inner(session)
        .expect("the watch, joined, holds the session no more")
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ended = atomos_testkit::run::ended(&session, Timeout::Answer);
    let status = session.wait().expect("the session's status");
    assert!(
        matches!(ended, Ok(true)),
        "the sampler's session did not end: {ended:?}, {status}"
    );
    eprintln!("the sampler's session ended: {status}");
}

/// `samples` in microseconds as `p50 / p95 / max`, by the nearest rank
/// (`Sample::lower_quantile`, measurement 0401's reading), to the
/// microsecond: `-` where there are none.
fn percentiles_in_microseconds(samples: &[i64]) -> String {
    let Ok(sample) = Sample::of_integers(samples) else {
        return "-".to_owned();
    };
    format!(
        "{} / {} / {} us ({} samples)",
        sample.lower_quantile_rounded(Level::MEDIAN),
        sample.lower_quantile_rounded(Level::percent::<95>()),
        sample.most_rounded(),
        samples.len()
    )
}

/// `nanoseconds`, its sign dropped, in whole microseconds.
fn absolute_microseconds(nanoseconds: i128) -> i64 {
    i64::try_from(nanoseconds.unsigned_abs() / 1000).unwrap_or(i64::MAX)
}

/// The record of the looks (measurement 0401), each line `record ...`:
/// the sample sizes, how the time service kept the clock -- its offset
/// and uncertainty as it states them, the clock against the world's read
/// at once, synchronised or not, its sources and quorum -- at the load's
/// idle and busy looks apart, and each unit's memory ([`memory_recorded`]);
/// the first setting from the machine's monotonic times, in microseconds,
/// of the time service's first keys agreed before its step, where any are
/// ([`keys_agreed_before`]), of its start and of its one step.
fn the_record(looked: &Looked, moments: (Option<u64>, u64, u64)) {
    let looks = &looked.looks;
    the_record_s_span(looked, moments);
    // A look at the load's busy 20 s, or at its idle 100 s, as the load
    // marked them.
    for (part, chosen) in [
        (
            "all",
            &(|_: &ClockLook| true) as &dyn Fn(&ClockLook) -> bool,
        ),
        ("idle", &|look: &ClockLook| !look.busy),
        ("busy", &|look: &ClockLook| look.busy),
    ] {
        let of: Vec<&ClockLook> = looks.iter().filter(|look| chosen(look)).collect();
        let stated: Vec<i64> = of
            .iter()
            .filter_map(|look| look.offset)
            .map(|offset| absolute_microseconds(offset.into()))
            .collect();
        let uncertain: Vec<i64> = of
            .iter()
            .filter_map(|look| look.uncertainty)
            .map(|uncertainty| absolute_microseconds(uncertainty.into()))
            .collect();
        let (against, within): (Vec<i64>, Vec<i64>) = of
            .iter()
            .map(|look| {
                let (off, within) = look.against_the_world();
                (absolute_microseconds(off), absolute_microseconds(within))
            })
            .unzip();
        eprintln!(
            "record {part} |offset| stated {}; uncertainty {}; |clock - world| {}, within {}; \
             synchronised {} of {}",
            percentiles_in_microseconds(&stated),
            percentiles_in_microseconds(&uncertain),
            percentiles_in_microseconds(&against),
            percentiles_in_microseconds(&within),
            of.iter().filter(|look| look.synchronised()).count(),
            of.len()
        );
    }
    // The world's two readings around a look, the second earlier than the
    // first: how often, and by how much at most -- the error QEMU's account
    // carries of itself.
    let back: Vec<i64> = looks
        .iter()
        .filter(|look| look.world.1 < look.world.0)
        .map(|look| absolute_microseconds(look.world.0 - look.world.1))
        .collect();
    eprintln!(
        "record the world's second reading before its first at {} of {} looks, by {}",
        back.len(),
        looks.len(),
        percentiles_in_microseconds(&back)
    );
    let signed: Vec<i128> = looks
        .iter()
        .map(|look| look.against_the_world().0)
        .collect();
    eprintln!(
        "record the clock behind the world's at {} of {} looks; clock - world on the mean {} us",
        signed.iter().filter(|off| **off < 0).count(),
        signed.len(),
        signed.iter().sum::<i128>() / i128::try_from(signed.len().max(1)).unwrap_or(1) / 1000
    );
    let dispersion: Vec<i64> = looks
        .iter()
        .filter_map(|look| look.root_dispersion)
        .map(|dispersion| absolute_microseconds(dispersion.into()))
        .collect();
    eprintln!(
        "record root dispersion {}",
        percentiles_in_microseconds(&dispersion)
    );
    let mut agreeing = std::collections::BTreeMap::<(usize, usize, u32), usize>::new();
    for look in looks {
        *agreeing
            .entry((look.sources.1, look.sources.0, look.quorum))
            .or_default() += 1;
    }
    for ((agree, of, quorum), count) in agreeing {
        eprintln!("record {agree} of {of} sources agreeing, quorum {quorum}: {count} looks");
    }
    memory_recorded(looks);
}

/// The record's first lines ([`the_record`]): how many looks over how much
/// of the machine's and the host's time, and how long the first setting
/// took from the first keys agreed before the step -- "not read" where the
/// journal stamped them only after it, a time the stamps cannot give --
/// and from the service's start.
fn the_record_s_span(looked: &Looked, (keys_at, started_at, stepped_at): (Option<u64>, u64, u64)) {
    let looks = &looked.looks;
    let (first, last) = (
        looks.first().expect("a look"),
        looks.last().expect("a look"),
    );
    #[expect(
        clippy::cast_precision_loss,
        reason = "hundredths of a second over hours, far within a float's 52 bits"
    )]
    let minutes = |hundredths: u64| hundredths as f64 / 6000.0;
    let (since_keys, to_the_setting) = keys_at.map_or_else(
        || ("not read".to_owned(), "not read".to_owned()),
        |keys_at| {
            (
                format!("{:.1} min", minutes(last.uptime - keys_at / 10_000)),
                format!("{} ms", (stepped_at - keys_at) / 1000),
            )
        },
    );
    eprintln!(
        "record looks {} over {:.1} min of the machine's ({since_keys} after the first keys \
         agreed) and {:.1} min of the host's",
        looks.len(),
        minutes(last.uptime - first.uptime),
        looked.host.as_secs_f64() / 60.0
    );
    eprintln!(
        "record first setting: {to_the_setting} after the first keys agreed, {} ms after the \
         time service started",
        (stepped_at - started_at) / 1000
    );
}

/// The record of each unit's memory over `looks` (measurement 0401), each
/// line `record <unit>: ...`: its main processes, and the fewest, the median
/// and the most of what each reading said.
fn memory_recorded(looks: &[ClockLook]) {
    for (at, unit) in TIME_UNITS.iter().enumerate() {
        let read: Vec<&TimeUnit> = looks.iter().map(|look| &look.units[at]).collect();
        let processes: std::collections::BTreeSet<u32> = read
            .iter()
            .map(|unit| unit.pid)
            .filter(|pid| *pid != 0)
            .collect();
        let held: std::collections::BTreeSet<u32> =
            read.iter().map(|unit| unit.processes).collect();
        let figures = |of: &dyn Fn(&TimeUnit) -> Option<u64>| -> String {
            let values: Vec<i64> = read
                .iter()
                .filter_map(|unit| of(unit))
                .map(|value| i64::try_from(value).unwrap_or(i64::MAX))
                .collect();
            let Ok(sample) = Sample::of_integers(&values) else {
                return "-".to_owned();
            };
            format!(
                "{} / {} / {}",
                sample.least_rounded(),
                sample.lower_quantile_rounded(Level::MEDIAN),
                sample.most_rounded()
            )
        };
        eprintln!(
            "record {unit}: main processes {processes:?} at {} of {} looks, the unit holding \
             {held:?} processes; VmRSS kB fewest / p50 / most {}; VmHWM kB {}; RssAnon kB {}; \
             RssFile kB {}; Pss kB {}; MemoryCurrent B {}; MemoryPeak B {}",
            read.iter().filter(|unit| unit.pid != 0).count(),
            read.len(),
            figures(&|unit| unit.resident.0),
            figures(&|unit| unit.resident.1),
            figures(&|unit| unit.split.0),
            figures(&|unit| unit.split.1),
            figures(&|unit| unit.split.2),
            figures(&|unit| unit.memory.0),
            figures(&|unit| unit.memory.1)
        );
    }
}

/// The time service's units whose journal the measurement keeps beside
/// [`UNITS`]: the server's and both sockets.
const SERVED_UNITS: &str = "--unit=atomos-time-serve.service --unit=atomos-time-serve.socket \
                            --unit=atomos-time.socket";

/// The words `journalctl` reads the time service's debug lines by, a JSON
/// record a line: the diagnostic record the router's image raises its
/// detail into (decision 0352, [`OBSERVED`]'s `diagnostics`), with every
/// answer as it was measured and every frequency correction the steering
/// made, each with its moment -- what the steering's fixtures are made of
/// (atomos-ntp's `tests/fixtures/steering/make-fixtures.py`, roadmap
/// M5.239).
const RECORD: &str = "journalctl --boot --no-pager --namespace=atomos-record --output=json \
                      --output-fields=MESSAGE,ATOMOS_TIME_SERVER,ATOMOS_TIME_RECORDED_OFFSET_NS,\
                      ATOMOS_TIME_RECORDED_ROUND_TRIP_NS,ATOMOS_TIME_RECORDED_AT_NS,\
                      ATOMOS_TIME_FREQUENCY";

/// The machine's monotonic time, in microseconds, of the first line of
/// `journal` that holds `said`.
fn first_said(journal: &str, said: &str) -> u64 {
    journal
        .lines()
        .filter(|line| line.contains(said))
        .find_map(monotonic_microseconds)
        .unwrap_or_else(|| panic!("{said:?} was never said:\n{journal}"))
}

#[test]
#[ignore = "a measurement: run it with --ignored when atomos-time's memory or its offset on the virtual clock is in question (measurement 0401)"]
fn the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures() {
    // Measurement 0401 (roadmap M5.198): atomos-time on the router of the
    // long run, on QEMU's virtual clock -- its processor emulated, one, its
    // clock leaping whenever it idles -- its time from the world's six time
    // servers over NTS, which the prober serves the machine's own time from
    // (decision 0132), no hypervisor's clock (none is read on an emulated
    // processor). The load and the looks of measurement 0120, whose chrony
    // stood in for this router: 100 s idle and 20 s of one processor busy,
    // over and over; a look every 15 s of the machine's own, at least 280
    // and over at least 71 of its minutes after the first keys agreed.
    // chrony's figures are cited from 0038, 0065 and 0120, never run again
    // (D-20261222-1959). Oracles: the time service's own status and its
    // waiter's word, the machine's clock read against the world's at the
    // same moment, the units' journal, each process's resident memory and
    // each unit's as systemd counts it.
    let workspace = workspace();
    let at = workspace.directory("router");
    let world_at = workspace.directory("world");
    let (router, (vault, own)) = observed_and_its_world_built(&at, &world_at);
    // Where the router's hypervisor is asked, as it is started: whose
    // hypervisor the world's clock is read from.
    let kept = described(&at);
    let prober = the_world_keeping(&world_at, &router, &kept);
    let (machine, port) = with_ssh_forwarded(|admin| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &observed(&at, &world_at, (&vault, &own), admin),
        )
    });
    // Two starts: the one the stand-in for atomos Setup seals in, and the
    // one after, whose testd sums up.
    let said = machine
        .until(
            &["TESTD summary"],
            Timeout::Boot.duration() * machine::Accelerator::Emulated.slower() * 2,
        )
        .plain();
    assert!(
        said.contains("TESTD summary"),
        "the router did not answer for itself on the virtual clock:\n{}",
        tail(&said)
    );
    eprintln!(
        "the claims about the clock:\n{}\nthe time service's lines on the console:\n{}",
        reported(&said)
            .into_iter()
            .filter(|line| line.contains(" time:"))
            .collect::<Vec<_>>()
            .join("\n"),
        the_time_service_s(&said)
    );
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    // The kernel's clock source, which keeps the raw clock each look reads.
    eprintln!(
        "the router's clock source:\n{}",
        as_root(
            port,
            &root,
            "journalctl --boot --dmesg --no-pager --grep='clocksource|tsc'; \
             cat /sys/devices/system/clocksource/clocksource0/current_clocksource"
        )
    );
    let units =
        format!("journalctl --boot --no-pager --output=short-monotonic {UNITS} {SERVED_UNITS}");
    let journal = as_root(port, &root, &units);
    eprintln!("the time service's journal before the looks:\n{journal}");
    let (_, stepped_at) = stepped_once(
        &entries_read_by_root(port, &root, "--boot", &CLOCK_STEPPED),
        &journal,
    );
    // The first answer is the start the brief names, and the service says
    // no word of an answer: its first comes after its first keys agreed
    // and before its step, the two moments it says around it. So the time
    // to the first setting is counted from those keys, the most it can be,
    // and the 71 minutes are watched from the step, the least they can be.
    // Keys the journal stamped only after the step are not read as before
    // it ([`keys_agreed_before`]), and the record says so.
    let keys_at = keys_agreed_before(&journal, stepped_at).first().copied();
    let started_at = first_said(&journal, "Starting atomos-time.service");
    let mut world = WorldClock::of(
        Directory::open(&kept.directory).expect("the router's directory"),
        kept.monitor.clone(),
    );
    let looked = the_looks((port, &root), &mut world, stepped_at, Timeout::Acceptance);
    // The record first: every figure is in hand, and a later refusal of
    // the journal's read costs no figure.
    the_record(&looked, (keys_at, started_at, stepped_at));
    let journal = as_root(port, &root, &units);
    eprintln!("the time service's journal after the looks:\n{journal}");
    eprintln!(
        "the time service's diagnostic record after the looks:\n{}",
        as_root(port, &root, &format!("{RECORD} {UNITS}"))
    );
    // What makes the record one: enough looks over enough of the machine's
    // time, each with the synchronising process running and a clock read,
    // the clock stepped once in all of it, and kept synchronised at the end.
    let looks = &looked.looks;
    assert!(looks.len() >= LOOKS_AT_LEAST, "{} looks", looks.len());
    assert!(
        looks
            .iter()
            .all(|look| look.clock > 0 && look.units[0].pid != 0 && !look.standing.is_empty()),
        "a look read no clock, no status or no synchronising process"
    );
    stepped_once(
        &entries_read_by_root(port, &root, "--boot", &CLOCK_STEPPED),
        &journal,
    );
    assert!(
        looks.last().is_some_and(ClockLook::synchronised),
        "the clock was not synchronised at the last look"
    );
    drop(machine);
    drop(prober);
}
