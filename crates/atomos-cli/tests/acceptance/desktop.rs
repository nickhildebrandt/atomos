// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as its person finds it (roadmap M12.1): started under
//! Secure Boot straight into the person's session, the compositor serving
//! on the machine's screen -- how long after the kernel's start said, and
//! measured apart on a quiet machine (measurement 0208) -- and every app of
//! the kit drawing its window there, each held, alone on the screen, to a
//! reference picture of the screen.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_palette::{ACCENT, BACKDROP, BACKGROUND};
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::wire;
use atomos_wayland::{clients, quota};

use super::alarms::CALL;
use super::booted::tail;
use super::building::{
    built_with_its_desktop, enrolled_firmware, its_raw_disk, signing_keys, started_from,
};
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in};
use super::vm::{changed_in_its_project, looked_up_by_nobody};
use crate::common::fixtures::edited;

/// How far a channel of a pixel may be from the reference's and the pixel
/// still be the same: Mesa's software rasteriser rounds its antialiasing by
/// the processor's vector unit, which differs between the VMs the test runs
/// on; nothing a person sees differs by this much.
pub(crate) const SLACK: u8 = 8;

/// The machine: the bounded fixture -- `ada` a person with a key the test
/// makes, logged in to over SSH -- with a desktop session for her, and
/// `socat`, which joins a hostile client the test speaks to the session's
/// compositor ([`hostile_clients_end_alone`]), built and started in `at`.
/// Answers the machine, booted, the port its SSH is forwarded to, and the
/// key.
pub(crate) fn a_desktop_machine(at: &Path) -> (Machine, u16, PathBuf) {
    let key = a_desktop_built(at);
    let (machine, port) = a_desktop_started(at, at);
    (machine, port, key)
}

/// The machine of [`a_desktop_machine`] built in `at` and not started: its
/// disk there, the one every start of it begins from, its first boot to
/// come. Answers the key `ada` is logged in with.
pub(crate) fn a_desktop_built(at: &Path) -> PathBuf {
    let key = at.join("key");
    let made = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "desktop@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\ndesktop:\n  users: [ada]\npackages: [socat]\n",
            edited(&fixture, EXAMPLE_KEY, public.trim())
        )
    });
    looked_up_by_nobody(at);
    signing_keys(&at.join("keys"));
    built_with_its_desktop(at, &configuration.display().to_string());
    its_raw_disk(at);
    key
}

/// The machine built in `at` ([`a_desktop_built`]) started from the disk in
/// `workspace` -- `at` itself, or another directory given a copy of the
/// disk not yet started from -- with its TPM and its sockets there too: a
/// workspace is one machine, started the first time where its TPM is not
/// yet there, and again where it is, its disk and TPM as the start before
/// left them and its firmware's variables made anew, as at every start of
/// a test's machine. Answers the machine, booted, and the port its SSH is
/// forwarded to.
pub(crate) fn a_desktop_started(at: &Path, workspace: &Path) -> (Machine, u16) {
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), workspace),
            workspace,
            &machine::Machine {
                disks: vec![booted_from(&started_from(workspace))],
                ports: vec![asked(workspace)],
                ..its_hardware(workspace, network)
            },
        )
    })
}

/// The machine's hardware, with no disk yet, its one card plugged into
/// `network`: memory and processors for the software rasteriser, a screen
/// for the compositor to serve on, a sound card for the person's sound
/// server to find, and the card in the slot the bounded fixture binds its
/// `lan` to (`pci-0000:00:10.0`) -- the same for every boot of it, the one
/// broken again too, so that what it claims of its screen, its sound and
/// its network is there.
pub(crate) fn its_hardware(at: &Path, network: machine::Network) -> machine::Machine {
    machine::Machine {
        memory: machine::mebibytes(3072),
        processors: std::num::NonZeroU32::new(2).expect("two"),
        cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
        display: machine::Display::for_screen(true),
        sound: machine::Sound::Hda,
        ..described(at)
    }
}

/// How long the screen stays the same once it is still: four seconds, past
/// the end of what an app animates as its window appears and past the focus
/// outline a key press makes GTK show, which it hides three seconds after
/// the last key (`gtk_window_set_focus_visible`; measured, the Clocks'
/// "Add Alarm..." outlined from 0.6 to 3.8 seconds after `Alt+2`).
const STILL_FOR: Duration = Duration::from_secs(4);

/// How often the screen is looked at while it settles, from the start of
/// one picture to the next's -- or as often as QEMU's `screendump` allows,
/// where one takes longer (60 ms idle): a state that lasts longer than that
/// is seen. A picture a second missed one: GTK's caret blinks with a period
/// of 1.2 seconds, and on a loaded machine a second's pause and a
/// `screendump` came to that period, so that four pictures in a row fell on
/// its hidden phase and the Calculator was held to its reference without
/// its caret (50 pixels, its 2 by 25; the Text Editor's 1 by 17). A picture
/// each 200 ms sees the caret's shorter phase, 0.4 seconds, twice.
const LOOKED_AT_EVERY: Duration = Duration::from_millis(200);

/// The screen once it is still: every picture taken for [`STILL_FOR`], one
/// each [`LOOKED_AT_EVERY`], the same.
pub(crate) fn settled(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let mut still: Option<(Picture, Instant)> = None;
    loop {
        let looked = Instant::now();
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        let taken = Instant::now();
        match &still {
            Some((before, since)) if before.differing(&now, 0) == Some(0) => {
                if taken.duration_since(*since) >= STILL_FOR {
                    return now;
                }
            }
            _ => still = Some((now, taken)),
        }
        assert!(
            taken < deadline,
            "{what}: the screen did not settle\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(LOOKED_AT_EVERY.saturating_sub(looked.elapsed()));
    }
}

/// The part of a picture that shows a measure of the machine, which no
/// reference holds: its left, top, right and bottom edge, in the screen's
/// pixels, painted black in the picture and in its reference alike. The
/// System Monitor's file systems show their sizes, what is free and what is
/// used, with its bar, and these follow what the image holds -- the EFI
/// partition's use changes with every kernel -- so its columns Total,
/// Available and Used are left out, and the rest of the window is held.
const MEASURED: &[(&str, [usize; 4])] = &[("atomos-system-monitor", [750, 114, 1040, 160])];

/// What the compositor says once it serves, on the machine's screen.
pub(crate) const SERVING: &str = "serving wayland-1 on Virtual-1, 1280x800";

/// What the compositor says of DMA-BUF buffers before it serves.
const DMABUF_SERVED: &str = "DMA-BUF buffers are";

/// The compositor's line of DMA-BUF buffers, as the console shows it: what
/// it serves clients' buffers of, and on which device.
pub(crate) fn dmabuf_line(said: &str) -> String {
    let line = said
        .lines()
        .find_map(|line| line.split_once(DMABUF_SERVED))
        .map_or_else(
            || {
                panic!(
                    "the compositor said nothing of DMA-BUF buffers\n{}",
                    tail(said)
                )
            },
            |(_, rest)| format!("{DMABUF_SERVED}{rest}"),
        );
    println!("the compositor said: {line}");
    line
}

/// What the compositor says at the first frame shown on the machine's
/// screen where it reads the fences of the frames' buffers (roadmap
/// M22.241): the time a frame's drawing ended, which its frame clock counts.
const TIMED_BY_FENCES: &str = "the frames of Virtual-1 are timed by the fences of their buffers";

/// Holds that the compositor said its frames on the machine's screen are
/// timed by the fences of their buffers, as the console `said` shows: each
/// frame's buffer handed over its writers' fences at its commit, and its
/// flip read when they signalled -- on bochs-drm, whose buffers the
/// processor draws, the kernel's stub fence, signalled before the commit.
pub(crate) fn timed_by_fences(said: &str) {
    let line = said
        .lines()
        .find(|line| line.contains(TIMED_BY_FENCES))
        .unwrap_or_else(|| {
            panic!(
                "the compositor did not say its frames are timed by their buffers' fences\n{}",
                tail(said)
            )
        });
    println!("{line}");
}

/// Waits until the compositor says it serves on the machine's screen, and
/// answers when it said so, by the kernel's clock: the time from the
/// kernel's start to the desktop's, as the journal stamps the line on the
/// console. That time is what a person waits, measured on a quiet machine
/// reserved for it (measurement 0208), never held to a bound on a machine
/// the test shares (CONTRIBUTING.md §5d rule 45): the wait ends only a boot
/// that hangs, at its liveness bound, `Timeout::Boot`, saying the guest's
/// whole journal as its console carried it.
pub(crate) fn served(machine: &Machine) -> Duration {
    atomos_testkit::timed::reached(|| machine.said(), SERVING, Timeout::Boot).unwrap_or_else(
        |unreached| {
            panic!(
                "the compositor never served on the screen: {}",
                atomos_error::said(&*unreached)
            )
        },
    )
}

/// What a measurement's `times` say, each by the nearest rank: how many,
/// the least, the median and the 90th percentile -- each with its
/// distribution-free interval at 95 % confidence, a side the sample is too
/// small for said as `-` (`atomos_frametrace::statistics`, the order
/// statistics every measure of the desktop is said in) -- and the most.
pub(crate) fn spread(times: &[Duration]) -> String {
    use atomos_frametrace::statistics::{interval, quantile};
    let micros: Vec<i64> = times
        .iter()
        .map(|took| i64::try_from(took.as_micros()).expect("a boot's time in microseconds"))
        .collect();
    let seconds = |value: Option<i64>| {
        value
            .and_then(|micros| u64::try_from(micros).ok())
            .map_or_else(
                || "-".to_owned(),
                |micros| format!("{:.2} s", Duration::from_micros(micros).as_secs_f64()),
            )
    };
    let estimated = |per_mille| {
        interval(&micros, per_mille, 950).map_or_else(
            || "-".to_owned(),
            |estimate| {
                format!(
                    "{} (95 % between {} and {})",
                    seconds(Some(estimate.point)),
                    seconds(estimate.lower),
                    seconds(estimate.upper)
                )
            },
        )
    };
    format!(
        "{} boots: least {}, median {}, 90th percentile {}, most {}",
        times.len(),
        seconds(quantile(&micros, 0)),
        estimated(500),
        estimated(900),
        seconds(quantile(&micros, 1000))
    )
}

/// Waits, once the compositor serves -- `served`, by the kernel's clock
/// ([`served`]) -- until the first app's window is on the screen, and
/// answers how long after power-on, `powered_on`, that was: the
/// compositor's background shown -- so the compositor draws, and the
/// firmware's and the kernel's consoles are gone -- and something other
/// than it over a twentieth of the screen at least, an app's window, as the
/// session starts every app of the kit once the compositor serves. Read
/// from the screen every quarter of a second, and only from then, so that
/// no picture taken slows the start the time it served by measures; as the
/// kiosk's program's first frame is read from its journal line. The
/// comparison of the two images' power-on times in the kiosk module's page.
///
/// The wait is a liveness bound, a boot's category of patience (§5d rule
/// 35) and never a bound on how long the boot took, which is measured
/// apart (rule 45): the kernel's time at the compositor's line and the
/// host's since, past which a boot that hangs fails with its slowest
/// stretch and the load it met.
pub(crate) fn first_app_frame(
    machine: &Machine,
    powered_on: Instant,
    served: Duration,
) -> Duration {
    let since = Instant::now();
    loop {
        let picture = machine
            .screen()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let background = picture.share_of(BACKGROUND, 2);
        if (0.05..0.95).contains(&background) {
            return powered_on.elapsed();
        }
        let waited = served.saturating_add(since.elapsed());
        let patience = Timeout::Boot.duration();
        if waited >= patience {
            let stretch = atomos_testkit::timed::slowest(&plain(&machine.said()), waited)
                .map_or_else(
                    || "no two lines of its console stamped by then".to_owned(),
                    |stretch| stretch.to_string(),
                );
            panic!(
                "no app's window was shown {waited:?} after the kernel started, past a \
                 boot's patience of {patience:?}, the screen mostly {:?}\n\
                 its slowest stretch by then: {stretch}\n\
                 the load it met: {}",
                picture.commonest(),
                atomos_testkit::contention::Contention::now()
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Runs `script` as `ada`, in a login of hers, and fails saying `what`
/// where it fails.
pub(crate) fn as_ada(port: u16, key: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in(port, key, script);
    assert!(ran, "{what}: {said}");
    said
}

/// A client of the compositor in `ada`'s session, spoken to from the test:
/// `socat` joins the standard input and output of a login of hers, carried
/// by SSH, to the session's Wayland socket -- by its path in the session
/// unit's runtime directory, as the apps connect to it -- so that the
/// requests the test writes are a client's of the machine's compositor, as
/// hostile as the test makes them, and the events the compositor sends it
/// come back.
struct Hostile {
    /// The client's process on the machine, `socat`'s, as the
    /// compositor names it.
    pid: u32,
    /// The login, ended with the client.
    login: std::process::Child,
    /// The client's requests, written into the login.
    requests: std::process::ChildStdin,
    /// What the compositor sends the client, as it comes.
    heard: std::sync::mpsc::Receiver<Vec<u8>>,
    /// Everything it sent so far.
    sent: Vec<u8>,
}

impl Hostile {
    /// A client connected, its registry asked for as id 2, and the
    /// compositor's `wl_compositor` bound as id 3 once the registry
    /// announced it. What `socat` and SSH say goes to `said`, the login's
    /// process first, which `socat` becomes.
    fn connected(port: u16, key: &Path, said: &Path) -> Self {
        let mut login = atomos_testkit::run::command("ssh")
            .arg("-i")
            .arg(key)
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-p",
                &port.to_string(),
                "ada@127.0.0.1",
                &format!(
                    "echo \"process $$\" >&2; exec socat - UNIX-CONNECT:{}",
                    atomos_modules::desktop::SOCKET
                ),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::fs::File::create(said).expect("a file for what it says"))
            .spawn()
            .expect("ssh runs; the effect stage checks that it is installed");
        let requests = login.stdin.take().expect("its input");
        let mut events = login.stdout.take().expect("its output");
        let (send, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            while let Ok(read @ 1..) = events.read(&mut buffer) {
                if send
                    .send(buffer.get(..read).unwrap_or_default().to_vec())
                    .is_err()
                {
                    return;
                }
            }
        });
        let mut client = Self {
            pid: 0,
            login,
            requests,
            heard,
            sent: Vec::new(),
        };
        client.write(&[wire::get_registry(2), wire::sync(3)].concat());
        let heard = client.until("the registry's globals", |events| {
            events
                .iter()
                .any(|event| (event.object, event.opcode) == (wire::DISPLAY, 1))
        });
        let (name, _, _) = wire::globals(&heard, 2)
            .into_iter()
            .find(|(_, interface, _)| interface == "wl_compositor")
            .unwrap_or_else(|| {
                panic!(
                    "no compositor announced: heard {heard:?}; the login said: {}",
                    std::fs::read_to_string(said).unwrap_or_default()
                )
            });
        client.write(&wire::bind(2, name, "wl_compositor", 4, 3));
        // Said before `socat` started, which answered the registry since.
        let login = std::fs::read_to_string(said).unwrap_or_default();
        client.pid = login
            .lines()
            .find_map(|line| line.strip_prefix("process "))
            .and_then(|pid| pid.trim().parse().ok())
            .unwrap_or_else(|| panic!("the login said no process: {login}"));
        client
    }

    /// Writes `requests`; fails where the client is gone.
    fn write(&mut self, requests: &[u8]) {
        self.requests
            .write_all(requests)
            .expect("the client's requests written");
    }

    /// Every event the compositor sent the client, once `done` judges them
    /// whole or the connection ended; fails naming `what` where neither
    /// comes.
    fn until(&mut self, what: &str, done: impl Fn(&[wire::Event]) -> bool) -> Vec<wire::Event> {
        let deadline = Instant::now() + Timeout::Boot.duration();
        loop {
            let ended = loop {
                match self.heard.try_recv() {
                    Ok(bytes) => self.sent.extend(bytes),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break false,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break true,
                }
            };
            let events = wire::events(&self.sent);
            if ended || done(&events) {
                return events;
            }
            assert!(Instant::now() < deadline, "{what}: no answer: {events:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Asks for a `wl_display.sync` on the new object `callback` and waits
    /// for its answer: `None`, or the `wl_display.error` the client was told
    /// first.
    fn answered(&mut self, callback: u32) -> Option<(u32, String)> {
        // Written in vain once the client was ended; the error is still read.
        let _asked = self.requests.write_all(&wire::sync(callback));
        let events = self.until(&format!("the callback {callback}"), |events| {
            wire::error(events).is_some()
                || events
                    .iter()
                    .any(|event| (event.object, event.opcode) == (callback, 0))
        });
        wire::error(&events)
    }

    /// Ends the login, and with it the client.
    fn hang_up(mut self) {
        drop(self.requests);
        let _killed = self.login.kill();
        let _ = self.login.wait();
    }
}

/// Hostile clients of the compositor on the machine, each ended alone
/// (roadmap M22.8): the program says first it was built to unwind -- the
/// `release-compositor` profile the release builds it with -- and what of
/// the processor time its clients are charged; a client that floods it
/// with requests, then one that holds more objects than it keeps for one,
/// are disconnected, each line naming the client's process and the bound
/// it passed, and those two are the only clients ended -- the second,
/// which made the compositor allocate while the session's memory was at
/// its bound, by its objects and not by the processor time the machine
/// took; the compositor serving when they came serves on, the screen
/// still showing the session's apps, kept as `survived.ppm` in `at`.
pub(crate) fn hostile_clients_end_alone(machine: &Machine, port: u16, key: &Path, at: &Path) {
    until_logged_in(machine, port, key);
    let console = plain(&machine.said());
    let served = console
        .lines()
        .filter(|line| line.contains(SERVING))
        .count();
    assert!(
        console
            .contains("a failure in one client's request ends that client alone: built to unwind"),
        "the compositor was not built to unwind\n{}",
        tail(&console)
    );
    // What a client's processor budget leaves out, and where from: the
    // session's control group's stalls; not the processors' times, which
    // the hardening baseline's `ProcSubset=pid` keeps from the compositor.
    let charged = console
        .lines()
        .find_map(|line| {
            line.split_once("a client is charged only ")
                .map(|(_, said)| said)
        })
        .unwrap_or_else(|| {
            panic!(
                "the compositor said not what it charges\n{}",
                tail(&console)
            )
        });
    let measured = charged
        .strip_prefix(
            "the processor time its requests used: the hypervisor's time left out, the \
             processors' steal not measured here; memory stalls left out as far as the thread \
             spent them in the kernel, the control group's stalls from \
             /sys/fs/cgroup/user.slice/",
        )
        .and_then(|group| group.strip_suffix("/memory.pressure"));
    assert!(measured.is_some(), "the compositor charges {charged}");
    let flood = a_flood_is_ended(machine, port, key, at);
    let objects = a_client_past_its_objects_is_ended(machine, port, key, at);
    let console = plain(&machine.said());
    assert_eq!(
        ended(&console),
        [
            (Some(flood), Bound::Processor),
            (Some(objects), Bound::Objects)
        ],
        "the clients ended are not the hostile ones alone\n{}",
        tail(&console)
    );
    // The compositor serving when they came serves on: it never said so
    // again, and the session's apps are still on the screen.
    let console = plain(&machine.said());
    assert_eq!(
        console
            .lines()
            .filter(|line| line.contains(SERVING))
            .count(),
        served,
        "the compositor started again\n{}",
        tail(&console)
    );
    let survived = settled(machine, "the session after the hostile clients");
    let picture = at.join("survived.ppm");
    std::fs::write(&picture, survived.ppm()).expect("the picture kept");
    println!(
        "the session after the hostile clients: {}",
        picture.display()
    );
    assert!(
        survived.share_of(BACKGROUND, 2) < 0.95,
        "the session's apps are gone from the screen: mostly {:?}, kept at {}",
        survived.commonest(),
        picture.display()
    );
}

/// The bound a client was ended for, as the compositor's line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bound {
    /// The processor time of one dispatch, or of its dispatches within the
    /// window.
    Processor,
    /// The objects one client may hold.
    Objects,
    /// Another: a failure in serving it.
    Other,
}

/// The clients the compositor ended, as the console says them: each
/// one's process, where the compositor knew it, and the bound it passed,
/// in order.
fn ended(console: &str) -> Vec<(Option<u32>, Bound)> {
    console
        .lines()
        .filter_map(|line| {
            let (who, why) = line.split_once(" was disconnected: ")?;
            let pid = match who.rsplit_once("the client of process ") {
                Some((_, pid)) => Some(pid.parse().ok()?),
                None if who.ends_with("a client") => None,
                None => return None,
            };
            let bound = if why.starts_with("one dispatch of its requests kept the compositor for ")
                || why.starts_with("its dispatches kept the compositor for ")
            {
                Bound::Processor
            } else if why.starts_with("it held ") {
                Bound::Objects
            } else {
                Bound::Other
            };
            Some((pid, bound))
        })
        .collect()
}

/// A client that floods the compositor is disconnected, said on the
/// console with its process: a surface, and a region of a thousand
/// rectangles set as its opaque region without end -- each request makes
/// the compositor copy the region, which costs it far more than writing the
/// request costs the client, so that its socket never runs empty. Its
/// process.
fn a_flood_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) -> u32 {
    let Hostile {
        pid,
        mut login,
        mut requests,
        ..
    } = Hostile::connected(port, key, &at.join("flood.said"));
    let mut made = wire::message(3, 0, &[4]);
    made.extend(wire::message(3, 1, &[5]));
    for rectangle in 0..1000 {
        made.extend(wire::message(5, 1, &[rectangle * 2, 0, 1, 1]));
    }
    let opaque = wire::message(4, 4, &[5]).repeat(256);
    let writer = std::thread::spawn(move || {
        if let Err(error) = requests.write_all(&made) {
            return error.kind();
        }
        loop {
            if let Err(error) = requests.write_all(&opaque) {
                return error.kind();
            }
        }
    });
    let deadline = Instant::now() + Timeout::Boot.duration();
    while !writer.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the flooding client was never disconnected\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        writer.join().expect("the writer"),
        std::io::ErrorKind::BrokenPipe
    );
    let _killed = login.kill();
    let _ = login.wait();
    said_on_the_console(
        machine,
        &format!("the client of process {pid} was disconnected: "),
    );
    pid
}

/// A client past the objects the compositor keeps for one is told
/// `wl_display.no_memory` and disconnected, said on the console:
/// `wl_display`, the registry, the compositor, a surface and the regions,
/// the bound filled a recount's worth at a time, each answered and a
/// quarter of the window apart, so that no dispatch comes near the
/// deadline and the client is not taken for one that hogs the compositor;
/// then one region more. Its process.
fn a_client_past_its_objects_is_ended(machine: &Machine, port: u16, key: &Path, at: &Path) -> u32 {
    let mut client = Hostile::connected(port, key, &at.join("objects.said"));
    let pid = client.pid;
    client.write(&wire::message(3, 0, &[4]));
    let regions = u32::try_from(quota::OBJECTS - 4).expect("ids");
    let ids: Vec<u32> = (5..5 + regions).collect();
    for chunk in ids.chunks(clients::RECOUNT) {
        let made: Vec<u8> = chunk
            .iter()
            .flat_map(|id| wire::message(3, 1, &[*id]))
            .collect();
        client.write(&made);
        let callback = chunk.last().expect("a region") + 1;
        assert_eq!(client.answered(callback), None);
        std::thread::sleep(quota::DISPATCH_WINDOW / 4);
    }
    // Messages enough that the client is counted again, each of which
    // makes nothing: `wl_surface.set_buffer_scale`.
    let counted = wire::message(4, 8, &[1]).repeat(clients::RECOUNT);
    client.write(&counted);
    assert_eq!(client.answered(5 + regions), None);
    let mut past = wire::message(3, 1, &[5 + regions]);
    past.extend(&counted);
    client.write(&past);
    assert_eq!(
        client.answered(6 + regions),
        Some((
            2,
            "the client holds more objects than the compositor keeps for one".to_owned()
        ))
    );
    client.hang_up();
    said_on_the_console(
        machine,
        &format!(
            "the client of process {pid} was disconnected: it held {} objects, past the {} a \
             client may",
            quota::OBJECTS + 1,
            quota::OBJECTS
        ),
    );
    pid
}

/// Waits until the console has a line with `what` in it.
fn said_on_the_console(machine: &Machine, what: &str) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let console = plain(&machine.said());
        if let Some(line) = console.lines().find(|line| line.contains(what)) {
            println!("{line}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the console never said {what:?}\n{}",
            tail(&console)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A value of a person's setting, as dconf keeps it.
#[derive(Debug, Clone, Copy)]
enum Setting {
    /// A boolean, `b`.
    Boolean(bool),
    /// A string, `s` -- an enumeration's too, by its nick.
    String(&'static str),
}

impl Setting {
    /// The value as a `GVariant` variant: its own bytes -- a boolean's one,
    /// a string's with its closing zero -- a zero, and its type.
    fn variant(self) -> Vec<u8> {
        let mut bytes = match self {
            Self::Boolean(value) => vec![u8::from(value)],
            Self::String(value) => [value.as_bytes(), &[0]].concat(),
        };
        bytes.push(0);
        bytes.push(match self {
            Self::Boolean(_) => b'b',
            Self::String(_) => b's',
        });
        bytes
    }
}

/// `ada`'s settings every picture of the screen is taken with, each a key
/// by its dconf path and its value: what makes an app draw one picture, the
/// same at any moment, where it would draw another by a timer or by the
/// time of day.
const FOR_THE_PICTURES: [(&str, Setting); 3] = [
    // `org.gnome.desktop.interface`'s `cursor-blink`, off: GTK reads it
    // through GSettings, the schema being on the machine, and draws the
    // caret of a text it has the focus in shown, never hidden -- as every
    // reference has it. Blinking, it is hidden for 0.8 of each 1.2 seconds
    // until ten seconds after the focus (the Calculator's 50 pixels, the
    // Text Editor's 17). Decision 0225 decided the same of its key scenes
    // (M22.102): a blink is a frame nobody asked for.
    (
        "/org/gnome/desktop/interface/cursor-blink",
        Setting::Boolean(false),
    ),
    // The Clocks' page, `panel`, the Alarms page, which the Clocks open on:
    // its empty state is the same at any hour, where the World page shows
    // the time of day. Set, not chosen by a key (`Alt+2`): a key makes GTK
    // show the focus outline of the button the focus is on for about three
    // seconds (856 pixels about "Add Alarm..."), which a picture taken
    // after three still seconds held; set, the page is drawn as it opens.
    ("/de/ts13/atomos/Clocks/panel", Setting::String("alarm")),
    // The System Monitor's page, `current-tab`, its File Systems, which it
    // opens on: the Resources page's graphs and the Processes page's table
    // move every second, so that a screen it is on never stays the same --
    // the session's ten apps after the hostile clients, the System Monitor
    // above them on the Resources page, never settled (2026-12-22, two runs
    // of four). Its sizes are left out of its picture ([`MEASURED`]).
    (
        "/de/ts13/atomos/SystemMonitor/current-tab",
        Setting::String("disks"),
    ),
];

/// Sets `ada`'s [`FOR_THE_PICTURES`]: her own settings, written as a
/// settings app writes them, through dconf's service on her bus, before any
/// app the test starts and any picture it takes. The apps the session
/// started at boot follow each change as GSettings tells them. Waits until
/// she can log in first.
pub(crate) fn her_settings_for_the_pictures(machine: &Machine, port: u16, key: &Path) {
    until_logged_in(machine, port, key);
    for (setting, value) in FOR_THE_PICTURES {
        let change = changeset(setting, value);
        let bytes: Vec<String> = change.iter().map(u8::to_string).collect();
        let tag = as_ada(
            port,
            key,
            &format!(
                "busctl --user call ca.desrt.dconf /ca/desrt/dconf/Writer/user \
                 ca.desrt.dconf.Writer Change ay {} {}",
                change.len(),
                bytes.join(" ")
            ),
            &format!("ada's {setting} could not be set"),
        );
        // The writer answers the change's tag, a string, once it is written.
        assert!(
            tag.starts_with("s \""),
            "dconf's writer answered {setting}'s change other than with its tag: {tag}"
        );
    }
}

/// A change of one key, as dconf's writer takes it
/// (`ca.desrt.dconf.Writer.Change`, `dconf_changeset_serialise`): the
/// `GVariant` `a{smv}` holding `key` and `value`, in the serialisation's
/// normal form (GLib's "`GVariant` Serialisation"). The entry is the key
/// with its closing zero, padding to the variant's alignment of eight, the
/// maybe's one child -- the variant ([`Setting::variant`]) -- with the
/// maybe's closing zero, and the key's end as the entry's one framing
/// offset; the array is the entry and its end, its one framing offset. Each
/// offset is a byte, which holds for an array of up to 255 bytes.
fn changeset(key: &str, value: Setting) -> Vec<u8> {
    let mut entry = key.as_bytes().to_vec();
    entry.push(0);
    let key_end = entry.len();
    entry.resize(entry.len().next_multiple_of(8), 0);
    entry.extend_from_slice(&value.variant());
    entry.push(0);
    let entry_end = entry.len() + 1;
    let offsets = [key_end, entry_end].map(|offset| {
        u8::try_from(offset)
            .ok()
            .filter(|offset| *offset < u8::MAX)
            .unwrap_or_else(|| panic!("{key}'s change is too long for offsets of a byte"))
    });
    entry.extend_from_slice(&offsets);
    entry
}

/// Waits until `ada` can log in over SSH.
fn until_logged_in(machine: &Machine, port: u16, key: &Path) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// Every app of the kit the session started, each running once it came
/// up, `ada` logged in to over SSH first: their units.
pub(crate) fn the_session_s_apps_run(machine: &Machine, port: u16, key: &Path) -> Vec<String> {
    until_logged_in(machine, port, key);
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    // The session started every one: each is running, once it has come
    // up -- a unit still starting says `activating`, and ten apps starting
    // beside the compositor on a busy machine take their time.
    let up_by = Instant::now() + Timeout::Start.duration();
    loop {
        let running = as_ada(
            port,
            key,
            &format!("systemctl --user is-active {}", units.join(" ")),
            "the session's apps are not all running",
        );
        if running.lines().filter(|line| *line == "active").count() == units.len() {
            return units;
        }
        assert!(
            Instant::now() < up_by,
            "the session's apps did not all come up:\n{running}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Every app of the kit stopped, as a claim that needs the screen to
/// itself begins, whatever the claims before it left open: the screen,
/// once still, is the compositor's background alone, and is returned.
pub(crate) fn every_app_stopped(machine: &Machine, port: u16, key: &Path) -> Picture {
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", units.join(" ")),
        "the apps could not be stopped",
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "the screen is not the compositor's background alone: mostly {:?}",
        empty.commonest()
    );
    empty
}

/// Every app of the kit, started alone in the session by `ada`'s service
/// manager, draws its window: the screen, once still, is held to the app's
/// reference picture. The apps the session started are stopped first, so
/// that each is alone on the screen.
pub(crate) fn every_app_draws(machine: &Machine, port: u16, key: &Path) {
    let units = the_session_s_apps_run(machine, port, key);
    every_app_stopped(machine, port, key);
    let references = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/desktop");
    for (app, unit) in atomos_config::schema::desktop::APPS.iter().zip(&units) {
        let started = Instant::now();
        as_ada(
            port,
            key,
            &format!("systemctl --user start {unit}"),
            &format!("{} could not be started", app.program),
        );
        // Drawn: the screen is the background no more, and still.
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, app.program);
            if shown.share_of(BACKGROUND, 2) < 0.95 {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{} drew no window\n{}",
                app.program,
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        let reference = references.join(format!("{}.ppm.gz", app.program));
        let drawn = unmeasured(drawn, app.program);
        let differing = atomos_testkit::screen::held_to(&drawn, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // How long it took to be still, for the record: a caret blinking
        // keeps a window from being still until GTK ends its blink, ten
        // seconds after the focus.
        println!(
            "{}: {differing:?} pixel(s) differ from its reference, still {:?} after its start",
            app.program,
            started.elapsed()
        );
        assert_eq!(
            differing,
            Some(0),
            "{} drew other than {}: look at the screen with ATOMOS_BLESS=1, and keep it \
             where it is meant",
            app.program,
            reference.display()
        );
        as_ada(
            port,
            key,
            &format!("systemctl --user stop {unit}"),
            &format!("{} could not be stopped", app.program),
        );
        let _ = settled(machine, "the app gone");
    }
}

/// An alarm rung while the Clocks are closed opens them, where no
/// notification server runs to show its Stop and Snooze: the stand-in for
/// the notification daemon (M22.12). The alarm, set through the alarm
/// service's interface to ring two minutes on, rings; the bus starts the
/// Clocks for their name by their unit, and their window -- the ringing
/// page -- is on the screen; then the alarm is stopped and taken away.
pub(crate) fn an_alarm_opens_the_clocks(machine: &Machine, port: u16, key: &Path) {
    let clocks = format!("app-{}.service", atomos_config::schema::desktop::CLOCKS);
    let state = |what: &str| {
        as_ada(
            port,
            key,
            &format!("systemctl --user is-active {clocks} || true"),
            what,
        )
        .trim()
        .to_owned()
    };
    assert_eq!(
        state("the Clocks' state"),
        "inactive",
        "the Clocks are not closed"
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "a window is on the screen"
    );
    let id = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    let at = as_ada(port, key, "date -d '+2 min' '+%-H %-M'", "the time read");
    let (hour, minute) = at
        .trim()
        .split_once(' ')
        .unwrap_or_else(|| panic!("an hour and a minute: {at}"));
    as_ada(
        port,
        key,
        &format!(
            "{CALL} SetAlarm 'a{{sv}}' 9 id s {id} name s Tea hour x {hour} minute x {minute} \
             days ax 7 1 2 3 4 5 6 7 state s ready snooze-minutes x 5 ring-minutes x 5 \
             sound s beep-beep"
        ),
        "the alarm could not be set",
    );
    println!("the alarm rings at {hour}:{minute:0>2}");
    let deadline = Instant::now() + Timeout::Boot.duration();
    while state("the Clocks' state") != "active" {
        assert!(
            Instant::now() < deadline,
            "the Clocks were not opened for the ringing alarm:\n{}",
            as_ada(
                port,
                key,
                "journalctl --user -b -q --no-pager -u atomos-clocks-alarms.service || true",
                "the alarm service's journal",
            )
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    let alarms = as_ada(port, key, &format!("{CALL} Get"), "the alarms read");
    assert!(
        alarms.contains("\"ringing\""),
        "opened, and the alarm not ringing: {alarms}"
    );
    let opened = loop {
        let shown = settled(machine, "the Clocks");
        if shown.share_of(BACKGROUND, 2) < 0.95 {
            break shown;
        }
        assert!(
            Instant::now() < deadline,
            "the Clocks drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(1));
    };
    println!(
        "the Clocks opened for the ringing alarm: {:.3} of the screen the background",
        opened.share_of(BACKGROUND, 2)
    );
    as_ada(
        port,
        key,
        &format!(
            "{CALL} StopAlarm s {id} && {CALL} RemoveAlarm s {id} && systemctl --user stop {clocks}"
        ),
        "the alarm could not be stopped",
    );
}

/// A file opened from Files in its app by D-Bus activation (decisions 0238
/// and 0239): with Files and the Text Editor closed, and a loader variable
/// set in `ada`'s service manager's environment, Files is asked by its own
/// name to show a folder that holds a text file alone, and started by the
/// bus; in its window -- its view given the keyboard as the folder loads --
/// the file is selected and opened, `Ctrl+A` and `Ctrl+O`, as a person
/// opens it, each step held to its reference picture. Files calls the Text
/// Editor's `org.freedesktop.Application.Open`; the bus starts the Text
/// Editor by its own unit, as its file of the session bus names it -- the
/// name's owner runs in that unit, without the loader's variable -- within
/// the 25 s a launcher waits, and the Text Editor shows the file: its
/// session names it, and its window is held to its reference picture.
pub(crate) fn a_file_opened_in_files_opens_in_its_app(machine: &Machine, port: u16, key: &Path) {
    const EDITOR: &str = "de.ts13.atomos.TextEditor";
    const FILES: &str = "de.ts13.atomos.Files";
    let editor = format!("app-{EDITOR}.service");
    let files = format!("app-{FILES}.service");
    let uri = "file:///home/ada/Opened/note.txt";
    // Every app stopped, so that the screen shows Files and the Text
    // Editor alone. A library no unit of an app may be made to load: the
    // loader's variables are unset in every app's unit (decision 0239).
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Opened && printf 'Opened from Files\\n' > ~/Opened/note.txt && \
         systemctl --user set-environment LD_PRELOAD=/nonexistent/preloaded.so",
        "the note could not be written",
    );
    let state = as_ada(
        port,
        key,
        &format!("systemctl --user is-active {editor} {files} || true"),
        "the apps' state",
    );
    assert_eq!(
        state.lines().collect::<Vec<_>>(),
        ["inactive", "inactive"],
        "Files and the Text Editor are not closed"
    );
    // Files, asked by its name to show the folder, started by the bus.
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Opened 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    held_to_reference(machine, "files-folder", &[]);
    // The file selected and opened in Files's window, as a person does.
    held_to_reference(machine, "files-selected", &["ctrl", "a"]);
    let asked = Instant::now();
    machine
        .press_together(&["ctrl", "o"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active {editor} || true"),
        "Files started no Text Editor",
        |state| state.trim() == "active",
    );
    let answered = asked.elapsed();
    println!(
        "Files opened the note in the Text Editor in {:.1} s, the bus starting it",
        answered.as_secs_f64()
    );
    // A launcher waits GDBus's default 25 s for the answer (decision 0239).
    assert!(
        answered < Duration::from_secs(25),
        "Files would have given up on the Text Editor"
    );
    ran_in_its_unit(port, key, EDITOR, &editor);
    let session = format!("~/.local/share/{EDITOR}/session.json");
    as_ada_until(
        port,
        key,
        &format!("cat {session} 2>/dev/null || true"),
        "the Text Editor's session does not name the note",
        |kept| kept.contains(uri),
    );
    held_to_reference(machine, "text-editor-opened", &[]);
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LD_PRELOAD && \
             systemctl --user stop {editor} {files}"
        ),
        "the apps could not be stopped",
    );
    let _ = settled(machine, "the apps gone");
}

/// That the name `name` is owned from the app's own unit `unit`, as its
/// file of the session bus has the bus start it, and that the loader's
/// variable the step set in the service manager's environment is not in
/// the app's (decision 0239's baseline).
fn ran_in_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let owner = as_ada(
        port,
        key,
        &format!("busctl --user status {name}"),
        "the owner of the name",
    );
    assert!(
        owner.lines().any(|line| line == format!("UserUnit={unit}")),
        "the name is not owned from its unit:\n{owner}"
    );
    // The manager's environment holds the variable, and the app's, read
    // from its process, does not.
    let environment = as_ada(
        port,
        key,
        &format!(
            "pid=$(systemctl --user show -P MainPID {unit}) && [ \"$pid\" -gt 0 ] && \
             systemctl --user show-environment | grep -c '^LD_PRELOAD=' && \
             {{ tr '\\0' '\\n' < /proc/$pid/environ | grep -c '^LD_PRELOAD=' || true; }}"
        ),
        "the app's environment",
    );
    assert_eq!(
        environment.lines().collect::<Vec<_>>(),
        ["1", "0"],
        "the manager's LD_PRELOAD reached the app"
    );
    told_by_its_unit(port, key, name, unit);
}

/// The app's process is the app `name` where a service tells an app by
/// its unit -- the portal, through `atomos-peer` (decision 0227): the
/// image's unit `unit`, read from the process's control group, has the
/// form `atomos_peer::unit` reads as that app's own (decision 0239).
fn told_by_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let group = as_ada(
        port,
        key,
        &format!("id -u && cat /proc/$(systemctl --user show -P MainPID {unit})/cgroup"),
        "the app's control group",
    );
    let (uid, text) = group
        .split_once('\n')
        .unwrap_or_else(|| panic!("no control group:\n{group}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let placement = atomos_peer::unit::read(text, uid);
    assert!(
        matches!(&placement, Ok(Some(placed)) if placed.app() == Ok(Some(name))),
        "{placement:?} of {text}"
    );
}

/// What `script`, run as `ada` once a second, says once `done` holds of
/// it, within an answer's bound; the test failed as `what`, with the
/// journal's end, where it does not.
fn as_ada_until(
    port: u16,
    key: &Path,
    script: &str,
    what: &str,
    done: impl Fn(&str) -> bool,
) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let said = as_ada(port, key, script, what);
        if done(&said) {
            return said;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {said}\n{}",
            as_ada(
                port,
                key,
                "journalctl --user -b -q --no-pager -n 40 || true",
                "the journal"
            )
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The screen, once still, held to the reference picture `name` of the
/// desktop's goldens; `keys`, where there are any, pressed together first.
/// Taken again, the keys pressed again, until the screen is held, within
/// the start of a program: a window takes the keyboard a moment after it
/// draws, and a key pressed before is lost; and a terminal's cursor
/// blinks until its blinking times out, so four still pictures a second
/// apart may all have caught it hidden. So `keys` are ones a second press
/// leaves as the first did: a page shown, everything selected.
fn held_to_reference(machine: &Machine, name: &str, keys: &[&str]) {
    let reference = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/desktop")
        .join(format!("{name}.ppm.gz"));
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        if !keys.is_empty() {
            machine
                .press_together(keys)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let shown = unmeasured(settled(machine, name), name);
        let differing = atomos_testkit::screen::held_to(&shown, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        println!("{name}: {differing:?} pixel(s) differ from the reference");
        if differing == Some(0) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{name} is drawn other than {}: look at the screen with ATOMOS_BLESS=1, and keep \
             it where it is meant",
            reference.display()
        );
    }
}

/// `shown`, the picture `name`, with the part [`MEASURED`] names for it
/// painted black.
fn unmeasured(mut shown: Picture, name: &str) -> Picture {
    if let Some((_, [left, top, right, bottom])) =
        MEASURED.iter().find(|(measured, _)| *measured == name)
    {
        for row in *top..(*bottom).min(shown.height) {
            for column in *left..(*right).min(shown.width) {
                shown.pixels[row * shown.width + column] = [0, 0, 0];
            }
        }
    }
    shown
}

/// The screen's size, as the compositor serves it ([`SERVING`]).
const SCREEN: (u32, u32) = (1280, 800);

/// An app as [`two_apps_arranged`] places it: started, then dragged by its
/// header bar from `from` to `to` on the screen.
struct Arranged {
    /// Its application identifier, the name of its unit.
    identifier: &'static str,
    /// Where its header bar is taken.
    from: (u32, u32),
    /// Where it is let go.
    to: (u32, u32),
}

/// Two apps as a person arranges them by their header bars, which the
/// website shows (roadmap M14.48): the Clocks on their Alarms page moved
/// left, the Calculator moved right and down over the Clocks' corner with
/// 6 x 7 worked out in it, the pointer let rest on the background. The
/// compositor moves a window by its header bar, stacks the one used last
/// above the other with its shadow, and draws both where they were left;
/// the screen is held to its reference picture -- the one picture of the
/// desktop the site shows, so that it is never other than what the machine
/// draws. Every app is stopped first ([`every_app_stopped`]), whatever the
/// claims before left open. Answers the screen so held.
fn two_apps_arranged(machine: &Machine, port: u16, key: &Path) -> Picture {
    let mut before = every_app_stopped(machine, port, key);
    // Each app started, drawn, then dragged by an empty part of its header
    // bar -- the Clocks' between its + button and its tabs, the
    // Calculator's between its back button and its mode -- by as much as
    // `to` is from `from`.
    let apps = [
        Arranged {
            identifier: "de.ts13.atomos.Clocks",
            from: (320, 78),
            to: (200, 78),
        },
        Arranged {
            identifier: "de.ts13.atomos.Calculator",
            from: (540, 236),
            to: (916, 276),
        },
    ];
    for Arranged {
        identifier,
        from,
        to,
    } in apps
    {
        as_ada(
            port,
            key,
            &format!("systemctl --user start app-{identifier}.service"),
            &format!("{identifier} could not be started"),
        );
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, identifier);
            if shown != before {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{identifier} drew no window\n{}",
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        // QMP takes one client at a time: asked anew for each, as each
        // picture of the screen is.
        atomos_testkit::screen::drag(&mut machine.monitor().expect("QMP"), from, to, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let moved = settled(machine, identifier);
        // Compared by count, so that a failure names no million pixels.
        assert_ne!(
            moved.differing(&drawn, 0),
            Some(0),
            "{identifier} did not move when dragged"
        );
        before = moved;
    }
    machine
        .press(&["6", "kp_multiply", "7", "kp_enter"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (1220, 760), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let arranged = settled(machine, "the two apps");
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(ARRANGED);
    let differing = atomos_testkit::screen::held_to(&arranged, &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the two apps arranged: {differing:?} pixel(s) differ from the reference");
    assert_eq!(
        differing,
        Some(0),
        "the two apps arranged are drawn other than {}: look at the screen with \
         ATOMOS_BLESS=1, and keep it where it is meant",
        reference.display()
    );
    arranged
}

/// The longest the overview may take from Super to resting wholly open on
/// a build VM's software rasteriser, its passage of 200 ms drawn at the
/// two or three frames that rasteriser manages in that time. It bounds the
/// time to rest; it does not reproduce the stall the passage had before
/// block shellpolish (porting record D-34), which the window test
/// `the_overview_s_passage_runs_to_its_end_with_nothing_else_to_wake_the_session`
/// shows: here other clients' commits may wake the compositor as well.
const OVERVIEW_WITHIN: Duration = Duration::from_secs(5);

/// The screen, taken as often as QEMU answers, from `since` until it shows
/// what `done` looks for or `within` passed: answers each picture's time
/// after `since` with the share of it changed from `from`, and whether it
/// got there.
fn watched(
    machine: &Machine,
    from: &Picture,
    since: Instant,
    within: Duration,
    done: impl Fn(&Picture) -> bool,
) -> (Vec<(Duration, f64)>, bool) {
    let mut taken = Vec::new();
    while since.elapsed() < within {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
        let changed = now.differing(from, 2).unwrap_or(now.pixels.len());
        #[expect(
            clippy::cast_precision_loss,
            reason = "a count of a screen's pixels, far below 2^52"
        )]
        let share = changed as f64 / now.pixels.len().max(1) as f64;
        taken.push((since.elapsed(), share));
        if done(&now) {
            return (taken, true);
        }
    }
    (taken, false)
}

/// Each picture of [`watched`] as its time in milliseconds and the share
/// of the screen changed, for the test's output: the passage's first
/// frame, its course and its end as the monitor saw them.
fn course(taken: &[(Duration, f64)]) -> String {
    taken
        .iter()
        .map(|(at, share)| format!("{}ms:{share:.3}", at.as_millis()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The activities overview and the window switcher as a person meets them,
/// on two windows of the claim's own: it arranges them first
/// ([`two_apps_arranged`], held to its reference picture), so that they
/// are on the screen, as the overview's places and the pointer's are
/// measured for, whatever the claims before it left open. Super alone
/// opens the overview, which comes to rest wholly open with no other input
/// to drive it (the owner's "nothing happens, then the overview appears",
/// 2026-12-22); the pointer on a window highlights it with its outline;
/// Escape leaves; Alt held, Tab steps through the applications and letting
/// Alt go raises and focuses the one chosen ([`the_switcher`]). Switched
/// back and the pointer returned, the screen is the one it found.
///
/// The monitor's pictures are taken some 40 ms apart and the key's press
/// is QEMU's `sendkey`, held 100 ms before it is let go, which opens the
/// overview: the course printed shows when the passage began and ended as
/// the monitor saw it, not each frame -- frame timing is the window tests'
/// and M22.31's.
pub(crate) fn the_overview_and_the_switcher(machine: &Machine, port: u16, key: &Path) {
    let desktop = two_apps_arranged(machine, port, key);
    assert!(
        desktop.share_of(BACKDROP, 2) < 0.01,
        "the overview is not open yet"
    );
    // The apps draw in the accent colour themselves: the outline is what
    // the highlight adds to it.
    let accent_before = desktop.share_of(ACCENT, 8);
    let pressed = Instant::now();
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Wholly open, the overview's own colour covers the output round its
    // workspace: a fifth of it and more at 1280x800.
    let (taken, open) = watched(machine, &desktop, pressed, OVERVIEW_WITHIN, |now| {
        now.share_of(BACKDROP, 2) > 0.15
    });
    println!(
        "the overview, Super pressed to wholly open, each picture: {}",
        course(&taken)
    );
    assert!(
        open,
        "the overview did not come to rest open within {OVERVIEW_WITHIN:?}\n{}",
        tail(&plain(&machine.said()))
    );
    let overview = settled(machine, "the overview");
    assert!(overview.share_of(BACKDROP, 2) > 0.15);
    // The pointer on the left half of the workspace: on the first window,
    // which lifts with its outline and its close button.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (358, 400), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let highlighted = settled(machine, "the window under the pointer");
    let (unlit, lit) = (
        overview.share_of(ACCENT, 8),
        highlighted.share_of(ACCENT, 8),
    );
    println!(
        "the accent colour: {accent_before:.4} of the desktop, {unlit:.4} of the overview, \
         {lit:.4} with a window highlighted"
    );
    assert!(
        lit > unlit + 0.001,
        "no window is highlighted under the pointer: {unlit} of the screen in the accent \
         colour before, {lit} after"
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let left = settled(machine, "the overview left");
    assert!(
        left.share_of(BACKDROP, 2) < 0.01,
        "the overview was not left"
    );
    the_switcher(machine, &left);
    // The pointer back where [`two_apps_arranged`] left it: the screen is
    // the one the claim arranged, for the overview and the switcher leave
    // nothing behind them.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (1220, 760), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let found = settled(machine, "the pointer back");
    assert_eq!(
        found.differing(&desktop, 2),
        Some(0),
        "the overview and the switcher left the screen other than they found it"
    );
}

/// The switcher on the desktop the overview left, `left`, the Calculator
/// above the Clocks and focused: Alt held, Tab steps through the
/// applications in the order they were last used, Shift+Tab is a step as
/// well, and letting Alt go raises and focuses the application chosen --
/// each switch proven by the screen it leaves: the Calculator's is `left`
/// to the pixel, the Clocks' is held to its reference picture
/// ([`SWITCHED`]). With two applications a step back lands where a step
/// on does: which way Shift+Tab steps is proven by the compositor's own
/// tests (`the_switcher_goes_back_with_shift_and_the_arrows_and_ends_by_escape_return_or_space`).
/// No list shows while Alt is held until the image runs the shell's
/// switcher component (roadmap M22.152): the list is the component's to
/// draw, and the compositor draws none of its own.
fn the_switcher(machine: &Machine, left: &Picture) {
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(SWITCHED);
    // Two steps on from the Calculator: to the Clocks, then round the end
    // of the two applications back to the Calculator, which stays above
    // and focused. A switch that did nothing would leave the same screen:
    // the step to the Clocks below tells the two apart.
    let round = switched_by(machine, &[Step::On, Step::On], "round the applications");
    assert_eq!(
        round.differing(left, 2),
        Some(0),
        "two steps on with Alt held did not come round to the Calculator: the screen is not \
         the one before the switch"
    );
    // One step: the Clocks, the application used before, raised over the
    // Calculator's corner and focused, the Calculator behind it.
    let clocks = switched_by(machine, &[Step::On], "the switch to the Clocks");
    let changed = clocks.differing(left, 2).unwrap_or(usize::MAX);
    println!("the switch to the Clocks: {changed} pixels changed");
    assert!(
        changed > 1000,
        "letting Alt go raised and focused no other app: {changed} pixels changed"
    );
    let differing = atomos_testkit::screen::held_to(&clocks, &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the Clocks switched to: {differing:?} pixel(s) differ from the reference");
    assert_eq!(
        differing,
        Some(0),
        "the switch to the Clocks drew other than {}: look at the screen with ATOMOS_BLESS=1",
        reference.display()
    );
    // The Clocks now used last: a step on chooses the Calculator, a step
    // back the Clocks again, which stays above and focused.
    let back_again = switched_by(machine, &[Step::On, Step::Back], "a step on and one back");
    assert_eq!(
        back_again.differing(&clocks, 2),
        Some(0),
        "a step on and one back with Alt held did not stay on the Clocks: the screen is not \
         the one the switch to the Clocks left"
    );
    // One step: the Calculator raised and focused again, nothing else
    // moved.
    let back = switched_by(machine, &[Step::On], "the switch back");
    assert_eq!(
        back.differing(left, 2),
        Some(0),
        "switched back, the screen is not the one before the switch"
    );
}

/// A step of the switcher while Alt is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Tab: the next application.
    On,
    /// Shift+Tab: the one before.
    Back,
}

/// Alt held, each of `steps` pressed and let go in turn, then Alt let go;
/// answers the screen settled after it, `what` naming it. Every key goes
/// over one connection to the monitor by QMP's `input-send-event`, which
/// QEMU hands the guest at once and in order: `send-key` queues each
/// release behind its hold time, and Alt's release, sent at once, would
/// overtake the steps still queued.
fn switched_by(machine: &Machine, steps: &[Step], what: &str) -> Picture {
    let mut qmp = machine.monitor().expect("QMP");
    let mut key = |name: &str, down: bool| {
        atomos_testkit::screen::hold(&mut qmp, name, down)
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
    };
    key("alt", true);
    for &step in steps {
        let shifted = step == Step::Back;
        if shifted {
            key("shift", true);
        }
        key("tab", true);
        key("tab", false);
        if shifted {
            key("shift", false);
        }
    }
    key("alt", false);
    drop(qmp);
    settled(machine, what)
}

/// The reference picture of the switch to the Clocks in [`the_switcher`]:
/// the two apps [`two_apps_arranged`] arranged, the Clocks raised over the
/// Calculator's corner and focused -- its header bar drawn active, the
/// Calculator's in its backdrop state, so that the picture holds the focus
/// as well as the order.
const SWITCHED: &str = "tests/golden/desktop/switched.ppm.gz";

/// The reference picture of [`two_apps_arranged`], from the crate: the
/// picture of the atomos Desktop the website shows (`site/site.yaml`).
const ARRANGED: &str = "tests/golden/desktop/arranged.ppm.gz";

#[test]
fn a_change_of_a_setting_is_serialised_as_glib_serialises_it() {
    // GLib 2.84's own bytes of each `a{smv}` (`g_variant_get_data`), the
    // independent oracle: `{'/org/gnome/desktop/interface/cursor-blink':
    // <false>}`, the same with `true`, whose one byte differs, and
    // `{'/de/ts13/atomos/Clocks/panel': <'alarm'>}`.
    let caret = "/org/gnome/desktop/interface/cursor-blink";
    let mut caret_off = caret.as_bytes().to_vec();
    caret_off.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 98, 0, 42, 53]);
    assert_eq!(changeset(caret, Setting::Boolean(false)), caret_off);
    let mut caret_on = caret_off.clone();
    caret_on[48] = 1;
    assert_eq!(changeset(caret, Setting::Boolean(true)), caret_on);
    let panel = "/de/ts13/atomos/Clocks/panel";
    let mut alarms = panel.as_bytes().to_vec();
    alarms.extend_from_slice(&[0, 0, 0, 0, 97, 108, 97, 114, 109, 0, 0, 115, 0, 29, 42]);
    assert_eq!(changeset(panel, Setting::String("alarm")), alarms);
    let page = "/de/ts13/atomos/SystemMonitor/current-tab";
    let mut disks = page.as_bytes().to_vec();
    disks.extend_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 100, 105, 115, 107, 115, 0, 0, 115, 0, 42, 58,
    ]);
    assert_eq!(changeset(page, Setting::String("disks")), disks);
    // What the test sends is those bytes: the caret off, the Alarms page,
    // the File Systems.
    assert_eq!(
        FOR_THE_PICTURES.map(|(key, value)| changeset(key, value)),
        [caret_off, alarms, disks]
    );
}
