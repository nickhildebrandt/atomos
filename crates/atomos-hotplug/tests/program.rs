// SPDX-License-Identifier: Apache-2.0

//! What `atomos-hotplug` does run as a program, and its run driven by a
//! test (decision 0310): it says its version; it refuses words it does not
//! take; it decides what a machine started with before it says it is up;
//! a round follows every announcement; and with a seat whose relay is not
//! connected, nobody is present and it says so. What the relay tells it is
//! the integration test's (`tests/relayed.rs`).

mod common;

use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;

use atomos_hotplug::kernel;
use atomos_hotplug::program::{self, Ended};
use atomos_testkit::timeout::Timeout;

use common::run::{Asked, Told, heard_now, heard_until, places, seated, serving, switched};
use common::{KEYBOARD, Machine, STICK};

/// Verifies: REQ-PERIPHERAL-19. Technique: partition. Oracle: specification.
/// The program's one argument every atomos program takes; decision 0068.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-hotplug"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-hotplug"))
    );
}

/// Verifies: REQ-PERIPHERAL-19. Technique: partition. Oracle: specification.
/// Equivalence partitioning of the words it is given; its usage, said, and exit status 2.
#[test]
fn words_it_does_not_take_are_refused_with_its_usage() {
    for words in [
        &[][..],
        &["serve", "--seat"][..],
        &["relay"][..],
        &["relay", "seat0"][..],
        &["close"][..],
    ] {
        let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-hotplug"))
            .args(words)
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "<3>atomos-hotplug: it is run as `atomos-hotplug serve [--seat <seat>]`, \
             `atomos-hotplug relay --seat <seat>`, `atomos-hotplug sleep` or `atomos-hotplug open`\n"
        );
    }
}

/// Verifies: REQ-PERIPHERAL-1, REQ-PERIPHERAL-16. Technique: state-transition. Oracle: specification.
/// State transition of a run -- started, ready, a device announced; decision 0310: a machine with
/// no local session is locked at every moment, and a seat no relay tells of is too, which it says.
#[test]
fn a_run_decides_what_it_started_with_and_each_device_announced() {
    for seat in [false, true] {
        let machine = Machine::new();
        machine.plug("1-1", KEYBOARD, false);
        let places = if seat {
            seated(&machine, Some(common::run::own_group()))
        } else {
            places(&machine)
        };
        let (said, heard) = mpsc::channel();
        let mut run = serving(places, said);
        // The keyboard configured at the start: its interface comes with the
        // next round.
        run.announce();
        assert!(switched(&machine, "1-1", "1-1:1.0", "1"), "{seat:?}");
        machine.plug("1-2", STICK, false);
        run.announce();
        assert!(switched(&machine, "1-2", "1-2", "1"));
        run.announce();
        let mut journal = String::new();
        assert!(
            heard_until(
                &heard,
                &mut journal,
                "the USB 1-2:1.0 is held while the machine is locked"
            ),
            "{journal}"
        );
        assert!(journal.contains("the machine is locked"), "{journal}");
        assert_eq!(
            journal.contains(
                "<6>atomos-hotplug: nobody counts as present until the relay tells what logind says"
            ),
            seat,
            "{journal}"
        );
        assert_eq!(machine.switch("1-2", "1-2:1.0"), "0");
        assert_eq!(run.end(), Ended::Failed);
    }
}

/// Verifies: REQ-PERIPHERAL-1. Technique: partition. Oracle: specification.
/// An announcement of a device of no USB or Thunderbolt bus -- a battery's,
/// say -- makes no round: a stick plugged meanwhile stays as the kernel
/// made it until a round is due.
#[test]
fn an_announcement_of_another_bus_makes_no_round() {
    let machine = Machine::new();
    let (said, _heard) = mpsc::channel();
    let mut run = serving(places(&machine), said);
    machine.plug("1-2", STICK, false);
    run.wake.write_all(b"n").expect("announced");
    run.end();
    assert_eq!(machine.switch("1-2", "1-2"), "0", "no round");
}

/// Verifies: REQ-PERIPHERAL-5. Technique: fault-injection. Oracle: specification.
/// A latch that cannot be kept: said once, and the run goes on.
#[test]
fn a_latch_that_cannot_be_kept_is_said_once() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.runtime()).expect("its runtime directory");
    std::fs::write(machine.runtime().join(program::PRESENCE), "").expect("a file in its place");
    let (said, heard) = mpsc::channel();
    let mut run = serving(places(&machine), said);
    machine.plug("1-2", STICK, false);
    for _ in 0..2 {
        run.announce();
    }
    assert!(switched(&machine, "1-2", "1-2", "1"));
    run.end();
    let journal = heard_now(&heard);
    assert_eq!(
        journal.matches("the latch cannot be kept").count(),
        1,
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a runtime directory that cannot be used; the run ends, saying why.
#[test]
fn a_run_without_its_runtime_directory_ends_and_says_why() {
    let machine = Machine::new();
    std::fs::write(machine.runtime(), "").expect("a file in its place");
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let mut journal = Vec::new();
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    program::serve(
        &places(&machine),
        None,
        &Told(told),
        &Asked(stop),
        None,
        &mut || {},
        &mut journal,
    );
    let journal = String::from_utf8(journal).expect("text");
    assert!(
        journal.starts_with("<3>atomos-hotplug: its runtime directory "),
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-3, REQ-PERIPHERAL-11. Technique: fault-injection. Oracle: specification.
/// Fault injection -- a kernel table of another form; the run says so as a warning and goes on
/// with tables that match nothing, so that no driver counts as one of a family (decision 0310).
#[test]
fn kernel_tables_of_another_form_are_said_and_match_nothing() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.modules()).expect("the modules' directory");
    std::fs::write(machine.modules().join("modules.alias"), "usbhid\n").expect("a table");
    std::fs::write(machine.runtime(), "").expect("a file in its place");
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let mut journal = Vec::new();
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    program::serve(
        &places(&machine),
        None,
        &Told(told),
        &Asked(stop),
        None,
        &mut || {},
        &mut journal,
    );
    let journal = String::from_utf8(journal).expect("text");
    let mut lines = journal.lines();
    let first = lines.next().unwrap_or_default();
    assert!(
        first.starts_with("<4>atomos-hotplug: the kernel's tables of its modules in ")
            && first.contains("are not of their form")
            && first.contains("modules.alias"),
        "{journal}"
    );
    assert!(
        lines
            .next()
            .is_some_and(|line| line.starts_with("<3>atomos-hotplug: its runtime directory ")),
        "{journal}"
    );
}

/// `machine` laid out as a machine's root: its sysfs at `sys`, the runtime
/// directory its unit makes, and the modules of the running kernel's
/// release -- `uname(2)`'s, as the program reads it -- where it reads them.
fn rooted(machine: &Machine) -> std::path::PathBuf {
    let root = machine.directory.path().to_path_buf();
    std::fs::create_dir_all(root.join("run/atomos-hotplug")).expect("the runtime directory");
    let release = atomos_syscall::system::release().expect("the kernel's release");
    let modules = root
        .join("usr/lib/modules")
        .join(String::from_utf8_lossy(&release).as_ref());
    std::fs::create_dir_all(&modules).expect("the modules");
    for entry in std::fs::read_dir(machine.modules()).expect("the tables") {
        let entry = entry.expect("a table");
        std::fs::copy(entry.path(), modules.join(entry.file_name())).expect("copied");
    }
    root
}

/// What waits on nothing: the program asked to open, or to do what it does
/// not, never asks for it.
fn never() -> Result<(Asked, Told), program::Unstarted> {
    panic!("nothing is waited on")
}

/// The kernel's announcements refused, as a unit without netlink has them.
fn refused() -> Result<(Asked, Told), program::Unstarted> {
    Err(program::Unstarted::Announcements(kernel::Error::Listen(
        atomos_syscall_process::Errno::ACCESS,
    )))
}

/// [`program::started`] with `words` on `root`, on a thread of its own --
/// the run confines the thread it runs on -- waiting on what `waited_on`
/// makes, systemd's socket `notify`: its exit status, and what it said.
fn started_apart(
    words: &'static [&'static str],
    root: &std::path::Path,
    waited_on: impl FnOnce() -> Result<(Asked, Told), program::Unstarted> + Send + 'static,
    notify: Option<String>,
) -> (u8, String) {
    let root = root.to_path_buf();
    std::thread::spawn(move || {
        let mut journal = Vec::new();
        let made = std::cell::Cell::new(None);
        let stopped = || {
            waited_on().map(|(stop, announcements)| {
                made.set(Some(announcements));
                stop
            })
        };
        let announced = || {
            made.take()
                .ok_or(program::Unstarted::Announcements(kernel::Error::Listen(
                    atomos_syscall_process::Errno::NOSYS,
                )))
        };
        let status = program::started(
            words,
            &root,
            stopped,
            announced,
            notify.as_deref(),
            &mut journal,
        );
        (status, String::from_utf8(journal).expect("text"))
    })
    .join()
    .expect("the program ended")
}

/// Verifies: REQ-PERIPHERAL-132, decision 0310 ("The unit"). Technique:
/// boundary values of the group the service runs in -- root's, and
/// another. Oracle: the coordinator's ruling of 2026-12-26 on train P: the
/// relay's group is the one the service runs in, which systemd names from
/// its unit's `Group=` -- no account asked of anybody; root's names no
/// relay, said, and then nobody counts as present.
#[test]
fn the_relay_s_group_is_the_one_the_service_runs_in_and_never_root_s() {
    let asked = |gid| {
        let mut journal = Vec::new();
        let group = program::relay_group(gid, &mut journal);
        (group, String::from_utf8(journal).expect("text"))
    };
    assert_eq!(asked(940), (Some(940), String::new()));
    assert_eq!(asked(1), (Some(1), String::new()));
    assert_eq!(
        asked(0),
        (
            None,
            format!(
                "<3>atomos-hotplug: the service runs in root's group, not in the relay's, {}, so \
                 no relay can tell logind's state and nobody counts as present\n",
                atomos_hotplug::relay::ACCOUNT
            )
        )
    );
}

/// Verifies: REQ-PERIPHERAL-132, decision 0310 ("The unit"; the threat
/// model's row of any process at the relay's socket). Technique:
/// equivalence partitioning of a peer's user and group as the kernel names
/// them -- the relay; root in root's group and in the relay's; another
/// service; the person's session; the relay's user in another group; and
/// any peer where the service runs in no relay's group. Oracle: the
/// coordinator's ruling of 2026-12-26 on train P: `SO_PEERCRED`'s group
/// the service's own, and its user not root.
#[test]
fn a_peer_is_the_relay_by_the_relay_s_group_and_never_as_root() {
    let relay = Some(940);
    assert!(program::judged(940, 940, relay).is_ok());
    let root = "root is never the relay, whatever its group".to_owned();
    let other = |uid: u32, gid: u32| {
        format!(
            "the account {uid}, in the group {gid}, is not in the relay's group, {}",
            atomos_hotplug::relay::ACCOUNT
        )
    };
    for (uid, gid, group, said) in [
        (0, 0, relay, root.clone()),
        (0, 940, relay, root),
        (950, 950, relay, other(950, 950)),
        (1000, 1000, relay, other(1000, 1000)),
        (940, 1000, relay, other(940, 1000)),
        (940, 940, None, other(940, 940)),
    ] {
        let refused = program::judged(uid, gid, group).expect_err("refused");
        assert_eq!(atomos_error::said(&refused), said, "{uid} {gid} {group:?}");
    }
}

/// Verifies: REQ-PERIPHERAL-132, decision 0310 ("The unit"). Technique:
/// state transition of the socket's place -- nothing there, then a
/// directory everybody may enter and a socket planted in its place before
/// the start. Oracle: the coordinator's ruling of 2026-12-26 on train P:
/// the directory root's -- the service's -- and the relay's group's to
/// enter alone, `0750`, the socket theirs to connect to alone, `0660`, both
/// in the group the service runs in; what was planted is replaced, and
/// what connects reaches the service's socket, never the planted one.
#[test]
fn the_relay_s_socket_is_its_group_s_alone_whatever_was_planted_before() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let machine = Machine::new();
    let socket = common::run::socket(&machine);
    let directory = socket.parent().expect("its directory").to_path_buf();
    let group = common::run::own_group();
    let held = |path: &std::path::Path| {
        let metadata = std::fs::symlink_metadata(path).expect("there");
        (metadata.permissions().mode() & 0o7777, metadata.gid())
    };
    let _first = program::Listener::bound(&socket).expect("bound");
    assert_eq!(held(&directory), (program::DIRECTORY_MODE, group));
    assert_eq!(held(&socket), (program::SOCKET_MODE, group));
    assert_eq!(
        (program::DIRECTORY_MODE, program::SOCKET_MODE),
        (0o750, 0o660)
    );
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777))
        .expect("opened to everybody");
    std::fs::remove_file(&socket).expect("the socket taken away");
    let planted = std::os::unix::net::UnixListener::bind(&socket).expect("a socket planted");
    planted.set_nonblocking(true).expect("not waited on");
    let listener = program::Listener::bound(&socket).expect("bound over it");
    assert_eq!(held(&directory), (program::DIRECTORY_MODE, group));
    assert_eq!(held(&socket), (program::SOCKET_MODE, group));
    let (said, heard) = mpsc::channel();
    let places = seated(&machine, Some(common::run::own_group()));
    let run = common::run::serving_on(places, listener, said);
    let mut caller = UnixStream::connect(&socket).expect("connected");
    caller
        .write_all(b"{\"method\":\"org.example.Nothing\"}\0")
        .expect("a call");
    let mut journal = String::new();
    assert!(
        heard_until(
            &heard,
            &mut journal,
            "<3>atomos-hotplug: a call on the relay's socket is refused: "
        ),
        "{journal}"
    );
    assert_eq!(
        planted.accept().map(drop).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock),
        "what was planted hears nothing"
    );
    run.end();
}

/// Verifies: REQ-PERIPHERAL-132, decision 0310 ("The unit"). Technique:
/// fault injection -- the socket's directory cannot be made, a file in its
/// place. Oracle: the service's description: a socket that cannot be bound
/// is said, nobody counts as present, and the run goes on deciding.
#[test]
fn a_socket_that_cannot_be_bound_is_said_and_the_run_goes_on_with_nobody_present() {
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    let socket = common::run::socket(&machine);
    let directory = socket.parent().expect("its directory");
    std::fs::create_dir_all(directory.parent().expect("the runtime directory"))
        .expect("the runtime directory");
    std::fs::write(directory, "").expect("a file in the directory's place");
    let places = seated(&machine, Some(common::run::own_group()));
    // On a thread of its own: the run confines the thread it runs on.
    let (ended, journal) = std::thread::spawn(move || {
        let (wake, told) = UnixStream::pair().expect("a pair");
        let (_ask, stop) = UnixStream::pair().expect("a pair");
        let mut journal = Vec::new();
        let mut woken = Some(wake);
        let ended = program::serving(
            &places,
            Ok((Asked(stop), Told(told))),
            // Ready once the first round decided: the announcements end
            // then.
            &mut || drop(woken.take()),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    })
    .join()
    .expect("the run ended");
    assert_eq!(ended, Ended::Failed);
    assert!(
        journal.starts_with(&format!(
            "<3>atomos-hotplug: the relay's socket {} cannot be bound, so nobody counts as \
             present: ",
            socket.display()
        )),
        "{journal}"
    );
    assert!(
        journal.contains("<6>atomos-hotplug: the machine is locked\n"),
        "{journal}"
    );
    assert_eq!(machine.switch("1-1", "1-1"), "1", "{journal}");
}

/// Verifies: REQ-PERIPHERAL-14, REQ-PERIPHERAL-20. Technique: partition. Oracle: specification.
/// The program started as `open` on a machine's root: every gate opened,
/// said as critical, and 0; a switch refused, 1.
#[test]
fn started_to_open_opens_every_gate_below_the_root() {
    let machine = Machine::new();
    machine.plug("1-2", STICK, false);
    let root = rooted(&machine);
    let (status, said) = started_apart(&["open"], &root, never, None);
    assert_eq!(status, 0, "{said}");
    assert_eq!(machine.switch("1-2", "1-2"), "1");
    assert!(
        said.starts_with("<2>atomos-hotplug: the service that decides"),
        "{said}"
    );
    let usbcore = machine
        .sys()
        .join("module/usbcore/parameters/authorized_default");
    std::fs::remove_file(&usbcore).expect("removed");
    std::fs::create_dir(&usbcore).expect("a directory");
    assert_eq!(started_apart(&["open"], &root, never, None).0, 1);
}

/// Verifies: REQ-PERIPHERAL-19, REQ-PERIPHERAL-20. Technique: partition. Oracle: specification.
/// The program started as `serve` on a machine's root: announcements that
/// cannot be listened to end it with 1, said; listened to, it decides what
/// the machine started with from the running kernel's tables, tells systemd
/// it is up on the socket systemd named, and ends with 1 once they are no
/// longer heard, and with 0 once asked to stop; words it does not take, 2.
#[test]
fn started_to_serve_listens_tells_systemd_and_ends_where_it_cannot_go_on() {
    let machine = Machine::new();
    machine.plug("1-1", KEYBOARD, false);
    let root = rooted(&machine);
    let (status, said) = started_apart(&["serve"], &root, refused, None);
    assert_eq!(status, 1);
    assert!(
        said.starts_with(
            "<3>atomos-hotplug: the kernel's announcements of its devices cannot be listened to: "
        ),
        "{said}"
    );
    assert_eq!(
        started_apart(&["serve", "--seat", "seat0"], &root, refused, None).0,
        1
    );
    let systemd = machine.directory.path().join("notify");
    let socket = std::os::unix::net::UnixDatagram::bind(&systemd).expect("systemd's socket");
    let (wake, told) = UnixStream::pair().expect("a pair");
    drop(wake);
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    let notify = systemd.to_str().expect("a path").to_owned();
    let (status, said) = started_apart(
        &["serve"],
        &root,
        move || Ok((Asked(stop), Told(told))),
        Some(notify),
    );
    assert_eq!(status, 1, "{said}");
    let mut told = [0_u8; 64];
    // Told before the run ended: the datagram waits there already.
    socket.set_nonblocking(true).expect("not waited for");
    let length = socket.recv(&mut told).expect("told");
    assert_eq!(&told[..length], b"READY=1");
    assert!(!said.contains("not of their form"), "{said}");
    // What it started with decided: the keyboard configured, its interface
    // coming with the next round, which no announcement makes here.
    assert_eq!(machine.switch("1-1", "1-1"), "1", "{said}");
    // Asked to stop: 0.
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    ask.write_all(b"s").expect("asked");
    let (status, said) = started_apart(
        &["serve"],
        &root,
        move || Ok((Asked(stop), Told(told))),
        None,
    );
    assert_eq!(status, 0, "{said}");
    assert_eq!(started_apart(&["close"], &root, refused, None).0, 2);
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": it handles systemd's stop itself),
/// CONTRIBUTING §12b. Technique: state-transition -- a run waiting, then asked to stop. Oracle: the
/// run ends as asked, and says nothing of a failure.
#[test]
fn a_run_asked_to_stop_ends_as_stopped() {
    let machine = Machine::new();
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serve(
            &places,
            None,
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    ask.write_all(b"s").expect("asked");
    let (ended, journal) = run.join().expect("the run ended");
    assert_eq!(ended, Ended::Stopped);
    assert!(!journal.contains("<3>"), "{journal}");
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique: fault-injection -- what a
/// run waits on not made. Oracle: the run ends as failed, and says why as an error.
#[test]
fn a_run_whose_stop_or_announcements_could_not_be_made_fails_and_says_why() {
    let machine = Machine::new();
    let mut journal = Vec::new();
    let ended = program::serving(
        &places(&machine),
        Err::<(Asked, Told), _>(program::Unstarted::Stop(
            atomos_syscall_process::Errno::NOSYS,
        )),
        &mut || {},
        &mut journal,
    );
    assert_eq!(ended, Ended::Failed);
    assert_eq!(
        String::from_utf8(journal).expect("text"),
        format!(
            "<3>atomos-hotplug: systemd's stop could not be made readable: {}\n",
            atomos_syscall_process::Errno::NOSYS
        )
    );
}

/// A confined run on a machine with a stick below its controller, told
/// of a controller that came after its start, `refused` -- the place of
/// the marks of what ended it -- a file instead of a directory where it
/// is not to be written: what it configured, how it ended, the marks it
/// left and what it said.
fn outgrown(writable: bool) -> (bool, Ended, Vec<String>, String) {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    machine.plug("1-2", STICK, false);
    let (mut wake, told) = UnixStream::pair().expect("a pair");
    let (_ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serving(
            &places,
            Ok((Asked(stop), Told(told))),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    // The stick configured by the confined run, below its controller.
    let configured = switched(&machine, "1-2", "1-2", "1");
    let refused = machine.runtime().join(atomos_hotplug::service::REFUSED);
    if !writable {
        std::fs::remove_dir(&refused).expect("no mark yet");
        std::fs::write(&refused, "").expect("a file in its place");
    }
    machine.controller("pci0000:00/0000:00:15.0/usb2");
    wake.write_all(b"x").expect("announced");
    let (ended, journal) = run.join().expect("the run ended");
    let marks = std::fs::read_dir(&refused)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    (configured, ended, marks, journal)
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": a controller that comes later; "The
/// service dies": a mark keeps the gates shut), archreview-r46 R46-6. Technique: state-transition
/// -- a confined run configuring a device below its controller, then a controller that came after
/// its start. Oracle: the run writes below what it was confined to, and ends, saying so and marking
/// the controller as a device that ended it, once a controller lies beyond it.
#[test]
fn a_confined_run_decides_below_its_controllers_and_ends_for_one_beyond_them_marked() {
    let (configured, ended, marks, journal) = outgrown(true);
    assert!(configured);
    assert_eq!(ended, Ended::Outgrown("usb2".to_owned()));
    assert_eq!(marks, [format!("{}usb2", program::OUTGROWN)]);
    assert!(!journal.contains("unconfined"), "{journal}");
    assert!(
        journal.contains(
            "<5>atomos-hotplug: the USB controller usb2 came after the service started, beyond \
             where it may write: it starts again to reach it"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The service dies": what cannot be kept is said).
/// Technique: fault-injection -- the place of the marks not a directory. Oracle: the run says, as
/// an error, that the controller's mark cannot be kept, and ends all the same.
#[test]
fn a_controller_s_mark_that_cannot_be_kept_is_said_and_the_run_ends_all_the_same() {
    let (_, ended, marks, journal) = outgrown(false);
    assert_eq!(ended, Ended::Outgrown("usb2".to_owned()));
    assert_eq!(marks, Vec::<String>::new());
    assert!(
        journal.contains(
            "<3>atomos-hotplug: that the USB controller usb2 ended the service cannot be kept"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": the gates matter more than the
/// narrowing). Technique: fault-injection -- a place to confine to that is not there. Oracle: the
/// run says it is unconfined, as an error, and serves on.
#[test]
fn a_run_that_cannot_be_confined_says_so_and_serves_on() {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    std::fs::remove_file(machine.sys().join("bus/usb/drivers_probe")).expect("no probe");
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let ended = program::serving(
            &places,
            Ok((Asked(stop), Told(told))),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        (ended, String::from_utf8(journal).expect("text"))
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    ask.write_all(b"s").expect("asked");
    let (ended, journal) = run.join().expect("the run ended");
    assert_eq!(ended, Ended::Stopped);
    assert!(
        journal.starts_with(
            "<3>atomos-hotplug: it runs unconfined, its writes bounded by its unit alone: where \
             it writes, "
        ),
        "{journal}"
    );
}

/// A run started, `confinable` or not, where a run before it left the marks
/// of a controller on the machine and of one no longer there -- the first
/// mark a directory with a file in it where it is `unremovable` -- asked to
/// stop once ready: the marks it leaves, and what it said.
fn started_after_marks(confinable: bool, unremovable: bool) -> (Vec<String>, String) {
    let machine = Machine::new();
    std::fs::create_dir(machine.runtime()).expect("the runtime directory");
    if !confinable {
        std::fs::remove_file(machine.sys().join("bus/usb/drivers_probe")).expect("no probe");
    }
    let refused = machine.runtime().join(atomos_hotplug::service::REFUSED);
    std::fs::create_dir(&refused).expect("the marks' place");
    for name in ["usb1", "usb9"] {
        let mark = refused.join(format!("{}{name}", program::OUTGROWN));
        if unremovable && name == "usb1" {
            std::fs::create_dir(&mark).expect("a mark that is a directory");
            std::fs::write(mark.join("held"), name).expect("a file in it");
        } else {
            std::fs::write(mark, name).expect("a controller's mark");
        }
    }
    let (_wake, told) = UnixStream::pair().expect("a pair");
    let (mut ask, stop) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let places = places(&machine);
    let run = std::thread::spawn(move || {
        let mut journal = Vec::new();
        program::serving(
            &places,
            Ok((Asked(stop), Told(told))),
            &mut || ready.send(()).expect("told"),
            &mut journal,
        );
        String::from_utf8(journal).expect("text")
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    ask.write_all(b"s").expect("asked");
    let journal = run.join().expect("the run ended");
    let mut marks: Vec<String> = std::fs::read_dir(&refused)
        .expect("the marks")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    marks.sort();
    (marks, journal)
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The service dies": a mark keeps the gates shut
/// only for what ended the service). Technique: state-transition -- a run started after one that
/// a controller ended, confined and not. Oracle: the mark of the controller the run reaches is
/// removed and said, so a later failure of another cause opens the gates; the mark of one it
/// does not reach stays.
#[test]
fn a_run_that_reaches_a_controller_which_ended_one_before_it_removes_its_mark() {
    for confinable in [true, false] {
        let (marks, journal) = started_after_marks(confinable, false);
        assert_eq!(marks, [format!("{}usb9", program::OUTGROWN)], "{journal}");
        assert!(
            journal.contains(
                "<6>atomos-hotplug: the USB controller usb1, which ended the service, is reached \
                 now\n"
            ),
            "{journal}"
        );
        assert!(!journal.contains("usb9"), "{journal}");
    }
}

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The service dies"). Technique: error guessing --
/// the mark of a controller the run reaches is a directory, which `unlink(2)` does not remove.
/// Oracle: the mark stays, so the gates stay shut should the service fail for good, and the run
/// says so as an error, naming the controller.
#[test]
fn a_mark_the_run_cannot_remove_stays_and_is_said() {
    for confinable in [true, false] {
        let (marks, journal) = started_after_marks(confinable, true);
        assert_eq!(
            marks,
            [
                format!("{}usb1", program::OUTGROWN),
                format!("{}usb9", program::OUTGROWN)
            ],
            "{journal}"
        );
        assert!(
            journal.contains(
                "<3>atomos-hotplug: the mark of the USB controller usb1, which this run reaches, \
                 cannot be removed, so the gates stay shut should the service fail for good: "
            ),
            "{journal}"
        );
        assert!(!journal.contains("is reached now"), "{journal}");
    }
}
