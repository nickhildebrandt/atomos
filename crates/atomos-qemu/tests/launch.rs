// SPDX-License-Identifier: Apache-2.0

//! A described machine started with its TPM ([`atomos_qemu::launch`]), the
//! one place that starts QEMU, `swtpm` and `swtpm_setup` (CONTRIBUTING
//! §15.9): its TPM as fresh as its disk, what QEMU says in the machine's own
//! log, its lines connected once QEMU listens, and a watch that ends at what
//! is enough, at QEMU's end, at a halt or at its patience. QEMU and its TPM
//! are Debian's, which the stages that run the crates' tests install
//! (ci/tools.tsv); a process of the test's own stands for QEMU where what is
//! asked is the launch's own part.

use std::io::{BufRead as _, Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_error::said;
use atomos_qemu::launch::{
    self, Error, Launched, Life, Overdue, Patience, Spent, Waiting, Wall, Watched, launch,
    manufactured,
};
use atomos_qemu::machine::{
    Accelerator, BLOCK, Bus, Card, Disk, Display, Format, HardwareAddress, Identity, Machine,
    Network, Port, Processor, Reboot, Serial, Sound, Start, TESTD_PORT, Written, mebibytes,
};
use atomos_qemu::tpm::Tpm;
use atomos_testkit::timeout::Timeout;

/// A machine of `directory` on the emulator -- no KVM asked of the host --
/// held before its first instruction, with a TPM, a serial line typed at, a
/// line to its daemon and no disk: every device made, nothing run.
fn held(directory: &Path) -> Machine {
    Machine {
        accelerator: Accelerator::Emulated,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: mebibytes(64),
        identity: Identity::Virtual,
        reboot: Reboot::Ends,
        start: Start::Held,
        clock: None,
        directory: directory.to_owned(),
        variables: directory.join("vars.fd"),
        tpm: Some(Tpm::named(directory, "tpm").expect("a name")),
        serial: Serial::Socket {
            socket: directory.join("serial.sock"),
            log: directory.join("serial.log"),
            listens: true,
        },
        monitor: directory.join("qmp.sock"),
        disks: Vec::new(),
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            socket: directory.join("asked.sock"),
        }],
        display: Display::None,
        sound: Sound::None,
        measurement: None,
    }
}

/// The firmware's variables of `machine` written, Debian's store as it
/// ships, which the stages that run this install.
fn with_variables(machine: Machine) -> Machine {
    std::fs::copy(atomos_qemu::VARIABLES, &machine.variables).expect("Debian's store");
    machine
}

/// A directory of the test's own whose path alone is longer than a
/// socket's address holds: every socket of a machine there is reached by
/// its name in the directory.
fn deep(temporary: &tempfile::TempDir) -> PathBuf {
    let deep = temporary
        .path()
        .join("a-directory-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    std::fs::create_dir_all(&deep).expect("made");
    deep
}

/// A process of the test's own standing for a QEMU that runs.
fn running() -> Child {
    atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("sleep runs")
}

/// A process of the test's own standing for a QEMU that ended at once and
/// is not reaped yet.
fn ended_at_once() -> Child {
    let child = atomos_testkit::run::command("true")
        .spawn()
        .expect("true runs");
    assert_eq!(
        atomos_testkit::processes::ended_within(child.id(), Timeout::Answer.duration()),
        Ok(true),
        "it never ended"
    );
    child
}

/// `machine`, its QEMU `qemu`, a process of the test's own, that said
/// `said` first.
fn stood_in(machine: &Machine, qemu: Child, said: &str) -> Launched {
    std::fs::write(machine.directory.join("serial.log"), said).expect("what it said");
    Launched::of(qemu, machine, &machine.directory.join("qemu.log")).expect("launched")
}

/// What the TPM's state holds of its seeds, which tell one TPM from another.
fn seeds(tpm: &Tpm) -> Vec<u8> {
    std::fs::read(tpm.state().join("tpm2-00.permall")).expect("manufactured")
}

#[test]
fn a_byte_that_is_not_text_does_not_take_the_rest_with_it() {
    // Requirement: what a machine and its QEMU said is read lossily, so
    // that one byte that is no UTF-8 -- a driver's, a firmware's -- leaves
    // the rest to be watched for. Technique: partition -- a byte no UTF-8
    // sequence holds, amid text, in the serial log and in QEMU's.
    // Oracle: the text around it, there.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let launched = stood_in(&held(at), running(), "");
    std::fs::write(launched.serial(), b"before \xff after\nPROBE done\n").expect("written");
    std::fs::write(launched.log(), b"qemu \xfe said\n").expect("written");
    let said = launched.said();
    assert!(said.starts_with("before "), "{said:?}");
    assert!(said.contains("PROBE done\n"), "{said:?}");
    let qemu_said = launched.qemu_said();
    assert!(
        qemu_said.starts_with("qemu ") && qemu_said.ends_with(" said\n"),
        "{qemu_said:?}"
    );
}

#[test]
fn a_fresh_tpm_is_manufactured_anew_at_every_start_and_a_kept_one_once() {
    // Requirement: §15.9 (a machine's TPM as fresh as its disk at every
    // start) and 13.2 (a) (the harness keeps a disk with its TPM).
    // Technique: state transition of a TPM's state -- none, manufactured,
    // manufactured again fresh, manufactured again kept. Oracle: the seeds
    // swtpm_setup makes, which only a new manufacture changes, and the run's
    // one authority, which certifies them all.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let tpm = Tpm::named(temporary.path(), "gw.tpm").expect("a name");
    manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect("manufactured");
    let first = seeds(&tpm);
    let log = std::fs::read_to_string(tpm.log()).expect("its log");
    for manufactured in [
        "Successfully created EK certificate locally.",
        "Successfully created platform certificate locally.",
        "Successfully activated PCR banks sha256,sha384 among ",
        "Successfully authored TPM state.",
    ] {
        assert!(log.contains(manufactured), "{manufactured:?} in:\n{log}");
    }
    let authority = tpm.manufacturer().directory().join("issuercert.pem");
    let certified_by = std::fs::read(&authority).expect("the run's authority");
    // Fresh again: its own seeds, nothing an earlier start left, in a log of
    // its own.
    manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect("manufactured again");
    let second = seeds(&tpm);
    assert_ne!(second, first, "nothing an earlier start left");
    let log = std::fs::read_to_string(tpm.log()).expect("its log");
    assert_eq!(
        log.matches("Successfully authored TPM state.").count(),
        1,
        "{log}"
    );
    // Kept: the TPM it had, its log added to.
    manufactured(&tpm, Life::Kept, &Timeout::Answer).expect("kept");
    assert_eq!(seeds(&tpm), second, "the TPM it had");
    assert!(
        std::fs::read_to_string(tpm.log())
            .expect("its log")
            .starts_with(&log),
        "added to"
    );
    // A second machine of the run: a TPM of its own, by the same authority.
    let neighbour = Tpm::named(temporary.path(), "files.tpm").expect("a name");
    manufactured(&neighbour, Life::Kept, &Timeout::Answer).expect("manufactured");
    assert_ne!(seeds(&neighbour), second, "one TPM's seeds are another's");
    assert_eq!(
        std::fs::read(&authority).expect("kept"),
        certified_by,
        "one authority a run"
    );
}

#[test]
fn a_tpm_whose_state_or_log_cannot_be_made_or_that_is_not_manufactured_is_said() {
    // Requirement: a TPM that cannot be manufactured is said with what its
    // manufacturer said, and a state the failed manufacture made is taken
    // away, so that no TPM half made is kept. Technique: partition of the ways a manufacture fails -- its state a
    // file, for a fresh and a kept TPM; its log a directory; its authority
    // no authority; its patience spent. Oracle: [`Error`]'s variants and
    // what swtpm_setup said, quoted.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    std::fs::write(tpm.state(), b"").expect("written");
    for life in [Life::Fresh, Life::Kept] {
        let refused = manufactured(&tpm, life, &Timeout::Answer).expect_err("no state");
        assert!(
            matches!(&refused, Error::Unmade { file, .. } if *file == tpm.state()),
            "{life:?}: {}",
            said(&refused)
        );
    }
    std::fs::remove_file(tpm.state()).expect("removed");
    std::fs::create_dir(tpm.log()).expect("made");
    let refused = manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect_err("no log");
    assert!(
        matches!(&refused, Error::Unmade { file, .. } if *file == tpm.log()),
        "{}",
        said(&refused)
    );
    std::fs::remove_dir(tpm.log()).expect("removed");
    // No time at all: stopped, and said.
    let refused = manufactured(&tpm, Life::Fresh, &Wall(Duration::ZERO)).expect_err("no time");
    assert_eq!(
        said(&refused),
        format!(
            "/usr/bin/swtpm_setup did not manufacture {} within its patience, and was stopped \
             (its log: {}): 0.0 s passed by the clock",
            tpm.state().display(),
            tpm.log().display()
        )
    );
    assert!(!tpm.state().exists(), "the state it made taken away");
    // An authority that is none: its certificate and key not what
    // certtool reads, so no endorsement key is certified.
    let authority = tpm.manufacturer();
    authority.readied().expect("readied");
    for file in ["signkey.pem", "issuercert.pem"] {
        std::fs::write(authority.directory().join(file), b"no key").expect("written");
    }
    let refused = said(&manufactured(&tpm, Life::Fresh, &Timeout::Answer).expect_err("refused"));
    assert!(
        refused.starts_with(&format!(
            "/usr/bin/swtpm_setup did not manufacture {}: it ended (exit status: ",
            tpm.state().display()
        )) && refused.contains("\nit said:\n  "),
        "{refused}"
    );
    assert!(!tpm.state().exists(), "the state it made taken away");
    // A kept TPM not manufactured before: none half made kept for the
    // next start.
    manufactured(&tpm, Life::Kept, &Timeout::Answer).expect_err("refused");
    assert!(!tpm.state().exists(), "the state it made taken away");
}

#[test]
fn a_machine_is_watched_until_it_said_enough_its_qemu_ended_it_halted_or_its_patience_is_over() {
    // Requirement: one watch for both callers -- whole lines, one halted
    // rule, QEMU's end asked before what it said is read. Technique:
    // partition of how a watch ends. Oracle: [`Watched`]'s variants with
    // everything the machine said.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let machine = held(at);
    let launched = stood_in(&machine, running(), "booting\nTESTD ok a:one\nhalf");
    let enough = launched
        .watch(&Timeout::Answer, |_, said| {
            Ok::<_, Error>(launch::whole_lines(said).contains("TESTD ok a:one"))
        })
        .expect("watched");
    assert_eq!(
        enough,
        Watched::Enough("booting\nTESTD ok a:one\nhalf".to_owned())
    );
    let waited = launched
        .watch(&Wall(Duration::ZERO), |_, _| Ok::<_, Error>(false))
        .expect("watched");
    assert_eq!(
        waited,
        Watched::Waited("booting\nTESTD ok a:one\nhalf".to_owned())
    );
    // What the watch is asked to do meanwhile and fails at ends it.
    let failed = launched.watch(&Timeout::Answer, |_, _| Err::<bool, _>(Error::Undaemoned));
    assert!(matches!(failed, Err(Error::Undaemoned)), "{failed:?}");
    // A halt ends it at once, but on a line still being written.
    std::fs::write(at.join("serial.log"), "[ 8.7] reboot: System halted\n").expect("written");
    assert_eq!(
        launched
            .watch(&Timeout::Boot, |_, _| Ok::<_, Error>(false))
            .expect("watched"),
        Watched::Halted("[ 8.7] reboot: System halted\n".to_owned())
    );
    drop(launched);
    let ended = stood_in(&machine, ended_at_once(), "could not set up\nhalf");
    let Watched::Ended { status, said } = ended
        .watch(&Timeout::Boot, |_, _| Ok::<_, Error>(false))
        .expect("watched")
    else {
        panic!("its QEMU ended");
    };
    assert!(status.success(), "{status}");
    assert_eq!(said, "could not set up\nhalf");
    assert_eq!(ended.ended(), Some(status));
}

#[test]
fn a_machine_s_end_is_waited_for_on_its_process_however_often_it_was_asked() {
    // Requirement: a machine's end waited for within the caller's measure,
    // once it was asked for already -- the watch asks on every look -- as
    // before. Technique: state transition -- running, ended and reaped,
    // waited for again. Oracle: its status, and none while it runs.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let mut running = stood_in(&held(at), running(), "");
    assert_eq!(
        running.finished(&Wall(Duration::ZERO)).expect("waited for"),
        None
    );
    let mut ended = stood_in(&held(at), ended_at_once(), "");
    let status = ended.ended().expect("ended");
    assert_eq!(
        ended.finished(&Timeout::Answer).expect("waited for"),
        Some(status)
    );
    assert_eq!(
        ended.finished(&Timeout::Answer).expect("waited for again"),
        Some(status)
    );
}

/// A patience that lets QEMU's end of a line listen -- binds `socket` --
/// the first time it is asked what is left, and is spent the next: a line
/// QEMU listens on only after the first try, in no time.
struct Listening {
    socket: PathBuf,
    bound: Arc<Mutex<Option<UnixListener>>>,
}

/// A [`Listening`] begun.
struct ListeningBegun {
    socket: PathBuf,
    bound: Arc<Mutex<Option<UnixListener>>>,
}

impl Patience for Listening {
    fn begun(&self, _: u32) -> Box<dyn Waiting> {
        Box::new(ListeningBegun {
            socket: self.socket.clone(),
            bound: Arc::clone(&self.bound),
        })
    }
}

impl Waiting for ListeningBegun {
    fn rest(&self) -> Result<Duration, Spent> {
        let mut bound = self.bound.lock().expect("not poisoned");
        if bound.is_some() {
            return Err(Spent(Box::new(Overdue(Duration::ZERO))));
        }
        *bound = Some(UnixListener::bind(&self.socket).expect("QEMU's end"));
        Ok(Duration::ZERO)
    }
}

#[test]
fn a_line_qemu_listens_on_a_moment_later_is_connected_within_its_patience() {
    // Requirement: both callers wait for a line one way, within their
    // patience, as QEMU listens on its lines a moment after it starts.
    // Technique: state transition -- refused at the first try, listened on
    // before the next. Oracle: QEMU's end, accepting the one connection.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deep(&temporary);
    let launched = stood_in(&held(&at), running(), "");
    let patience = Listening {
        socket: launched
            .directory()
            .address(&at.join("asked.sock"))
            .expect("an address"),
        bound: Arc::default(),
    };
    launched
        .tell("ask", &patience)
        .expect("connected once listened on");
    let bound = patience.bound.lock().expect("not poisoned");
    let (daemon, _) = bound.as_ref().expect("bound").accept().expect("connected");
    let mut line = String::new();
    std::io::BufReader::new(&daemon)
        .read_line(&mut line)
        .expect("heard");
    assert_eq!(line, "ask\n");
}

#[test]
fn a_line_is_connected_once_qemu_listens_and_kept_for_the_machine_s_life() {
    // Requirement: the serial line typed at and the line to the daemon are
    // QEMU's sockets below its directory, connected once and kept (a client
    // that comes and goes leaves QEMU's line refusing), and one QEMU does
    // not listen on within its patience is said. Technique: state
    // transition of a line -- not listened on, connected, written, its
    // other end gone. Oracle: what QEMU's end of each line reads.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deep(&temporary);
    let machine = held(&at);
    let launched = stood_in(&machine, running(), "");
    // Nobody listens, and no patience at all: said.
    let refused = launched
        .typed(&Wall(Duration::ZERO))
        .expect_err("not listened on");
    assert!(
        matches!(&refused, Error::Unopened { socket, .. } if *socket == at.join("serial.sock")),
        "{}",
        said(&refused)
    );
    let listening = |name: &str| {
        UnixListener::bind(
            launched
                .directory()
                .address(&at.join(name))
                .expect("an address"),
        )
        .expect("QEMU's end")
    };
    let (serial, asked) = (listening("serial.sock"), listening("asked.sock"));
    launched.type_at("root\r", &Timeout::Answer).expect("typed");
    // The same line, kept: one connection.
    launched
        .type_at("again\r", &Timeout::Answer)
        .expect("typed");
    let (mut qemu_s, _) = serial.accept().expect("connected once");
    serial.set_nonblocking(true).expect("non-blocking");
    assert!(serial.accept().is_err(), "no second connection");
    // What the machine says on it is read, and never fills it.
    qemu_s
        .write_all(&vec![b'x'; 1 << 20])
        .expect("drained by the reader");
    let mut heard = [0_u8; 11];
    qemu_s.read_exact(&mut heard).expect("typed");
    assert_eq!(&heard, b"root\ragain\r");
    launched.tell("ask", &Timeout::Answer).expect("said");
    let (daemon, _) = asked.accept().expect("connected");
    let mut line = String::new();
    std::io::BufReader::new(&daemon)
        .read_line(&mut line)
        .expect("heard");
    assert_eq!(line, "ask\n");
    // Its other end gone: what is said is said to be unwritten.
    drop(daemon);
    drop(asked);
    let mut refused = launched.tell("ask", &Timeout::Answer);
    // The first write after the peer closed may still be taken by the
    // kernel; the next is refused.
    if refused.is_ok() {
        refused = launched.tell("ask", &Timeout::Answer);
    }
    assert!(
        matches!(&refused, Err(Error::Unwritten { socket, .. }) if *socket == at.join("asked.sock")),
        "{refused:?}"
    );
    // A machine described without either line has none.
    let bare = Machine {
        serial: Serial::Logged {
            log: at.join("serial.log"),
        },
        ports: Vec::new(),
        ..held(&at)
    };
    let without = stood_in(&bare, running(), "");
    assert!(matches!(
        without.type_at("root\r", &Timeout::Answer),
        Err(Error::Untyped)
    ));
    assert!(matches!(
        without.tell("ask", &Timeout::Answer),
        Err(Error::Undaemoned)
    ));
    // A QEMU that ended before it listened: said as ended.
    let ended = stood_in(&machine, ended_at_once(), "");
    let refused = ended.asked(&Timeout::Boot).expect_err("ended");
    assert!(
        matches!(&refused, Error::Ended { socket } if *socket == at.join("asked.sock")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_machine_that_cannot_be_launched_is_refused_before_anything_starts_saying_why() {
    // Requirement: a machine that cannot be started leaves nothing running
    // and says why, in typed errors. Technique: partition of what a launch
    // finds before it starts anything. Oracle: [`Error`]'s variants, each
    // naming what it is about.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let refused = |machine: &Machine| {
        launch(machine, &at.join("qemu.log"), &Timeout::Answer).expect_err("refused")
    };
    let card = |slot| Card {
        address: HardwareAddress([0x52, 0x54, 0, 0, 0, slot]),
        slot: Some(0x10),
        network: Network::User {
            forwards: Vec::new(),
        },
        capture: None,
    };
    let clashing = Machine {
        cards: vec![card(1), card(2)],
        ..held(at)
    };
    assert_eq!(
        said(&refused(&clashing)),
        "the machine cannot be told to QEMU: card 0 and card 1 are both bound to slot 0x10"
    );
    let nowhere = held(&at.join("missing"));
    assert!(
        matches!(refused(&nowhere), Error::Directory { directory, .. } if directory == at.join("missing"))
    );
    // A socket of its monitor's, or of its daemon's line, whose name is
    // longer than an address holds.
    let unaddressed = [
        Machine {
            monitor: at.join("n".repeat(100)),
            ..held(at)
        },
        Machine {
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                socket: at.join("n".repeat(100)),
            }],
            ..held(at)
        },
    ];
    for machine in &unaddressed {
        let refused = said(&refused(machine));
        assert!(
            refused.contains("and a socket's address holds 107"),
            "{refused}"
        );
    }
    let bench = Machine {
        identity: Identity::Bench {
            table: at.join("missing/bios.smbios"),
        },
        ..held(at)
    };
    assert!(matches!(
        refused(&bench),
        Error::Unmade { file, .. } if file == at.join("missing/bios.smbios")
    ));
    let unlogged =
        launch(&held(at), &at.join("missing/qemu.log"), &Timeout::Answer).expect_err("no log");
    assert!(matches!(unlogged, Error::Unmade { file, .. } if file == at.join("missing/qemu.log")));
    // Its TPM's state a file: its TPM said, nothing started.
    std::fs::write(at.join("tpm"), b"").expect("written");
    assert!(matches!(
        refused(&held(at)),
        Error::Unmade { file, .. } if file == at.join("tpm")
    ));
    // A QEMU already reaped is no process to stand for one: refused, and
    // nothing of it waited for.
    let mut reaped = atomos_testkit::run::command("true")
        .spawn()
        .expect("true runs");
    reaped.wait().expect("reaped");
    assert!(matches!(
        Launched::of(reaped, &held(at), &at.join("qemu.log")),
        Err(Error::Unwaited(_))
    ));
}

#[test]
fn a_machine_qemu_refuses_says_so_in_its_own_log_and_not_in_another_s() {
    // Requirement: archreview-r20's addendum (02-testkitstdio folded in) --
    // a refusal of QEMU's in a parallel run is attributed to the machine it
    // refused. Technique: two machines launched at once, each refused for
    // a disk of its own that is not there. Oracle: QEMU's own words, each
    // naming its file, in each machine's log alone; and each fresh TPM
    // taken away once its QEMU ended.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let machines: Vec<(PathBuf, Machine)> = ["router", "client"]
        .iter()
        .map(|name| {
            let at = temporary.path().join(name);
            std::fs::create_dir(&at).expect("made");
            let disk = at.join(format!("{name}-is-not-there.qcow2"));
            let machine = with_variables(Machine {
                disks: vec![Disk {
                    file: disk.clone(),
                    format: Format::Qcow2,
                    bus: Bus::Virtio,
                    slot: None,
                    serial: None,
                    written: Written::Discarded,
                    boot_order: Some(0),
                    block: BLOCK,
                }],
                start: Start::Running,
                ..held(&at)
            });
            (disk, machine)
        })
        .collect();
    let mut launched: Vec<Launched> = machines
        .iter()
        .map(|(_, machine)| {
            launch(
                machine,
                &machine.directory.join("qemu.log"),
                &Timeout::Answer,
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)))
        })
        .collect();
    for (index, ((disk, machine), launched)) in machines.iter().zip(&mut launched).enumerate() {
        let status = launched
            .finished(&Timeout::Boot)
            .expect("waited for")
            .expect("QEMU refused it");
        assert!(!status.success(), "{status}");
        let qemu_said = launched.qemu_said();
        // QEMU's own words, each line its program's name first.
        let program = Path::new(atomos_qemu::machine::QEMU)
            .file_name()
            .expect("a program")
            .to_string_lossy();
        assert!(
            qemu_said.starts_with(&format!("{program}: ")),
            "{qemu_said}"
        );
        assert!(
            qemu_said.contains(&disk.display().to_string()),
            "{qemu_said}"
        );
        let (other, _) = &machines[1 - index];
        assert!(
            !qemu_said.contains(&other.display().to_string()),
            "{qemu_said}"
        );
        assert_eq!(launched.log(), machine.directory.join("qemu.log"));
        // Its TPM stopped with it, and, fresh, taken away.
        let tpm = machine.tpm.as_ref().expect("its TPM");
        assert!(!tpm.state().exists(), "its TPM's state gone with it");
    }
}

#[test]
fn a_machine_launched_runs_on_its_tpm_and_opens_its_lines_until_it_is_dropped() {
    // Requirement: §15.9's start -- the TPM first, then QEMU in its
    // directory, every socket reached by its name there however deep it
    // lies -- and the machine stopped, its fresh TPM taken away, when it is
    // dropped. Technique: one held machine's whole life. Oracle: QEMU
    // running and answering on its lines and QMP, nothing it refused, and
    // its process and TPM's state gone after.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = deep(&temporary);
    let machine = with_variables(held(&at));
    assert_eq!(Life::of(&machine), Life::Fresh, "it has no disk to keep");
    let launched = launch(&machine, &at.join("qemu.log"), &Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(launched.serial(), at.join("serial.log"));
    // Its monitor answering, which QEMU opens after every line: each
    // listened on, and connected at once.
    let mut monitor = atomos_qemu::monitor::Qmp::connect(launched.monitor())
        .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
    launched
        .typed(&Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
    launched
        .tell("ask", &Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let status = monitor
        .asked(r#"{"execute":"query-status"}"#)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(status.contains("\"prelaunch\""), "held: {status}");
    assert_eq!(launched.ended(), None, "{}", launched.qemu_said());
    let tpm = machine.tpm.as_ref().expect("its TPM");
    assert!(
        tpm.state().join("tpm2-00.permall").is_file(),
        "manufactured"
    );
    let pid = launched.pid();
    drop(launched);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "QEMU stopped and waited for"
    );
    assert!(!tpm.state().exists(), "its fresh TPM taken away");
}

#[test]
fn a_machine_whose_disk_is_kept_starts_again_on_the_tpm_it_had() {
    // Requirement: one rule for both callers -- a kept disk keeps its TPM
    // (13.2 (a)), as a thrown-away one does not (the test above).
    // Technique: state transition across two launches of one machine.
    // Oracle: the TPM's seeds, the same after its second start, and its
    // state there after the machine ended.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let disk = at.join("disk.raw");
    std::fs::File::create(&disk)
        .and_then(|file| file.set_len(1 << 20))
        .expect("a disk");
    let machine = with_variables(Machine {
        disks: vec![Disk {
            file: disk,
            format: Format::Raw,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written: Written::Kept,
            boot_order: Some(0),
            block: BLOCK,
        }],
        ..held(at)
    });
    assert_eq!(Life::of(&machine), Life::Kept);
    let tpm = machine.tpm.clone().expect("its TPM");
    let start = || {
        let launched = launch(&machine, &at.join("qemu.log"), &Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        atomos_qemu::monitor::Qmp::connect(launched.monitor())
            .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
        launched
            .typed(&Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}: {}", said(&error), launched.qemu_said()));
        assert_eq!(launched.ended(), None, "{}", launched.qemu_said());
        drop(launched);
        seeds(&tpm)
    };
    let first = start();
    assert_eq!(start(), first, "the TPM it had");
    assert!(tpm.state().is_dir(), "kept after the machine ended");
}

#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup and tpm2-tools, and the mechanism stage runs it"]
fn every_machine_s_tpm_is_manufactured_as_a_pc_s_by_what_tpm2_tools_ask() {
    // The TCG PC Client profile's TPM, as tpm2-tools read it of the state
    // a machine starts on: SHA-256 and SHA-384 active and SHA-1 not, the
    // RSA and the ECC endorsement keys at their TCG handles, each
    // certified at its NV index, the platform as well, written by the
    // platform and locked -- by the run's authority, not the host's.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    manufactured(&tpm, Life::Fresh, &Timeout::Answer)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let served = atomos_testkit::qemu::Served::of(&tpm);
    let asked = |tool: &str, arguments: &[&str]| {
        let out = served
            .tool(tool)
            .args(arguments)
            .output()
            .expect("the tool runs");
        assert!(out.status.success(), "{tool} {arguments:?}: {out:?}");
        out.stdout
    };
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("text");
    let all = "[ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
               21, 22, 23 ]";
    assert_eq!(
        text(asked("tpm2_getcap", &["pcrs"])),
        format!(
            "selected-pcrs:\n  - sha1: [ ]\n  - sha256: {all}\n  - sha384: {all}\n  \
             - sha512: [ ]\n"
        )
    );
    assert_eq!(
        text(asked("tpm2_getcap", &["handles-persistent"])),
        "- 0x81010001\n- 0x81010016\n"
    );
    assert_eq!(
        text(asked("tpm2_getcap", &["handles-nv-index"])),
        "- 0x1C00002\n- 0x1C00016\n- 0x1C08000\n"
    );
    for index in ["0x1c00002", "0x1c00016", "0x1c08000"] {
        let public = text(asked("tpm2_nvreadpublic", &[index]));
        for attribute in ["writelocked", "platformcreate", "ppwrite"] {
            assert!(
                public.contains(attribute),
                "{index}: {attribute}:\n{public}"
            );
        }
        // A certificate, issued by the run's authority.
        let certificate = asked("tpm2_nvread", &[index]);
        assert_eq!(certificate.first(), Some(&0x30), "{index}: DER");
        assert!(
            certificate
                .windows(b"swtpm-localca".len())
                .any(|name| name == b"swtpm-localca"),
            "{index}: issued by the run's authority"
        );
    }
    assert!(at.join("tpm-manufacturer/signkey.pem").is_file());
}
