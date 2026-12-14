// SPDX-License-Identifier: Apache-2.0

//! The program, each of its parts as its unit starts it: on a machine in the
//! test's directory, the writer asking a fetcher behind a socket, which
//! fetches over HTTPS from a project's update address on the loopback --
//! the whole way, with what each part says and the status it exits with.
//! And the program itself, started as its units start it on a machine that
//! is no slot's: each says so, and exits as its unit expects.

mod common;

use std::ffi::OsString;
use std::io::{BufReader, Read as _};
use std::os::unix::net::UnixListener;
use std::process::Command;

use atomos_testkit::timeout::Timeout;
use atomos_update::program::{Context, run_with};
use atomos_update::source::Handed;

use common::published::{Published, identity};
use common::{Machine, NEWER, RUNNING, Update, today};

/// The machine with its update address at `published`, and the context a
/// run on it has: an agent that trusts `identity`'s certificate alone.
fn context(machine: &Machine, published: &Published, identity: &str) -> Context {
    machine.write(
        atomos_update::settings::FILE,
        format!("project office\nmachine gw\nfrom {}\n", published.url()),
    );
    let agent = atomos_https::agent_trusting_only(
        ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Timeout::Answer.duration())),
        identity,
    )
    .expect("the certificate trusted");
    Context {
        root: machine.root().to_path_buf(),
        agent,
        today: today(),
        idle: Timeout::Answer.duration(),
    }
}

/// The program's run with `arguments` in `context`: its status, and what
/// it said on its standard output.
fn answered(context: &Context, arguments: &[&str]) -> (u8, String) {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    let mut output = Vec::new();
    let status = run_with(arguments, context, &mut &b""[..], &mut output);
    (status, String::from_utf8(output).expect("text"))
}

/// The program's run with `arguments` in `context`.
fn ran(context: &Context, arguments: &[&str]) -> u8 {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    run_with(arguments, context, &mut &b""[..], &mut Vec::new())
}

/// The fetcher behind the machine's socket, as systemd starts it for each
/// connection: `fetch`, the connection its standard input and output.
fn fetcher_behind_the_socket(context: Context) -> std::thread::JoinHandle<()> {
    let socket = context.root.join(atomos_update::source::SOCKET);
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    // Bound by its path, as systemd binds it: the test's directory is under
    // the target's, whose path a socket's address holds.
    let listener = UnixListener::bind(&socket).expect("bound");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let mut input = BufReader::new(stream.try_clone().expect("its reading half"));
            let mut output = stream;
            run_with(
                ["atomos-update", "fetch"].map(OsString::from),
                &context,
                &mut input,
                &mut output,
            );
        }
    })
}

#[test]
fn the_writer_writes_what_the_fetcher_fetched_over_https_and_says_so() {
    let identity = identity();
    let machine = Machine::new(None);
    let update = Update::of(NEWER);
    for (name, bytes) in update.served(&machine.key) {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // A UKI of a version no slot holds that the ESP will not let go of: said,
    // and left.
    machine.write("efi/EFI/Linux/atomos_20261001T0800Z.efi/kept", b"");
    assert_eq!(ran(&context, &["newer"]), 0, "a newer version");
    // Not while the version that runs is on trial.
    let running = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}.efi"));
    let counted = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}+2-1.efi"));
    std::fs::rename(&running, &counted).expect("counted");
    assert_eq!(ran(&context, &["newer"]), 1, "on trial");
    std::fs::rename(&counted, &running).expect("blessed");
    // Into the free slot alone.
    assert_eq!(ran(&context, &["write", "a"]), 1, "the running slot");
    assert_eq!(ran(&context, &["write", "c"]), 1, "no slot");
    assert_eq!(published.fetched("gw/manifest"), 1);
    assert_eq!(ran(&context, &["write", "b"]), 0, "written");
    assert_eq!(published.fetched(&format!("gw/{NEWER}.root.raw")), 1);
    let (system, _) = machine.slot_b();
    assert_eq!(system[..update.system.len()], update.system[..]);
    // Written, and the version before started again over it: neither
    // written again nor the machine started again.
    assert_eq!(ran(&context, &["newer"]), 1, "passed over");
    // Started once, and the machine back on the version before: the same.
    let placed = machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+3-0.efi"));
    let tried = machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+2-1.efi"));
    std::fs::rename(&placed, &tried).expect("tried");
    assert_eq!(ran(&context, &["newer"]), 1, "gone back from");
    std::fs::rename(&tried, &placed).expect("untried");
    // Once it runs, marked good, there is nothing newer, and nothing to
    // write.
    machine.write("etc/os-release", format!("IMAGE_VERSION={NEWER}\n"));
    std::fs::rename(
        machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+3-0.efi")),
        machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}.efi")),
    )
    .expect("blessed");
    assert_eq!(ran(&context, &["newer"]), 1, "it runs");
    assert_eq!(ran(&context, &["write", "b"]), 1, "nothing to write");
    // A newer one that did not start is not tried again.
    machine.write("etc/os-release", format!("IMAGE_VERSION={RUNNING}\n"));
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    assert_eq!(ran(&context, &["newer"]), 1, "it did not start");
    // A manifest no administrator signed fails the unit.
    machine.write(
        "published/gw/manifest",
        update
            .manifest
            .signed(&atomos_vault::administrator::PrivateKey::generate().expect("a key"))
            .expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 255, "refused");
    // One past its day is said as a warning: nothing on the machine is
    // wrong, and the unit is not failed for it.
    let mut stale = update.manifest.clone();
    stale.expires = "2026-12-01".parse().expect("a day");
    machine.write(
        "published/gw/manifest",
        stale.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 1, "expired");
}

#[test]
fn an_address_out_of_reach_or_a_part_not_all_there_yet_is_tried_again() {
    let identity = identity();
    let machine = Machine::new(None);
    let update = Update::of(NEWER);
    let served = update.served(&machine.key);
    for (name, bytes) in &served {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // The server's copy of the system not all there yet: as many bytes as
    // it has, handed over whole -- the slot cleared, the version not noted.
    let system = format!("{NEWER}.root.raw");
    machine.write(
        &format!("published/gw/{system}"),
        &served[&system][..served[&system].len() / 2],
    );
    assert_eq!(ran(&context, &["write", "b"]), 1, "not all there");
    let (written, _) = machine.slot_b();
    assert!(written.iter().all(|byte| *byte == 0), "the slot cleared");
    // No fault of the version's: it is newer still, tried at the next pass.
    assert_eq!(ran(&context, &["newer"]), 0, "not noted");
    // A part the server does not have: it answers with a line saying so,
    // which is no part, and its hash refuses it. Failed twice, the version
    // waits a day.
    std::fs::remove_file(machine.path(&format!("published/gw/{system}"))).expect("taken away");
    assert_eq!(ran(&context, &["write", "b"]), 1, "not there");
    assert_eq!(ran(&context, &["newer"]), 1, "waiting");
    assert_eq!(ran(&context, &["write", "b"]), 1, "waiting");
    machine.write(&format!("published/gw/{system}"), &served[&system]);
    let tomorrow = Context {
        today: today().days_later(1),
        ..context.clone()
    };
    assert_eq!(ran(&tomorrow, &["newer"]), 0, "tried again");
    assert_eq!(ran(&tomorrow, &["write", "b"]), 0, "written");
    // An address out of reach: a warning, and the unit not failed.
    let gone = published.url();
    drop(published);
    machine.write(
        atomos_update::settings::FILE,
        format!("project office\nmachine gw\nfrom {gone}\n"),
    );
    assert_eq!(ran(&context, &["newer"]), 1, "out of reach");
}

#[test]
fn the_fetcher_fetches_what_it_is_asked_for_and_nothing_else() {
    let identity = identity();
    let machine = Machine::new(None);
    machine.write("published/gw/manifest", b"atomos-update 1\n");
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    // What it hands on, as the writer reads it: the file, or what reading
    // said of a file not handed over whole.
    let fetch = |asked: &[u8]| {
        let mut output = Vec::new();
        let status = run_with(
            ["atomos-update", "fetch"].map(OsString::from),
            &context,
            &mut &asked[..],
            &mut output,
        );
        let mut read = Vec::new();
        let read = Handed::from(&output[..])
            .read_to_end(&mut read)
            .map(|_| read)
            .map_err(|error| error.kind());
        (status, read)
    };
    let cut = Err(std::io::ErrorKind::UnexpectedEof);
    assert_eq!(fetch(b"manifest\n"), (0, Ok(b"atomos-update 1\n".to_vec())));
    assert_eq!(fetch(b"../../etc/shadow\n"), (1, cut));
    // A part the server does not have: OpenSSL's server answers with a line
    // saying so, which is handed on as it is -- no part, which the writer
    // holds to the manifest's hash. A server's 404 is the fetcher's own
    // test's (`fetch::tests`).
    let (status, handed) = fetch(format!("{NEWER}.efi\n").as_bytes());
    assert_eq!(status, 0);
    let handed = String::from_utf8(handed.expect("handed whole")).expect("text");
    assert!(handed.starts_with("Error opening"), "{handed}");
    machine.write(atomos_update::settings::FILE, "colour blue\n");
    assert_eq!(fetch(b"manifest\n").0, 1);
}

/// A standard output that takes nothing: udev's, gone.
struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_run_asked_for_nothing_it_does_or_on_no_slot_says_so() {
    let machine = Machine::new(None);
    let context = Context {
        root: machine.root().to_path_buf(),
        agent: atomos_update::fetch::agent(),
        today: today(),
        idle: Timeout::Answer.duration(),
    };
    assert_eq!(ran(&context, &["upgrade"]), 2);
    assert_eq!(ran(&context, &[]), 2);
    assert_eq!(ran(&context, &["write"]), 2, "no slot named");
    // No fetcher behind the socket: the writer asks nobody, says so as a
    // warning, and is tried again at the timer's next pass -- the unit not
    // failed for an address that cannot be reached.
    assert_eq!(ran(&context, &["newer"]), 1);
    assert_eq!(ran(&context, &["write", "b"]), 1);
    // Systemd starts the free slot's writer alone: B, as the machine runs
    // from A.
    assert_eq!(ran(&context, &["free", "b"]), 0);
    assert_eq!(ran(&context, &["free", "a"]), 1, "the slot that runs");
    assert_eq!(ran(&context, &["free", "c"]), 1, "no slot");
    // What udev links each device by: each slot's two partitions by where
    // they lie, whatever they hold.
    for (device, link) in [
        ("vda2", "a"),
        ("vda3", "a-verity"),
        ("vda4", "b"),
        ("vda5", "b-verity"),
    ] {
        assert_eq!(
            answered(&context, &["slot-of", device]),
            (0, format!("ATOMOS_SLOT={link}\n")),
            "{device}"
        );
    }
    for other in ["vda", "vda1", "sdb", "../vda", ".", ""] {
        assert_eq!(
            answered(&context, &["slot-of", other]),
            (0, String::new()),
            "{other:?}"
        );
    }
    // Said where udev went away: still 0, as udev expects of what it imports.
    let arguments = ["atomos-update", "slot-of", "vda2"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 0);
    // A machine that runs from no slot: no slot is free, and nothing
    // linked.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("removed");
    assert_eq!(ran(&context, &["free", "b"]), 255);
    assert_eq!(answered(&context, &["slot-of", "vda2"]), (0, String::new()));
}

/// The program, started with `arguments` as `name`: its status and what it
/// said on standard error.
fn started(name: &std::path::Path, arguments: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(name)
        .args(arguments)
        .output()
        .expect("it runs");
    assert!(output.stdout.is_empty(), "{output:?}");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_program_on_a_machine_that_is_no_slot_s_says_so_and_exits_as_its_units_expect() {
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_atomos-update"));
    let (status, said) = started(program, &["upgrade"]);
    assert_eq!(status, Some(2));
    assert!(
        said.starts_with("<3>atomos-update: asked [\"upgrade\"]"),
        "{said}"
    );
    let (status, said) = started(program, &["newer"]);
    assert_eq!(status, Some(255));
    assert!(
        said.starts_with("<3>atomos-update: reading /etc/atomos/update"),
        "{said}"
    );
    assert_eq!(started(program, &["write", "b"]).0, Some(1));
    assert_eq!(started(program, &["free", "b"]).0, Some(255));
    // For udev: nothing linked where the machine runs from no slot, and
    // nothing failed.
    let (status, said) = started(program, &["slot-of", "vda"]);
    assert_eq!(status, Some(0));
    assert!(said.starts_with("<6>atomos-update: "), "{said}");
}
