// SPDX-License-Identifier: Apache-2.0

//! What `atomos-resident` does run as a program: says its version, as every
//! atomos program does (decision 0068); holds the files of a list it is
//! named, tells systemd so on its socket, and ends of its own on `SIGTERM`;
//! ends failed, saying why, on a list it cannot read or a command line it
//! does not take. The list's own reading is the library's (`list`); the
//! program on an image's list is the QEMU test's
//! (`the_way_to_sleep_and_back_reads_no_disk`).

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;

use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-resident");

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-resident"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_files_of_its_list_are_held_until_its_stop_ends_it() {
    for missing in [false, true] {
        held(missing);
    }
}

/// The program a test started, killed and reaped when the test lets go of
/// it -- at once where the test reaped it already.
struct Stopped(std::process::Child);

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A path of a test's directory, as the list writes it.
fn written(path: &Path) -> String {
    path.to_str().expect("a path of UTF-8").to_owned()
}

/// The program started on a list of two files of a test's directory, the
/// second of them there or `missing`; read until it holds, stopped as
/// systemd stops it, and what it told systemd read.
fn held(missing: bool) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-resident-")
        .tempdir()
        .expect("a directory");
    let first = directory.path().join("a");
    let second = directory.path().join("b");
    let (one, two) = ("held\n", "held too\n");
    std::fs::write(&first, one).expect("written");
    if !missing {
        std::fs::write(&second, two).expect("written");
    }
    let list = directory.path().join("list");
    std::fs::write(
        &list,
        atomos_resident_interface::list::written(
            &["a test's"],
            &[written(&first), written(&second)],
        ),
    )
    .expect("written");
    // systemd's side of the readiness protocol, the test's.
    let notify = directory.path().join("notify");
    let notified = UnixDatagram::bind(&notify).expect("bound");
    // Its standard output none of the harness's, and the program ended
    // with the test however the test ends: a program that holds until it is
    // stopped outlives a test that fails before it stops it.
    let mut child = Stopped(
        run::command(PROGRAM)
            .arg(&list)
            .env("NOTIFY_SOCKET", &notify)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("started"),
    );
    let stderr = child.0.stderr.take().expect("its standard error");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let _ = lines.send(line.expect("a line"));
        }
    });
    let next = || {
        said.recv_timeout(Timeout::Start.duration())
            .expect("a line")
    };
    if missing {
        let why = next();
        assert!(
            why.starts_with(&format!(
                "<3>[resident-file-unheld] {} was not opened: ",
                second.display()
            )),
            "{why}"
        );
    }
    // The memory held: the bytes of the files held, written as every
    // memory is written for a person.
    let (priority, files, bytes) = if missing {
        (4, 1, one.len())
    } else {
        (6, 2, one.len() + two.len())
    };
    let bytes = u64::try_from(bytes).expect("a size");
    let status = format!(
        "holds {files} of the 2 files the way to sleep and back reads, {}, in memory",
        atomos_quantity_notation::Memory(bytes)
            .written(&atomos_quantity_notation::Notation::ENGLISH)
    );
    assert_eq!(next(), format!("<{priority}>[resident-held] {status}"));
    // Its stop, once it holds: the signal is blocked by then, and read.
    kill_process(Pid::from_child(child.0.id()).expect("its id"), Signal::TERM).expect("signalled");
    assert!(
        run::ended(&child.0, Timeout::Answer).expect("waited for"),
        "it did not end"
    );
    // Ended, so its wait answers at once.
    let ended = child.0.wait().expect("reaped");
    assert!(ended.success(), "{ended:?}");
    assert_eq!(
        next(),
        "<6>[resident-let-go] let go of what it held: ended by SIGTERM"
    );
    // Told before it ended, so waiting in the socket now.
    notified.set_nonblocking(true).expect("not waiting");
    let mut told = [0; 256];
    let count = notified.recv(&mut told).expect("told");
    assert_eq!(
        String::from_utf8_lossy(&told[..count]),
        format!("READY=1\nSTATUS={status}")
    );
}

#[test]
fn a_list_it_cannot_read_ends_it_failed_and_is_said() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-resident-")
        .tempdir()
        .expect("a directory");
    let list = directory.path().join("list");
    // None there, and then one the build never writes: a relative path.
    for written in [None, Some("usr/lib/x86_64-linux-gnu/libc.so.6\n")] {
        if let Some(text) = written {
            std::fs::write(&list, text).expect("written");
        }
        let out = Run::new(PROGRAM)
            .args([&list])
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.starts_with(&format!(
                "<3>[resident-not-started] {} was not read: ",
                list.display()
            )) && said.ends_with('\n')
                && said.lines().count() == 1,
            "{said}"
        );
    }
}

#[test]
fn more_than_one_word_is_refused() {
    let out = Run::new(PROGRAM)
        .args(["/a", "/b"])
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>[resident-started-wrongly] takes one word at most, the path of the list it holds\n"
    );
}
