// SPDX-License-Identifier: Apache-2.0

//! The print service as a person's development environment reaches it
//! (decision 0249, amended 2026-12-23): Debian's libcups programs -- `lp`
//! and `lpstat` of `cups-client` -- in a throwaway container whose person
//! is mapped one to one (keep-id, as 23-envdesktop maps them), the
//! service's socket bound where libcups looks by default,
//! `/run/cups/cups.sock`, and nothing told them besides: no `CUPS_SERVER`,
//! no `client.conf`. They list the printers and the default
//! (CUPS-Get-Printers, CUPS-Get-Default) and print a page, which reaches
//! the printer simulator and whose outcome the journal says.
//!
//! The container is `bwrap` in a user namespace of the test's own user;
//! `lp`, `lpstat` and `bwrap` are tools of the build machines (rows of
//! `ci/tools.tsv`), and the mechanism stage runs this test (the oracle
//! group of `ci/legacy.sh`); where one is missing, it fails, as an oracle
//! missing is no pass.

mod common;

use std::path::Path;

use atomos_testkit::ipp::{self as simulator, Device, Faults};
use atomos_testkit::timeout::Timeout;

use common::{OnASocket, PAGE, QUICK, Served, alice_named, ended_as, on_a_socket};

/// Where libcups looks for its server by default.
const CUPS_SOCKET: &str = "/run/cups/cups.sock";

/// `command` run in a throwaway container: the machine's files read-only,
/// `/run` and `/tmp` its own, `socket` bound at [`CUPS_SOCKET`], `files`
/// bound at `/tmp` by their names, the test's user mapped to itself, and
/// an environment of `HOME` and `PATH` alone. What it wrote, and whether
/// it succeeded.
fn contained(socket: &Path, files: &Path, command: &[&str]) -> (bool, String) {
    let uid = atomos_syscall::process::getuid().as_raw().to_string();
    let gid = atomos_syscall::process::getgid().as_raw().to_string();
    let mut arguments: Vec<String> = [
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--die-with-parent",
        "--uid",
        &uid,
        "--gid",
        &gid,
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/tmp",
        "--bind",
        &socket.display().to_string(),
        CUPS_SOCKET,
        "--ro-bind",
        &files.display().to_string(),
        "/tmp/files",
        "--clearenv",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--",
    ]
    .iter()
    .map(|argument| (*argument).to_owned())
    .collect();
    arguments.extend(command.iter().map(|argument| (*argument).to_owned()));
    let out = atomos_testkit::run::Run::new("bwrap")
        .args(&arguments)
        .stderr_to_stdout()
        .timeout(Timeout::Scenario)
        .output()
        .expect("bwrap runs: a tool of the build machines");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// Verifies: decision 0249 as amended on 2026-12-23 (CUPS's subset for a
/// person's development environments: the service's socket bound at
/// libcups's own path in the environment, its person mapped one to one,
/// and libcups's programs printing through it with their defaults).
/// Technique: conformance testing against an independent client. Oracle:
/// Debian's `lpstat` and `lp`, what they print and their status; the
/// printer simulator, the page it took; the journal, the job's outcome.
#[test]
#[ignore = "an oracle: needs lp, lpstat and bwrap, and the mechanism stage runs it"]
fn libcups_s_lp_and_lpstat_print_from_a_development_environment() {
    let simulated = simulator::Printer::start_tls(Device::office(), Faults::default(), "localhost");
    let directory = atomos_testkit::shallow::directory("printd-libcups")
        .expect("a directory of the test's own");
    let served = Served::office(&simulated, QUICK);
    let OnASocket {
        socket: bound,
        accounts: _accounts,
        ..
    } = on_a_socket(
        &served,
        directory.path(),
        alice_named(),
        Timeout::Scenario.duration(),
    );
    // bwrap binds them in a mount namespace of its own, whose /tmp holds
    // no link of the test's: by where they lie.
    let socket = directory
        .place()
        .join(bound.file_name().expect("the socket's name"));
    let files = directory.place().join("files");
    std::fs::create_dir(&files).expect("a directory");
    std::fs::write(files.join("page.pdf"), PAGE).expect("the page");
    // The printers, as CUPS-Get-Printers lists them, and the default.
    let (listed, said) = contained(&socket, &files, &["lpstat", "-p"]);
    assert!(listed, "{said}");
    assert!(said.starts_with("printer office "), "{said}");
    let (defaulted, said) = contained(&socket, &files, &["lpstat", "-d"]);
    assert!(defaulted, "{said}");
    assert_eq!(said.trim_end(), "system default destination: office");
    // A page printed to the default, as `lp` prints one.
    let (printed, said) = contained(&socket, &files, &["lp", "/tmp/files/page.pdf"]);
    assert!(printed, "{said}");
    assert!(said.starts_with("request id is office-"), "{said}");
    let id: i32 = said
        .trim_end()
        .strip_prefix("request id is office-")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|id| id.parse().ok())
        .expect("a job's number");
    assert_eq!(
        served.over(id, Timeout::Scenario).state,
        atomos_printd::jobs::State::Completed
    );
    assert!(
        simulated.jobs().iter().any(|job| job.document == PAGE),
        "{} job(s), none of the page",
        simulated.jobs().len()
    );
    assert_eq!(ended_as(&served.said(), id), "completed");
}
