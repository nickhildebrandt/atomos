// SPDX-License-Identifier: Apache-2.0

//! The bus's two programs together (roadmap M22.37): the launcher, started
//! by systemd's own `systemd-socket-activate` with the bus's socket as
//! systemd's protocol hands it (`LISTEN_FDS`), and the broker it starts
//! confined -- real clients' conversations answered byte for byte, one
//! life between the two, the policy compiled again, a connection whose
//! process is gone refused alone, the broker's confinement read from the
//! kernel, and the broker's list of system calls held to its trace.
//!
//! **This binary plays three parts.** Started with `ATOMOS_BUS_TEST_ROLE`
//! set, it is not the test: `launcher` is `atomos-bus-launch`'s work run
//! with this test's broker (`CARGO_BIN_EXE_atomos-bus`), as the launcher's
//! program runs it with the installed one; `traced` is the broker's work
//! confined with a list of every call, for the trace its list is made
//! from; `gone` connects, says `Hello` and exits before the bus answers;
//! `landlocked` and `unlandlocked` open a file under the Landlock layer the
//! broker confines itself by, and without it; `mapping` and `unfiltered`
//! map memory under the broker's confinement, and under every layer of it
//! but its filter. A libtest harness, starting its threads first, could not
//! confine itself (decision 0139).

mod common;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::num::NonZeroU32;
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_bus::broker::{CONNECTION_DESCRIPTORS, Limits, Monitoring, RESERVED_DESCRIPTORS};
use atomos_bus::controller::{Command, Configuration, Report};
use atomos_bus::identity::Identity;
use atomos_bus::program;
use atomos_bus_policy::{Policy, Scope};
use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::layers::{self, Confinement};
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::{Connection, Error as ConnectionError};
use atomos_dbus::message::Message;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, name};
use atomos_peer::unit::Placement;
use atomos_syscall::net::{MAX_DESCRIPTORS, SendFlags, sendmsg};
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::limit::{Resource, Rlimit, setrlimit};
use atomos_syscall_process::process::Signal;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;

use common::transcript;

/// The name the traced client owns and signals on, atomos's own (decision
/// 0319).
const TRACED: ReverseDomainName = name!("Traced");

/// A name the traced client's policy keeps from it.
const WITHHELD: ReverseDomainName = name!("Kept");

/// The name a client owns before the policy is handed again.
const FIRST: ReverseDomainName = name!("First");

/// The name the policy handed again refuses.
const SECOND: ReverseDomainName = name!("Second");

/// The name a client asks for as it leaves.
const QUICK: ReverseDomainName = name!("Quick");

/// The descriptors the limited broker may hold (`RLIMIT_NOFILE`): its
/// users share [`SHARED`] of them.
const LIMITED: u64 = 5317;

/// What the limited broker's users share: [`LIMITED`] less the bus's
/// reserve.
const SHARED: usize = 5056;

/// The share of [`SHARED`] the limited broker's one user may take in
/// sockets, pidfds and reserves: half, a lone user's (decision 0240,
/// amended 2026-12-29).
const SHARE: usize = SHARED / 2;

/// The connections the limited broker's one user holds -- a watcher of a
/// unit of its own and the rest of one unit: two descriptors each, its
/// socket and its process's pidfd, and the two units' reserves, which two
/// reads of as many as a message carries fill -- with which a connection
/// more, its socket, pidfd and reserve as it is accepted, no longer fits
/// in [`SHARE`]: the last of them fitted to the descriptor.
const HELD: usize = 505;

const _: () = assert!(
    SHARED as u64 + RESERVED_DESCRIPTORS as u64 == LIMITED
        && 2 * (HELD - 1) + 2 * CONNECTION_DESCRIPTORS + 2 + CONNECTION_DESCRIPTORS == SHARE
        && CONNECTION_DESCRIPTORS == 2 * MAX_DESCRIPTORS
);

/// The variable that makes this binary play a part.
const ROLE: &str = "ATOMOS_BUS_TEST_ROLE";

/// The variable that tells the launcher played where its person's bus's
/// service files are.
const SERVICES: &str = "ATOMOS_BUS_TEST_SERVICES";

/// The variable that tells the launcher played the system bus's address,
/// where it asks the system's manager to start a name's unit.
const SYSTEM_BUS: &str = "ATOMOS_BUS_TEST_SYSTEM_BUS";

/// The person whose session bus the launched session buses are.
const PERSON: &str = "1000";

/// The name the fixture service takes once its unit is started.
const FIXTURE: ReverseDomainName = name!("Fixture");

/// A name whose unit's start job fails.
const FAILING: ReverseDomainName = name!("Failing");

/// A name whose unit the system's manager does not have.
const MISSING: ReverseDomainName = name!("Missing");

/// A name whose service file names no unit.
const UNSTARTABLE: ReverseDomainName = name!("Unstartable");

/// systemd's names on the bus, as `org.freedesktop.systemd1(5)` gives
/// them: the test's own, held against the client's.
const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER: ReverseDomainName = ReverseDomainName::standard(
    atomos_namespace::Standard::FreeDesktop,
    "org.freedesktop.systemd1.Manager",
);

/// The error systemd refuses a start of a unit it does not have with.
const NO_SUCH_UNIT: ReverseDomainName = ReverseDomainName::standard(
    atomos_namespace::Standard::FreeDesktop,
    "org.freedesktop.systemd1.NoSuchUnit",
);

/// The variable that names the root of the machine the played launcher
/// reads its policy and its accounts under: the test's directory, never
/// the machine the test runs on.
const MACHINE: &str = "ATOMOS_BUS_TEST_MACHINE";

/// The list's file, which a blessed run writes.
const LIST_FILE: &str = "data/system-calls";

/// How long anything here is waited for.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The transcripts the clients' oracle keeps (`tests/clients.rs`).
const KEPT: [&str; 5] = [
    "busctl-list-names",
    "busctl-request-name",
    "gdbus-get-id",
    "dbus-send-get-name-owner",
    "dbus-send-introspect",
];

fn main() -> ExitCode {
    if let Some(role) = std::env::var_os(ROLE) {
        return played(&role);
    }
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The tests, in their order.
#[expect(
    clippy::too_many_lines,
    reason = "the program's list of its tests, one entry each, read best whole"
)]
fn trials() -> Vec<Trial> {
    vec![
        Trial::test(
            "every_client_s_transcript_is_answered_by_the_launched_bus_byte_for_byte",
            every_client_s_transcript_is_answered_by_the_launched_bus_byte_for_byte,
        ),
        Trial::test(
            "the_launcher_s_end_ends_the_broker",
            the_launcher_s_end_ends_the_broker,
        ),
        Trial::test(
            "the_broker_s_end_ends_the_launcher_and_is_said",
            the_broker_s_end_ends_the_launcher_and_is_said,
        ),
        Trial::test(
            "a_sighup_and_a_reload_config_compile_the_policy_again",
            a_sighup_and_a_reload_config_compile_the_policy_again,
        ),
        Trial::test(
            "the_machine_s_files_are_the_policy_the_broker_judges_by_and_a_reload_compiles_them_again",
            the_machine_s_files_are_the_policy_the_broker_judges_by_and_a_reload_compiles_them_again,
        ),
        Trial::test(
            "a_launcher_whose_policy_does_not_compile_refuses_to_start_and_names_the_line",
            a_launcher_whose_policy_does_not_compile_refuses_to_start_and_names_the_line,
        ),
        Trial::test(
            "a_client_whose_process_ends_before_hello_is_refused_alone",
            a_client_whose_process_ends_before_hello_is_refused_alone,
        ),
        Trial::test(
            "the_launched_broker_runs_confined",
            the_launched_broker_runs_confined,
        ),
        Trial::test(
            "landlock_refuses_a_file_under_the_broker_s_layer_and_without_it_the_file_opens",
            landlock_refuses_a_file_under_the_broker_s_layer_and_without_it_the_file_opens,
        ),
        Trial::test(
            "the_broker_s_filter_lets_fcntl_read_a_descriptor_s_own_flags_alone",
            the_broker_s_filter_lets_fcntl_read_a_descriptor_s_own_flags_alone,
        ),
        Trial::test(
            "the_broker_s_filter_lets_it_map_no_memory_it_can_run_and_without_it_the_kernel_does",
            the_broker_s_filter_lets_it_map_no_memory_it_can_run_and_without_it_the_kernel_does,
        ),
        Trial::test(
            "the_broker_s_list_is_the_trace_of_its_work",
            the_broker_s_list_is_the_trace_of_its_work,
        ),
        Trial::test(
            "a_client_that_reads_no_more_is_let_go_and_said",
            a_client_that_reads_no_more_is_let_go_and_said,
        ),
        Trial::test(
            "a_policy_handed_again_is_what_the_next_request_meets",
            a_policy_handed_again_is_what_the_next_request_meets,
        ),
        Trial::test(
            "each_refusal_is_said_whole_and_once_before_its_answer",
            each_refusal_is_said_whole_and_once_before_its_answer,
        ),
        Trial::test(
            "a_connection_judged_unidentified_or_late_is_refused_and_said",
            a_connection_judged_unidentified_or_late_is_refused_and_said,
        ),
        Trial::test(
            "a_connection_beyond_its_user_s_cap_is_refused_and_said",
            a_connection_beyond_its_user_s_cap_is_refused_and_said,
        ),
        Trial::test(
            "a_broker_not_told_its_bus_ends_and_says_why",
            a_broker_not_told_its_bus_ends_and_says_why,
        ),
        Trial::test(
            "a_broker_whose_controller_or_socket_fails_ends_and_says_why",
            a_broker_whose_controller_or_socket_fails_ends_and_says_why,
        ),
        Trial::test(
            "a_connection_whose_process_is_gone_when_accepted_is_refused_and_said",
            a_connection_whose_process_is_gone_when_accepted_is_refused_and_said,
        ),
        Trial::test(
            "a_launcher_started_wrongly_ends_and_says_why",
            a_launcher_started_wrongly_ends_and_says_why,
        ),
        Trial::test(
            "a_launcher_from_whom_the_machine_s_processes_are_hidden_refuses_to_start",
            a_launcher_from_whom_the_machine_s_processes_are_hidden_refuses_to_start,
        ),
        Trial::test(
            "the_broker_drops_every_capability_it_was_started_with",
            the_broker_drops_every_capability_it_was_started_with,
        ),
        Trial::test(
            "a_person_s_name_is_started_as_the_person_s_unit_of_the_system_s_manager",
            a_person_s_name_is_started_as_the_person_s_unit_of_the_system_s_manager,
        ),
        Trial::test(
            "under_the_kernel_s_limit_one_user_s_descriptors_are_refused_by_the_bus_s_count",
            under_the_kernel_s_limit_one_user_s_descriptors_are_refused_by_the_bus_s_count,
        ),
    ]
}

// ---------------------------------------------------------------------------
// The parts this binary plays.
// ---------------------------------------------------------------------------

/// The launcher, its words read by its tree as its program reads them, a
/// refusal said in the journal at error, and its machine's root, service
/// files and system bus the test's: those its variables name, an empty
/// path, an empty directory and a closed address where none.
fn launcher() -> ExitCode {
    let machine = std::env::var_os(MACHINE).map_or_else(PathBuf::new, PathBuf::from);
    let services = std::env::var_os(SERVICES).map_or_else(PathBuf::new, PathBuf::from);
    let system_bus =
        std::env::var(SYSTEM_BUS).unwrap_or_else(|_| atomos_testkit::bus::CLOSED.to_owned());
    let line = &atomos_bus::launcher::command_line::COMMAND_LINE;
    let identity = atomos_version::Identity::of(line.root.name);
    match atomos_output::invoked_with_refusals(
        line,
        &identity,
        &mut atomos_journal::command_line_refusals(
            &mut atomos_journal::Process,
            atomos_journal::Priority::Error,
        ),
    ) {
        ControlFlow::Continue(invocation) => ExitCode::from(atomos_bus::launcher::main(
            &invocation,
            Path::new(env!("CARGO_BIN_EXE_atomos-bus")),
            atomos_bus::launcher::Places {
                machine: &machine,
                services: &services,
                system_bus: &system_bus,
                ..atomos_bus::launcher::Places::machine()
            },
        )),
        ControlFlow::Break(status) => ExitCode::from(status),
    }
}

/// The part `role` names, played to its end.
#[expect(
    clippy::too_many_lines,
    reason = "one match of every part the test plays, each a line or two"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the part played speaks as the program it plays: the broker's journal on its standard error, the confined probe's answer on its standard output, which the test reads (CONTRIBUTING.md §6b)"
)]
fn played(role: &OsStr) -> ExitCode {
    match role.to_str() {
        Some("launcher") => launcher(),
        Some("traced") => {
            let Some(controller) =
                atomos_syscall::io::take_inherited(&[program::CONTROLLER_VARIABLE])
                    .ok()
                    .and_then(|mut handed| handed.named(program::CONTROLLER_VARIABLE))
            else {
                return ExitCode::from(90);
            };
            let prepared = program::Prepared::of(controller);
            let limits = program::limits();
            layers::confine(&Confinement {
                limits,
                system_calls: &AllowList::traced_run(),
                beneath: &[],
            });
            ExitCode::from(program::serve(
                prepared,
                limits.descriptors,
                &mut std::io::stderr(),
            ))
        }
        Some("limited") => limited(),
        Some("gone") => {
            let path: PathBuf = std::env::args_os()
                .nth(1)
                .map_or_else(PathBuf::new, PathBuf::from);
            // The socket outlives the process that connected it: a child
            // holds it until the bus closes it.
            let held = UnixStream::connect(&path).and_then(|mut socket| {
                socket.write_all(&greeting_and_hello())?;
                atomos_testkit::run::command(std::env::current_exe()?)
                    .env(ROLE, "holding")
                    .stdin(Stdio::from(OwnedFd::from(socket)))
                    .stdout(Stdio::null())
                    .spawn()
            });
            if held.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(92)
            }
        }
        Some("left") => {
            // A client that says Hello and is gone, its socket with it.
            let path: PathBuf = std::env::args_os()
                .nth(1)
                .map_or_else(PathBuf::new, PathBuf::from);
            let said = UnixStream::connect(&path)
                .and_then(|mut socket| socket.write_all(&greeting_and_hello()));
            if said.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(94)
            }
        }
        Some("hiding") => hiding(),
        Some("hidden") => hidden(),
        Some("unstarted") => unstarted(),
        Some("holding") => {
            // Read until the bus closes the connection, or the test's
            // patience ends.
            let held = std::io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .map(UnixStream::from)
                .and_then(|socket| {
                    std::io::copy(
                        &mut Uninterrupted::new(socket, PATIENCE),
                        &mut std::io::sink(),
                    )
                });
            if held.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(93)
            }
        }
        Some("filtered") => {
            // The broker's own confinement, then the one command of `fcntl`
            // it may make, and one it may not.
            let _ = program::confine();
            if atomos_syscall::io::fcntl_getfd(std::io::stdout()).is_ok() {
                let _ = writeln!(std::io::stdout(), "F_GETFD ran");
            }
            if atomos_syscall::fs::fcntl_getfl(std::io::stdout()).is_ok() {
                let _ = writeln!(std::io::stdout(), "F_GETFL ran");
            }
            ExitCode::SUCCESS
        }
        Some(landlock @ ("landlocked" | "unlandlocked")) => {
            let laid = layers::forbid_privileges().and_then(|()| {
                if landlock == "landlocked" {
                    layers::restrict_access(&[])
                } else {
                    Ok(())
                }
            });
            let said = match laid.map(|()| std::fs::File::open("/etc/hostname")) {
                Err(error) => format!("layer {}", atomos_error::said(&error)),
                Ok(Ok(_)) => "opened".to_owned(),
                Ok(Err(error)) => format!("refused {}", error.raw_os_error().unwrap_or(-1)),
            };
            let _ = writeln!(std::io::stdout(), "{said}");
            ExitCode::SUCCESS
        }
        Some(confined @ ("mapping" | "unfiltered")) => mapped(confined == "mapping"),
        _ => ExitCode::from(91),
    }
}

/// Under the broker's own confinement -- or, not `filtered`, every layer
/// of it but its filter --, what came of the mapping its argument names by
/// its word (`atomos_confinement::runnable::Asked`): what the kernel made,
/// or why it refused it, said on standard output. The broker holds no
/// file it could map: an `executable` mapping is new memory.
#[expect(
    clippy::disallowed_methods,
    reason = "the confined probe's answer goes on its standard output, which the test reads (CONTRIBUTING.md §6b)"
)]
fn mapped(filtered: bool) -> ExitCode {
    // Confined for good, or never returns.
    let laid = if filtered {
        let _ = program::confine();
        Ok(())
    } else {
        layers::all_but_the_filter(&program::limits(), &[])
    };
    let word = std::env::args().nth(1).unwrap_or_default();
    let said = match (laid, atomos_confinement::runnable::Asked::named(&word)) {
        (Err(error), _) => format!("layer {}", atomos_error::said(&error)),
        (Ok(()), None) => format!("unknown action {word:?}"),
        (Ok(()), Some(asked)) => asked.said(None),
    };
    let _ = writeln!(std::io::stdout(), "{said}");
    ExitCode::SUCCESS
}

/// The broker's program, its descriptors limited first to [`LIMITED`], as
/// its unit's `LimitNOFILE=` limits them: its status.
#[expect(
    clippy::disallowed_methods,
    reason = "the broker played writes its journal to its standard error, as the program does (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn limited() -> ExitCode {
    let limited = Rlimit {
        current: Some(LIMITED),
        maximum: Some(LIMITED),
    };
    if setrlimit(Resource::Nofile, limited).is_err() {
        return ExitCode::from(99);
    }
    let Some(controller) = atomos_syscall::io::take_inherited(&[program::CONTROLLER_VARIABLE])
        .ok()
        .and_then(|mut handed| handed.named(program::CONTROLLER_VARIABLE))
    else {
        return ExitCode::from(90);
    };
    let prepared = program::Prepared::of(controller);
    let descriptors = program::confine();
    ExitCode::from(program::serve(
        prepared,
        descriptors,
        &mut std::io::stderr(),
    ))
}

/// The root of a user namespace, process 1 of a PID namespace of its own:
/// its `/proc` mounted again as a unit's `ProtectProc=invisible` mounts
/// it, itself made undumpable, and the launcher run as its child without a
/// capability -- to whom process 1 is then hidden, as hidepid= hides
/// whatever its viewer may not trace (proc(5), ptrace(2)'s access mode
/// check). The launcher's status.
fn hiding() -> ExitCode {
    let hidden = atomos_testkit::run::command("mount")
        .args(["-o", "remount,hidepid=invisible", "/proc"])
        .status()
        .is_ok_and(|status| status.success());
    if !hidden || layers::forbid_privileges().is_err() {
        return ExitCode::from(95);
    }
    let launched = std::env::current_exe().and_then(|this| {
        atomos_testkit::run::command(this)
            .env(ROLE, "hidden")
            .status()
    });
    launched.map_or(ExitCode::from(96), |status| {
        ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(97),
        )
    })
}

/// The launcher of a system bus run, every capability dropped first,
/// where the machine's processes may be hidden from it. Its status.
#[expect(
    clippy::disallowed_methods,
    reason = "the launcher played writes its journal to its standard error, as the program does (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn hidden() -> ExitCode {
    if layers::drop_capabilities().is_err() {
        return ExitCode::from(98);
    }
    let (listener, _) = UnixStream::pair().expect("a pair");
    ExitCode::from(atomos_bus::launcher::run(
        atomos_bus::launcher::Launch {
            bus: atomos_bus::launcher::Bus::System,
            monitored: false,
        },
        OwnedFd::from(listener),
        Path::new(env!("CARGO_BIN_EXE_atomos-bus")),
        atomos_bus::launcher::Places::machine(),
        &mut std::io::stderr(),
        &mut atomos_journal::notify::Systemd::default(),
    ))
}

/// The launcher of a person's bus run on a listening socket of its own
/// with no broker there to start, from its one thread, as the program
/// runs it. Its status.
#[expect(
    clippy::disallowed_methods,
    reason = "the launcher played writes its journal to its standard error, as the program does (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn unstarted() -> ExitCode {
    let directory = atomos_testkit::shallow::directory("unstarted").expect("a directory");
    let listener = UnixListener::bind(directory.path().join("bus")).expect("listening");
    ExitCode::from(atomos_bus::launcher::run(
        atomos_bus::launcher::Launch {
            bus: atomos_bus::launcher::Bus::Session { person: 1000 },
            monitored: false,
        },
        OwnedFd::from(listener),
        Path::new("/nonexistent/atomos-bus"),
        atomos_bus::launcher::Places::machine(),
        &mut std::io::stderr(),
        &mut atomos_journal::notify::Systemd::default(),
    ))
}

/// The authentication of this process's user, `BEGIN` and a `Hello`, as a
/// client sends them in one write.
fn greeting_and_hello() -> Vec<u8> {
    let uid = atomos_syscall::process::getuid().as_raw();
    let mut bytes = format!(
        "\0AUTH EXTERNAL {}\r\nBEGIN\r\n",
        atomos_hexadecimal::encode(uid.to_string())
    )
    .into_bytes();
    bytes.extend(
        bus_call("Hello", Vec::new())
            .encode(NonZeroU32::MIN)
            .expect("a Hello"),
    );
    bytes
}

// ---------------------------------------------------------------------------
// The launched bus.
// ---------------------------------------------------------------------------

/// The environment the parts are started with: the part, and where a
/// measurement of coverage counts them.
fn environment(role: &str) -> Vec<OsString> {
    let mut environment = vec![OsString::from(format!("{ROLE}={role}"))];
    environment.extend(program::environment());
    environment
}

/// A bus launched as systemd launches it: `systemd-socket-activate`
/// listening on the bus's socket, which starts the launcher -- this
/// binary, as `launcher` -- at the first connection, with the socket as
/// `LISTEN_FDS` names it, on a machine of the test's: its directory's
/// `machine`, whose `/proc` is the machine's own and whose policy and
/// accounts the test writes.
struct Launched {
    /// The launcher, once `systemd-socket-activate` became it.
    child: Child,
    /// The directory of its socket, and of its machine.
    directory: atomos_testkit::shallow::Directory,
    /// What the launcher says, line by line.
    said: mpsc::Receiver<String>,
    /// Every line it said so far.
    heard: Vec<String>,
}

impl Launched {
    /// A bus of `arguments` -- the launcher's -- listening; nothing started
    /// yet but the socket. A person's bus has no service files, and no
    /// system bus to ask.
    fn start(arguments: &[&str]) -> Self {
        Self::on(arguments, &[])
    }

    /// The same, on a machine that holds `files`, each by its path under
    /// the machine's root and its text.
    fn on(arguments: &[&str], files: &[(&str, &str)]) -> Self {
        let directory = atomos_testkit::shallow::directory("launched").expect("a directory");
        let machine = directory.path().join("machine");
        for (path, text) in files {
            let path = machine.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("its directory");
            std::fs::write(path, text).expect("written");
        }
        let services = directory.path().join("services");
        std::fs::create_dir(&services).expect("an empty directory of service files");
        Self::starting(directory, arguments, &services, atomos_testkit::bus::CLOSED)
    }

    /// A bus of `arguments` listening in `directory`, on the machine whose
    /// root is its `machine` -- empty but for what the test wrote there --,
    /// a person's bus's service files in `services` and its system bus at
    /// `system_bus`.
    fn starting(
        directory: atomos_testkit::shallow::Directory,
        arguments: &[&str],
        services: &Path,
        system_bus: &str,
    ) -> Self {
        let machine = directory.path().join("machine");
        std::fs::create_dir_all(&machine).expect("the machine's root");
        let mut command = atomos_testkit::run::orphanless("systemd-socket-activate");
        command
            .arg(format!(
                "--listen={}",
                directory.path().join("bus").display()
            ))
            .arg("--fdname=dbus");
        for variable in environment("launcher") {
            command.arg(format!("--setenv={}", variable.to_string_lossy()));
        }
        command.arg(format!("--setenv={MACHINE}={}", machine.display()));
        command
            .arg(format!("--setenv={SERVICES}={}", services.display()))
            .arg(format!("--setenv={SYSTEM_BUS}={system_bus}"));
        command
            .arg("--")
            .arg(std::env::current_exe().expect("this binary"))
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("systemd-socket-activate");
        let stderr = child.stderr.take().expect("its standard error");
        let (says, said) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { return };
                if says.send(line).is_err() {
                    return;
                }
            }
        });
        let mut launched = Self {
            child,
            directory,
            said,
            heard: Vec::new(),
        };
        launched.heard_line("Listening on");
        launched
    }

    /// The bus's socket.
    fn path(&self) -> PathBuf {
        self.directory.path().join("bus")
    }

    /// `text` written to the machine's file at `path`, under its root.
    fn write(&self, path: &str, text: &str) {
        std::fs::write(self.directory.path().join("machine").join(path), text).expect("written");
    }

    /// Its address.
    fn address(&self) -> String {
        format!("unix:path={}", self.path().display())
    }

    /// A connection to it, greeted: the first starts the launcher.
    fn connect(&self) -> Connection {
        Connection::open(&self.address(), PATIENCE)
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
    }

    /// Waits until the launcher said a line holding `words`: the line.
    fn heard_line(&mut self, words: &str) -> String {
        if let Some(line) = self.heard.iter().find(|line| line.contains(words)) {
            return line.clone();
        }
        let until = Instant::now() + PATIENCE;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.said.recv_timeout(left) {
                Ok(line) => {
                    self.heard.push(line.clone());
                    if line.contains(words) {
                        return line;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("{words:?} not said within {PATIENCE:?}: {:?}", self.heard)
                }
            }
        }
    }

    /// How the launcher ended, within the test's patience: waited for on
    /// its pidfd, which the kernel makes readable once it ends.
    fn ended(&mut self) -> std::process::ExitStatus {
        let ended = atomos_testkit::processes::ended_within(self.child.id(), PATIENCE)
            .expect("its end waited for");
        assert!(ended, "the launcher did not end: {:?}", self.heard);
        self.child.wait().expect("its status")
    }
}

impl Drop for Launched {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A call of the bus's `member` with `body`.
fn bus_call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The bus's own process, as the bus says it.
fn broker_pid(connection: &mut Connection) -> u32 {
    let answer = connection
        .call(
            &bus_call(
                "GetConnectionUnixProcessID",
                vec!["org.freedesktop.DBus".into()],
            ),
            PATIENCE,
        )
        .expect("the bus's process");
    match answer.body().expect("a body") {
        [Value::Uint32(pid)] => *pid,
        other => panic!("{other:?}"),
    }
}

/// A pidfd of process `pid`.
fn pidfd(pid: u32) -> OwnedFd {
    atomos_syscall::process::pidfd_open(
        atomos_syscall_process::process::Pid::from_raw(i32::try_from(pid).expect("a pid"))
            .expect("a pid"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("its pidfd")
}

/// Whether the process `pidfd` names ends within the test's patience: its
/// pidfd readable, as the kernel makes it once the process ended.
fn ends(pidfd: &OwnedFd) -> bool {
    atomos_testkit::peers::readable(pidfd, Timeout::Answer)
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

/// Requirement: the program answers real clients as the broker's core
/// answered them, which `dbus-daemon` answered alike (decision 0228).
/// Technique: replay. Oracle: the clients' recorded conversations
/// (`tests/golden/transcripts/`), the instance's own values -- the user the
/// client authenticates as, the GUID the bus drew -- put in.
fn every_client_s_transcript_is_answered_by_the_launched_bus_byte_for_byte() -> Result<(), Failed> {
    let own = atomos_syscall::process::getuid().as_raw();
    for name in KEPT {
        let text = std::fs::read_to_string(transcript::golden(name)).expect("the transcript");
        let recorded = transcript::Transcript::read(&text);
        let client = replaced(
            &recorded.client,
            atomos_hexadecimal::encode(recorded.uid.to_string()).as_bytes(),
            atomos_hexadecimal::encode(own.to_string()).as_bytes(),
        );
        let launched = Launched::start(&["session", PERSON]);
        let mut socket = Uninterrupted::new(
            UnixStream::connect(launched.path()).expect("connected"),
            PATIENCE,
        );
        socket.write_all(&client).expect("the client's bytes");
        let mut written = vec![0_u8; recorded.bus.len()];
        socket
            .read_exact(&mut written)
            .map_err(|error| format!("{name}: {}", atomos_error::said(&error)))?;
        // The GUID the bus drew, said on the line that ends authentication,
        // in place of the one the recording's bus had.
        let ok = String::from_utf8_lossy(&written);
        let guid = ok
            .split("OK ")
            .nth(1)
            .and_then(|rest| rest.get(..32))
            .ok_or_else(|| format!("{name}: no OK line: {ok:?}"))?
            .to_owned();
        let expected = replaced(
            &recorded.bus,
            Guid::new([0x5a; 16]).to_string().as_bytes(),
            guid.as_bytes(),
        );
        if atomos_hexadecimal::encode(&written) != atomos_hexadecimal::encode(&expected) {
            return Err(format!("{name}: {}\n{written:?}\n{expected:?}", recorded.shows).into());
        }
    }
    Ok(())
}

/// `bytes` with every `from` in it replaced by `to`.
fn replaced(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.starts_with(from) {
            out.extend_from_slice(to);
            rest = &rest[from.len()..];
        } else {
            out.push(rest[0]);
            rest = &rest[1..];
        }
    }
    out
}

/// Requirement: one life -- the launcher's end ends the broker (roadmap
/// M22.37). Technique: state transition. Oracle: the kernel's word on the
/// broker's process (its pidfd readable once it ended).
fn the_launcher_s_end_ends_the_broker() -> Result<(), Failed> {
    let mut launched = Launched::start(&["session", PERSON]);
    let mut connection = launched.connect();
    let broker = pidfd(broker_pid(&mut connection));
    launched.child.kill().expect("the launcher killed");
    let _ = launched.child.wait();
    if !ends(&broker) {
        return Err("the broker outlived its launcher".into());
    }
    match connection.call(&bus_call("GetId", Vec::new()), PATIENCE) {
        Err(ConnectionError::Closed) => Ok(()),
        other => Err(format!("the connection lived on: {other:?}").into()),
    }
}

/// Requirement: one life -- the broker's end ends the launcher, which says
/// so and ends for its unit to start the bus again. Technique: state
/// transition. Oracle: the launcher's status, sysexits(3)'s `EX_SOFTWARE`.
fn the_broker_s_end_ends_the_launcher_and_is_said() -> Result<(), Failed> {
    let mut launched = Launched::start(&["session", PERSON]);
    let mut connection = launched.connect();
    let broker = broker_pid(&mut connection);
    atomos_syscall_process::process::kill_process(
        atomos_syscall_process::process::Pid::from_raw(i32::try_from(broker).expect("a pid"))
            .expect("a pid"),
        atomos_syscall_process::process::Signal::KILL,
    )
    .expect("the broker killed");
    let status = launched.ended();
    let said = launched.heard_line("the bus's broker ended");
    if status.code() != Some(i32::from(atomos_bus::launcher::BROKER_ENDED)) {
        return Err(format!("the launcher ended {status}: {said}").into());
    }
    Ok(())
}

/// Requirement: `SIGHUP` and `ReloadConfig` make the launcher compile the
/// policy again and hand it over, as `dbus-daemon(1)` reloads on both.
/// Technique: state transition. Oracle: dbus-daemon(1), "SIGHUP" and
/// `ReloadConfig`; the call answered once the broker has the policy.
fn a_sighup_and_a_reload_config_compile_the_policy_again() -> Result<(), Failed> {
    let mut launched = Launched::start(&["system", "--monitored"]);
    let mut connection = launched.connect();
    launched.heard_line("the system bus is served by its broker, monitored by Permitted");
    connection
        .call(&bus_call("ReloadConfig", Vec::new()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    launched.heard_line("compiled again, as ReloadConfig asked");
    atomos_syscall_process::process::kill_process(
        atomos_syscall_process::process::Pid::from_raw(
            i32::try_from(launched.child.id()).expect("a pid"),
        )
        .expect("a pid"),
        atomos_syscall_process::process::Signal::HUP,
    )
    .expect("SIGHUP sent");
    launched.heard_line("compiled again, as SIGHUP asked");
    connection
        .call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    atomos_syscall_process::process::kill_process(
        atomos_syscall_process::process::Pid::from_raw(
            i32::try_from(launched.child.id()).expect("a pid"),
        )
        .expect("a pid"),
        atomos_syscall_process::process::Signal::TERM,
    )
    .expect("SIGTERM sent");
    let status = launched.ended();
    launched.heard_line("the bus is stopped");
    if status.code() != Some(0) {
        return Err(format!("SIGTERM ended the launcher {status}").into());
    }
    Ok(())
}

/// The file of the machine's system bus policy the tests write.
const POLICY_FILE: &str = "etc/dbus-1/system.d/test.conf";

/// A policy file that lets this process's user own [`TRACED`] and `verdict`
/// -- `allow` or `deny` -- every call to it, the rule at its line 6.
fn traced_policy(verdict: &str) -> String {
    let uid = atomos_syscall::process::getuid().as_raw();
    format!(
        "<busconfig>\n  <policy user=\"{uid}\">\n    <allow own=\"{name}\"/>\n  </policy>\n  \
         <policy context=\"default\">\n    <{verdict} send_destination=\"{name}\"/>\n  \
         </policy>\n</busconfig>\n",
        name = TRACED.word()
    )
}

/// A call of `member` to [`TRACED`], whose answer is waited for.
fn traced_call(member: &str) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| call.with_interface(TRACED))
        .and_then(|call| call.with_destination(TRACED.word()))
        .expect("a call")
}

/// Verifies: REQ-PERM-115. Technique: state transition, the machine's file written three times. Oracle: dbus-daemon(1), `<policy>` and "ReloadConfig": what the file allows passes, what it denies is refused `AccessDenied` naming the file's line, and a configuration that cannot be read keeps the last.
/// The launcher compiles the machine's files into the policy the broker judges
/// every call by, and a reload compiles them again; a file that no longer
/// compiles leaves the policy that was, and the reload is refused with why
/// (roadmap M22.37; decision 0228's amendment).
fn the_machine_s_files_are_the_policy_the_broker_judges_by_and_a_reload_compiles_them_again()
-> Result<(), Failed> {
    let said = |error: ConnectionError| atomos_error::said(&error);
    let mut launched = Launched::on(
        &["system"],
        &[
            (POLICY_FILE, &traced_policy("allow")),
            (
                "etc/dbus-1/system.d/limits.conf",
                "<busconfig>\n  <limit name=\"max_replies_per_connection\">128</limit>\n</busconfig>\n",
            ),
        ],
    );
    let mut service = launched.connect();
    // What the compiler sets aside is said where it is compiled, as the
    // first connection starts the launcher.
    launched.heard_line(
        "/etc/dbus-1/system.d/limits.conf, line 2: the limit max_replies_per_connection is set aside",
    );
    service.request_name(TRACED, 0, PATIENCE).map_err(said)?;
    let mut client = launched.connect();
    // Allowed: the call reaches the service, which answers it.
    let serial = client
        .send(&traced_call("Allowed"), PATIENCE)
        .map_err(said)?;
    let call = loop {
        let came = service
            .receive(PATIENCE)
            .map_err(said)?
            .ok_or("no call came")?;
        if came.member().is_some_and(|member| **member == *"Allowed") {
            break came;
        }
    };
    let reply = Message::method_return(&call).expect("a reply");
    service.send(&reply, PATIENCE).map_err(said)?;
    loop {
        let came = client
            .receive(PATIENCE)
            .map_err(said)?
            .ok_or("no answer came")?;
        if came.reply_serial() == Some(serial) {
            break;
        }
    }
    // Denied once the file says so and the bus compiles it again.
    launched.write(POLICY_FILE, &traced_policy("deny"));
    client
        .call(&bus_call("ReloadConfig", Vec::new()), PATIENCE)
        .map_err(said)?;
    let denied = |client: &mut Connection| match client.call(&traced_call("Denied"), PATIENCE) {
        Err(ConnectionError::Refused { name, text })
            if name == "org.freedesktop.DBus.Error.AccessDenied" =>
        {
            Ok(text)
        }
        other => Err(format!("a call the file denies: {other:?}")),
    };
    let text = denied(&mut client)?;
    let place = format!("/{POLICY_FILE}, line 6");
    if !text.contains(&place) {
        return Err(format!("the refusal names no rule's place: {text}").into());
    }
    // A file that no longer compiles: the reload refused, the policy kept.
    launched.write(
        POLICY_FILE,
        "<busconfig>\n  <policy at_console=\"true\"/>\n</busconfig>\n",
    );
    match client.call(&bus_call("ReloadConfig", Vec::new()), PATIENCE) {
        Err(ConnectionError::Refused { name, text })
            if name == "org.freedesktop.DBus.Error.Failed"
                && text.contains(&format!("/{POLICY_FILE}, line 2")) => {}
        other => return Err(format!("a reload of a file that does not compile: {other:?}").into()),
    }
    launched
        .heard_line("is not taken, and the bus keeps the one it has: its policy does not compile");
    denied(&mut client)?;
    Ok(())
}

/// Verifies: REQ-PERM-115. Technique: breaker -- a refused rule in the machine's file. Oracle: the status `EX_CONFIG` of sysexits(3) and the journal's line.
/// A launcher whose machine's policy does not compile stops before its broker
/// starts, and says the file, the line and why (roadmap M22.37: one compiler,
/// which the launcher runs at its start).
fn a_launcher_whose_policy_does_not_compile_refuses_to_start_and_names_the_line()
-> Result<(), Failed> {
    let mut launched = Launched::on(
        &["system"],
        &[(
            POLICY_FILE,
            "<busconfig>\n  <policy context=\"default\">\n    <allow eavesdrop=\"true\"/>\n  \
             </policy>\n</busconfig>\n",
        )],
    );
    // The first connection starts the launcher, which ends unstarted.
    let _ = Connection::open(&launched.address(), PATIENCE);
    let status = launched.ended();
    let line = launched.heard_line("does not compile");
    if status.code() != Some(i32::from(atomos_bus::launcher::POLICY_REFUSED))
        || !line.contains(&format!(
            "/{POLICY_FILE}, line 3, column 5: eavesdrop is refused"
        ))
    {
        return Err(format!("{status}: {line}").into());
    }
    Ok(())
}

/// Requirement: a connection whose process ends between its connect and
/// its `Hello` is refused alone, and the bus serves the next (decision
/// 0228, CVE-2026-16730's rule). Technique: breaker -- the client is gone
/// before the bus could judge it. Oracle: the bus's journal names the
/// refusal; the next connection is greeted.
fn a_client_whose_process_ends_before_hello_is_refused_alone() -> Result<(), Failed> {
    let mut launched = Launched::start(&["session", PERSON]);
    // The first connection starts the launcher, and is greeted.
    let mut first = launched.connect();
    // A client that says Hello and exits, its socket held on by its child,
    // while the launcher is stopped: the broker accepts it and hands it
    // over, and the launcher, continued, judges a process that is gone and
    // reaped, on a connection that is still open.
    let stopped = atomos_syscall_process::process::Pid::from_raw(
        i32::try_from(launched.child.id()).expect("a pid"),
    )
    .expect("a pid");
    atomos_syscall_process::process::kill_process(
        stopped,
        atomos_syscall_process::process::Signal::STOP,
    )
    .expect("the launcher stopped");
    let gone = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
        .env(ROLE, "gone")
        .arg(launched.path())
        .status()
        .expect("the client ran");
    atomos_syscall_process::process::kill_process(
        stopped,
        atomos_syscall_process::process::Signal::CONT,
    )
    .expect("the launcher continued");
    assert!(gone.success(), "{gone}");
    let refused = launched.heard_line("who it is could not be settled");
    if !refused.contains(":1.2") {
        return Err(format!("another connection was refused: {refused}").into());
    }
    let mut next = launched.connect();
    next.call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    first
        .call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    Ok(())
}

/// Requirement: the broker confines itself -- its seccomp filter, no new
/// privileges, no capability (roadmap M22.37, research §3). Technique:
/// inspection of the running process. Oracle: the kernel's
/// `/proc/<pid>/status` (proc(5): `Seccomp: 2` is filter mode).
fn the_launched_broker_runs_confined() -> Result<(), Failed> {
    let launched = Launched::start(&["session", PERSON]);
    let mut connection = launched.connect();
    let pid = broker_pid(&mut connection);
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("its status");
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map_or_else(String::new, |value| value.trim().to_owned())
    };
    let read = (field("Seccomp:"), field("NoNewPrivs:"), field("CapEff:"));
    if read
        != (
            "2".to_owned(),
            "1".to_owned(),
            "0000000000000000".to_owned(),
        )
    {
        return Err(format!("the broker's status says {read:?}").into());
    }
    Ok(())
}

/// Requirement: the broker's filter lets `fcntl` run only to read a
/// descriptor's own flags (`F_GETFD`, the standard library's check), and
/// ends the process at any other command: every socket it reads comes to
/// it not blocking, made so by its launcher (decision 0139). Technique:
/// breaker with its control, in one confined process. Oracle: seccomp(2)
/// -- `SECCOMP_RET_KILL_PROCESS` ends the process by `SIGSYS`.
fn the_broker_s_filter_lets_fcntl_read_a_descriptor_s_own_flags_alone() -> Result<(), Failed> {
    let output = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
        .env(ROLE, "filtered")
        .output()
        .expect("ran");
    let said = String::from_utf8_lossy(&output.stdout);
    if said.trim() != "F_GETFD ran" || output.status.signal() != Some(Signal::SYS.as_raw()) {
        return Err(format!("{}: {said}", output.status).into());
    }
    Ok(())
}

/// Verifies: REQ-PERM-293. Technique: fault-injection. Oracle: mmap(2),
/// seccomp(2) -- the filter's `SIGSYS`.
///
/// The broker taken over by what a client sends maps no memory it can
/// run: under its own confinement new memory mapped to be read and written
/// runs -- its allocator's way, as its work maps --, while new memory
/// mapped to be run ends it by `SIGSYS`, nothing said. The broker holds no file it could map -- its
/// sockets alone, and Landlock opens none --, so what it would run is new
/// memory. The control: every layer of the broker's but its filter, where
/// the kernel lets it. Memory made runnable after it was mapped is
/// refused by the filter too, but asked of no kernel until the owner
/// grants `mprotect(2)` its place (mpr-1).
fn the_broker_s_filter_lets_it_map_no_memory_it_can_run_and_without_it_the_kernel_does()
-> Result<(), Failed> {
    let exited = (Some(0), None);
    let ended_by_its_filter = (None, Some(Signal::SYS.as_raw()));
    for (role, action, answer, ended) in [
        ("mapping", "written", "mapped", exited),
        ("mapping", "executable", "", ended_by_its_filter),
        ("unfiltered", "executable", "mapped", exited),
    ] {
        let output = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
            .env(ROLE, role)
            .arg(action)
            .output()
            .expect("ran");
        let said = String::from_utf8_lossy(&output.stdout);
        if said.trim() != answer || (output.status.code(), output.status.signal()) != ended {
            return Err(format!("{action} as {role}: {}: {said}", output.status).into());
        }
    }
    Ok(())
}

/// Requirement: the broker's Landlock layer grants no path. Technique:
/// breaker with its control. Oracle: landlock(7) -- a domain that handles
/// every right of the file system and grants none refuses `open(2)` with
/// `EACCES`.
fn landlock_refuses_a_file_under_the_broker_s_layer_and_without_it_the_file_opens()
-> Result<(), Failed> {
    let said = |role: &str| {
        let output = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
            .env(ROLE, role)
            .output()
            .expect("ran");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    };
    let (landlocked, unlandlocked) = (said("landlocked"), said("unlandlocked"));
    if landlocked
        != format!(
            "refused {}",
            atomos_syscall_process::Errno::ACCESS.raw_os_error()
        )
        || unlandlocked != "opened"
    {
        return Err(format!("landlocked: {landlocked}; without: {unlandlocked}").into());
    }
    Ok(())
}

/// The test playing the launcher: the broker (this binary as `traced`, or
/// the broker's program) started with its controller, authenticated, and
/// told a session bus listening in `directory`.
struct Played {
    helper: Option<Helper>,
    traced: Option<trace::Traced>,
    controller: PeerConnection,
    directory: atomos_testkit::shallow::Directory,
}

impl Played {
    /// The broker's program, or this binary as the broker traced where
    /// `traced`, told a bus of `policy`, its journal in `journal` where one
    /// is given.
    fn start(traced: bool, policy: Configuration, journal: Option<&std::fs::File>) -> Self {
        let run = if traced { Run::Traced } else { Run::Program };
        Self::launched(run, policy, journal)
    }

    /// This binary as the broker's program, its descriptors limited to
    /// [`LIMITED`], told a bus of `policy`, its journal in `journal`.
    fn limited(policy: Configuration, journal: &std::fs::File) -> Self {
        Self::launched(Run::Limited, policy, Some(journal))
    }

    /// The broker run as `run` says, told a bus of `policy`, its journal in
    /// `journal` where one is given.
    #[expect(
        clippy::disallowed_methods,
        reason = "the test's own standard error, handed to the broker as its journal's stream where no file is given: a channel handed to a child (CONTRIBUTING.md §6b); the test starts the broker, the bus's supervised child and no helper, by the launcher as the bus does (decision 0350)"
    )]
    fn launched(run: Run, policy: Configuration, journal: Option<&std::fs::File>) -> Self {
        let directory = atomos_testkit::shallow::directory("played").expect("a directory");
        let listener = UnixListener::bind(directory.path().join("bus")).expect("listening");
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        // Not blocking, as the launcher hands both to the broker.
        listener.set_nonblocking(true).expect("not blocking");
        theirs.set_nonblocking(true).expect("not blocking");
        let standard_error = std::io::stderr();
        let error: BorrowedFd<'_> = journal.map_or(standard_error.as_fd(), |file| file.as_fd());
        let environment: Vec<OsString> = match run {
            Run::Program => program::environment(),
            Run::Traced => environment("traced"),
            Run::Limited => environment("limited"),
        };
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let descriptors: [(BorrowedFd<'_>, RawFd); 2] =
            [(theirs.as_fd(), program::CONTROLLER), (error, 2)];
        let this = std::env::current_exe().expect("this binary");
        let path = if run == Run::Program {
            Path::new(env!("CARGO_BIN_EXE_atomos-bus"))
        } else {
            this.as_path()
        };
        let program = Program {
            path,
            arguments: atomos_bus::command_line::WORDS,
            descriptors: &descriptors,
            environment: &environment,
        };
        let (helper, traced) = if run == Run::Traced {
            (None, Some(trace::traced(&program).expect("traced")))
        } else {
            (Some(Helper::start(&program).expect("the broker")), None)
        };
        drop(theirs);
        let mut controller =
            PeerConnection::accept(OwnedFd::from(ours), Guid::new([3; 16]), PATIENCE)
                .expect("the broker authenticated");
        let start = Command::Start {
            listener: OwnedFd::from(listener),
            guid: Guid::new([4; 16]),
            machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            configuration: policy,
        };
        controller
            .send(&start.message().expect("Start"), PATIENCE)
            .expect("told");
        Self {
            helper,
            traced,
            controller,
            directory,
        }
    }

    /// The bus's address.
    fn address(&self) -> String {
        format!("unix:path={}", self.directory.path().join("bus").display())
    }

    /// The broker's next report.
    fn report(&mut self) -> Report {
        let message = self
            .controller
            .receive(PATIENCE)
            .expect("the controller")
            .expect("a report in time");
        Report::read(message).expect("a report of the set")
    }

    /// `command` sent to the broker.
    fn tell(&mut self, command: Command) {
        self.controller
            .send(&command.message().expect("a command"), PATIENCE)
            .expect("told");
    }

    /// A client connected, its greeting and `Hello` sent in one write, and
    /// judged as of a unit: its socket, what the bus answers it unread.
    fn greeted(&mut self) -> UnixStream {
        let mut socket = UnixStream::connect(self.directory.path().join("bus")).expect("connected");
        socket.write_all(&greeting_and_hello()).expect("greeted");
        let Report::Connected { peer, .. } = self.report() else {
            panic!("no connection reported")
        };
        self.tell(Command::Identified {
            peer,
            identity: Identity {
                unit: Some(Placement {
                    slices: vec!["system.slice".to_owned()],
                    unit: "atomos-example.service".to_owned(),
                }),
            },
        });
        socket
    }

    /// A client connected and judged as of `unit`: greeted.
    fn joined(&mut self, unit: &str) -> Connection {
        let address = self.address();
        let opening = std::thread::spawn(move || Connection::open(&address, PATIENCE));
        let Report::Connected { peer, .. } = self.report() else {
            panic!("no connection reported")
        };
        self.tell(Command::Identified {
            peer,
            identity: Identity {
                unit: Some(Placement {
                    slices: vec!["system.slice".to_owned()],
                    unit: unit.to_owned(),
                }),
            },
        });
        opening
            .join()
            .expect("the client's thread")
            .expect("greeted once judged")
    }
}

/// How the broker runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    /// Its program.
    Program,
    /// This binary as the broker, traced.
    Traced,
    /// This binary as the broker's program, its descriptors limited to
    /// [`LIMITED`].
    Limited,
}

/// A session bus's configuration, its policy the session bus's defaults.
fn session() -> Configuration {
    Configuration {
        monitoring: Monitoring::Refused,
        policy: Policy::of(Scope::Session),
        limits: Limits::session(),
        activatable: BTreeSet::new(),
    }
}

/// A configuration whose policy lets no connection own a name it does
/// not grant -- none: the system bus's defaults.
fn refusing() -> Configuration {
    Configuration {
        policy: Policy::of(Scope::System),
        ..session()
    }
}

/// Requirement: the broker's list of system calls is its work's trace
/// (decision 0139). Technique: trace. Oracle: the kernel's seccomp
/// listener, every call the confined broker made while it served a client
/// -- greeted, a name owned, a broadcast, a process's descriptor passed,
/// the policy compiled again, a client that reads no more let go -- and
/// ended with its launcher.
///
/// Whatever the work comes to, the broker ends by itself, its launcher's
/// end closed, and is waited for, and what its journal says goes with a
/// failure: a step that failed is said with the broker's own word on it --
/// which connection it ended or let go, and why -- not with the broker
/// killed before it could say it (the captures of 2026-12-27 held only
/// "the bus closed the connection").
fn the_broker_s_list_is_the_trace_of_its_work() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::start(true, session(), Some(&journal.file));
    let worked = traced_work(&mut played);
    let Played {
        traced, controller, ..
    } = played;
    let mut traced = traced.ok_or("traced")?;
    // The broker ends itself once its launcher's end closes, and is
    // waited for: its last calls -- the journal's line, its exit -- are in
    // the trace.
    drop(controller);
    // Waited for whatever the work came to; a wait that fails goes with
    // the work's failure, never in its place.
    let ended = traced
        .helper()
        .wait_within(PATIENCE)
        .map_err(|error| atomos_error::said(&error));
    let said = journal.text();
    if let Err(why) = worked {
        let ended = match &ended {
            Ok(ended) => format!("ended {ended:?}"),
            Err(why) => format!("could not be waited for: {why}"),
        };
        return Err(format!("{why}; the broker {ended}, its journal: {said:?}").into());
    }
    let ended = ended?;
    if ended != Some(atomos_syscall::process::ChildStatus::Exited(0)) {
        return Err(format!("the traced broker ended {ended:?}, its journal: {said:?}").into());
    }
    let trace = traced
        .finish(PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    let made: Vec<SystemCall> = trace
        .after_confinement()
        .map_err(|error| atomos_error::said(&error))?
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let list =
        AllowList::read(program::SYSTEM_CALLS).map_err(|error| atomos_error::said(&error))?;
    // The list file held to the trace: the list it makes, written as a list
    // is, and where it is not, why (`AllowList::unlike`).
    atomos_testkit::golden::held_by(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE),
        list.regenerated(&made).to_string(),
        |golden| {
            AllowList::unlike(&String::from_utf8_lossy(golden), &made)
                .unwrap_or_else(|error| Some(atomos_error::said(&error)))
                .map(Judged::Differs)
        },
    );
    Ok(())
}

/// The traced broker's work, every kind of it, each step said by name where
/// it fails.
fn traced_work(played: &mut Played) -> Result<(), String> {
    let mut client = played.joined("atomos-example.service");
    client
        .request_name(TRACED, 0, PATIENCE)
        .map_err(at("the name asked for"))?;
    client
        .call(
            &bus_call(
                "AddMatch",
                vec![format!("type='signal',interface='{TRACED}'").into()],
            ),
            PATIENCE,
        )
        .map_err(at("the match added"))?;
    let signal = Message::signal("/a", TRACED, "Said").expect("a signal");
    client
        .send(&signal, PATIENCE)
        .map_err(at("the signal sent"))?;
    client
        .call(
            &bus_call("GetConnectionCredentials", vec![TRACED.word().into()]),
            PATIENCE,
        )
        .map_err(at("the credentials asked for"))?;
    let reload = bus_call("ReloadConfig", Vec::new());
    client
        .send(&reload, PATIENCE)
        .map_err(at("the reload asked for"))?;
    let Report::ReloadAsked = played.report() else {
        return Err("no reload asked".into());
    };
    // The policy compiled again, the system bus's defaults, lets nobody
    // own a name: a request refused, which the journal says.
    played.tell(Command::Configure(Configuration {
        policy: Policy::of(Scope::System),
        ..session()
    }));
    client
        .call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(at("the bus's ID asked for"))?;
    if client.request_name(WITHHELD, 0, PATIENCE).is_ok() {
        return Err("a name the policy keeps was owned".into());
    }
    // A message of 2 MiB, past the C library's threshold of a mapping of
    // its own, to the client's own rule, and read back.
    let large = Message::signal("/a", TRACED, "Large")
        .and_then(|signal| signal.with_body(vec!["x".repeat(2 << 20).into()]))
        .expect("a large signal");
    client
        .send(&large, PATIENCE)
        .map_err(at("the large signal sent"))?;
    while client
        .receive(PATIENCE)
        .map_err(at("the large signal read back"))?
        .is_some_and(|message| message.member().is_none_or(|member| **member != *"Large"))
    {}
    // A client that shut its own reading: the bus's answer to it is
    // refused, and the bus shuts its reading in turn and lets it go -- the
    // call after, of another client, is answered past that round. Its
    // welcome is read to its end before it shuts, so that the answer is
    // the first thing the bus has to write it (the traced broker, slow
    // under load, once had the welcome's last message still to write, and
    // let the client go before it asked).
    let mut shut = played.joined("atomos-example.service");
    welcomed(&mut shut)?;
    atomos_syscall::net::shutdown_reading(&shut).map_err(|errno| atomos_error::said(&errno))?;
    shut.send(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(at("the call of the client that reads no more"))?;
    client
        .call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(at(
            "the bus's ID asked for past the client that reads no more",
        ))?;
    Ok(())
}

/// `connection`'s welcome read to its end: the bus's `NameAcquired` of its
/// unique name, which the bus writes after `Hello`'s reply -- a message of
/// its own, by a write of its own --, so that nothing of the bus's is on
/// its way to it once this returns. A client that shut its reading before
/// it would have its welcome's write refused, and be let go as one that
/// reads no more before it asked anything.
fn welcomed(connection: &mut Connection) -> Result<(), String> {
    let unique = connection.unique_name().to_string();
    loop {
        let message = connection
            .receive(PATIENCE)
            .map_err(at("the welcome read"))?
            .ok_or("no welcome in time")?;
        let acquired = message
            .member()
            .is_some_and(|member| **member == *"NameAcquired")
            && message.body().ok() == Some(&[Value::from(unique.as_str())][..]);
        if acquired {
            return Ok(());
        }
    }
}

/// Verifies: REQ-PERM-289. Technique: state-transition -- a client that
/// shuts its reading before the bus answers it, beside one that hangs up.
/// Oracle: specification -- unix(7)'s `EPIPE` to the bus's write, and the
/// journal's file.
///
/// The bus lets go a client that reads no more while it has something to
/// write it -- here the answer to its authentication -- and says so with
/// why, naming its user; the client's next write is refused, as "the bus
/// closed the connection"; the bus goes on; a client that hangs up is its own end and
/// said by nobody: the journal holds that one line, and the bus's own end
/// (the broker's trace test met this unsaid, 2026-12-27: its client shut its
/// reading before the welcome's last message was written).
fn a_client_that_reads_no_more_is_let_go_and_said() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    // Its reading shut before it says anything: the bus's first write to
    // it, the answer to its authentication -- which the bus reads and
    // answers before the launcher's verdict, holding only its Hello --, is
    // refused, whenever the bus comes to it.
    let mut deaf = UnixStream::connect(played.directory.path().join("bus"))
        .map_err(|error| atomos_error::said(&error))?;
    atomos_syscall::net::shutdown_reading(&deaf).map_err(|errno| atomos_error::said(&errno))?;
    deaf.write_all(&greeting_and_hello())
        .map_err(|error| atomos_error::said(&error))?;
    let Report::Connected { peer, uid, .. } = played.report() else {
        return Err("no connection reported".into());
    };
    // Let go before any verdict on who it is: its unit is not known.
    let line = format!(
        "<5>[bus-connection-closed] the bus closed the connection {} (unit -, user {uid}): it \
         shut its reading while the bus had something to write it\n",
        peer.unique_name()
    );
    journal_text(&journal, |text| text.contains(&line));
    // The bus shut its own reading before it let go: what the client
    // writes now is refused, as the trace test was told.
    let refused = deaf.write_all(
        &bus_call("GetId", Vec::new())
            .encode(NonZeroU32::MIN.saturating_add(1))
            .expect("a call"),
    );
    if refused.as_ref().map_err(std::io::Error::kind) != Err(std::io::ErrorKind::BrokenPipe) {
        return Err(format!("the client's write after it was let go: {refused:?}").into());
    }
    // The bus goes on; a client that hangs up is said by nobody.
    let mut other = played.joined("atomos-example.service");
    other
        .call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(at("the bus's ID asked for by another"))?;
    drop(other);
    let Played {
        helper, controller, ..
    } = played;
    drop(controller);
    let ended = helper
        .ok_or("the broker")?
        .wait_within(PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    let text = journal.text();
    let ending = "<6>[bus-stopped] the launcher ended, and the bus with it\n";
    if ended != Some(atomos_syscall::process::ChildStatus::Exited(0)) || text != line + ending {
        return Err(format!("the broker ended {ended:?}, its journal: {text:?}").into());
    }
    Ok(())
}

/// What a client's step that failed is said as: the step, and why.
fn at(step: &'static str) -> impl Fn(ConnectionError) -> String {
    move |error| format!("{step}: {}", atomos_error::said(&error))
}

/// Verifies: REQ-PERM-111, REQ-PERM-268. Technique: state-transition.
/// Oracle: specification.
///
/// A policy the launcher hands again is what the next request meets, and
/// the `ReloadConfig` that asked is answered once it is (roadmap M22.37;
/// `dbus-broker` answers it once its launcher has; dbus-daemon(1),
/// `ReloadConfig`); each request the new policy refuses is said once,
/// with its unit, also that of a client that leaves as it asks (decision
/// 0240's `AccessDenied` for a name the policy keeps).
fn a_policy_handed_again_is_what_the_next_request_meets() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    let mut client = played.joined("atomos-example.service");
    client
        .request_name(FIRST, 0, PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    // Two calls to compile it again: the launcher is asked once, until it
    // has handed the policy.
    let reload = bus_call("ReloadConfig", Vec::new());
    let mut serials = Vec::new();
    for _ in 0..2 {
        serials.push(
            client
                .send(&reload, PATIENCE)
                .map_err(|error| atomos_error::said(&error))?,
        );
    }
    let Report::ReloadAsked = played.report() else {
        return Err("no reload asked".into());
    };
    // Not answered before the policy is handed over: a call made after
    // them is answered, and what came by then -- the name's signal --
    // answers no `ReloadConfig`.
    client
        .call(&bus_call("GetId", Vec::new()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    while let Some(came) = client
        .receive(Duration::ZERO)
        .map_err(|error| atomos_error::said(&error))?
    {
        if came
            .reply_serial()
            .is_some_and(|serial| serials.contains(&serial))
        {
            return Err(format!("answered before the policy came: {came:?}").into());
        }
    }
    // The broker's next report is of a connection made after that answer:
    // no second call to compile again came before it.
    let mut quick = played.joined("atomos-quick.service");
    played.tell(Command::Configure(refusing()));
    for serial in serials {
        let answer = client
            .receive(PATIENCE)
            .map_err(|error| atomos_error::said(&error))?
            .ok_or("no answer")?;
        if answer.reply_serial() != Some(serial) {
            return Err(format!("not the answer to ReloadConfig: {answer:?}").into());
        }
    }
    match client.request_name(SECOND, 0, PATIENCE) {
        Err(ConnectionError::Refused { name, .. })
            if name == "org.freedesktop.DBus.Error.AccessDenied" => {}
        other => return Err(format!("the old policy met: {other:?}").into()),
    }
    // A client that asks and leaves at once, its refusal and its end in
    // one round: the refusal is said while the bus still knows its unit.
    quick
        .send(
            &bus_call("RequestName", vec![QUICK.word().into(), 0_u32.into()]),
            PATIENCE,
        )
        .map_err(|error| atomos_error::said(&error))?;
    drop(quick);
    // Each refusal is in the journal, naming the connection's unit: both
    // lines waited for, whole.
    drop(client);
    let refusals = [
        ("atomos-example.service", SECOND),
        ("atomos-quick.service", QUICK),
    ];
    let journal_text = journal_text(&journal, |text| {
        refusals
            .iter()
            .all(|(unit, name)| refusals_said(text, unit, *name) > 0)
    });
    for (unit, name) in refusals {
        let said = refusals_said(&journal_text, unit, name);
        if said != 1 {
            return Err(format!(
                "the refusal of {} is said {said} times with {unit}: {journal_text}",
                name.word()
            )
            .into());
        }
    }
    Ok(())
}

/// How many whole lines of `text` -- each with its end -- say that the bus
/// refused a connection of `unit` the name `name`: each its priority, the
/// message's name, the connection with its unit, and what it was told.
fn refusals_said(text: &str, unit: &str, name: ReverseDomainName) -> usize {
    text.split_inclusive('\n')
        .filter(|line| {
            line.ends_with('\n')
                && line.starts_with("<5>[bus-call-refused] the bus refused :1.")
                && line.contains(&format!(" (unit {unit}, user "))
                && line.contains(&format!("may not own the name {}:", name.word()))
        })
        .count()
}

/// Verifies: REQ-PERM-268. Technique: scenario -- two clients refused in
/// turn, the journal read at once after each refusal is answered, and read
/// across the second from its start, as [`journal_text`] reads it at each
/// write. Oracle: observation -- the journal's file, read through the
/// kernel.
fn each_refusal_is_said_whole_and_once_before_its_answer() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::start(false, refusing(), Some(&journal.file));
    let mut first = played.joined("atomos-example.service");
    refused(&mut first, SECOND)?;
    let said = journal.text();
    if said.lines().count() != 1 || refusals_said(&said, "atomos-example.service", SECOND) != 1 {
        return Err(
            format!("the first refusal is not said once before its answer: {said:?}").into(),
        );
    }
    let mut reader = journal.reader();
    let mut second = played.joined("atomos-quick.service");
    refused(&mut second, QUICK)?;
    let mut text = String::new();
    reader
        .read_to_string(&mut text)
        .map_err(|error| atomos_error::said(&error))?;
    if !text.starts_with(&said)
        || text.lines().count() != 2
        || refusals_said(&text[said.len()..], "atomos-quick.service", QUICK) != 1
    {
        return Err(format!("not the two refusals, whole and in order: {text:?}").into());
    }
    Ok(())
}

/// `name` asked for by `client` and refused for access.
fn refused(client: &mut Connection, name: ReverseDomainName) -> Result<(), Failed> {
    match client.request_name(name, 0, PATIENCE) {
        Err(ConnectionError::Refused { name, .. })
            if name == "org.freedesktop.DBus.Error.AccessDenied" =>
        {
            Ok(())
        }
        other => Err(format!("{} not refused for access: {other:?}", name.word()).into()),
    }
}

/// A journal the broker's standard error is written to, a file in a
/// directory of its own, so that a test is woken by each write to it.
struct Journal {
    /// The directory, watched.
    directory: tempfile::TempDir,
    /// The file the broker writes, handed to it as its standard error:
    /// opened for writing alone, so that no read goes through it
    /// ([`Journal::reader`]).
    file: std::fs::File,
}

/// The journal's name in its directory.
const JOURNAL: &str = "journal";

impl Journal {
    /// The journal, to be read from its start: opened again by its name, a
    /// file of its own whose place no write of the broker's shares. A copy
    /// of [`Journal::file`] would share it: a seek of the copy to the start
    /// moved where the broker wrote next, its line lay over the first, and
    /// a refusal said whole read as never said.
    fn reader(&self) -> std::fs::File {
        std::fs::File::open(self.directory.path().join(JOURNAL)).expect("the journal opened")
    }

    /// What the journal holds now.
    fn text(&self) -> String {
        let mut text = String::new();
        let _ = self.reader().read_to_string(&mut text);
        text
    }
}

/// A journal of its own.
fn kept_journal() -> Journal {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(directory.path().join(JOURNAL))
        .expect("a journal");
    Journal { directory, file }
}

/// What `journal` holds, once what it holds `holds`: read again each time
/// the watch of its directory tells it changed, within the test's patience.
fn journal_text(journal: &Journal, holds: impl Fn(&str) -> bool) -> String {
    let mut text = String::new();
    atomos_testkit::watched::until(journal.directory.path(), PATIENCE, || {
        text = journal.text();
        holds(&text)
    });
    text
}

/// Requirement: a connection the launcher judges to have no identity, or
/// judges too late, is refused alone, and said in the journal; the bus goes
/// on. Technique: partition over the verdicts. Oracle: research §4.1
/// (`Hello`'s reply waits for identity); decision 0228 (refused alone).
fn a_connection_judged_unidentified_or_late_is_refused_and_said() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    let address = played.address();
    let refused = {
        let address = address.clone();
        std::thread::spawn(move || Connection::open(&address, PATIENCE))
    };
    let Report::Connected { peer, .. } = played.report() else {
        return Err("no connection reported".into());
    };
    played.tell(Command::Unidentified {
        peer,
        why: "its process ended while it was judged".to_owned(),
    });
    match refused.join().expect("the client's thread") {
        Err(_) => {}
        Ok(_) => return Err("an unidentified connection was greeted".into()),
    }
    // Its end is said before its socket closes: the client that found its
    // connection closed finds the reason in the journal already, unwaited
    // (REQ-PERM-289).
    let said = journal.text();
    if !said.contains(&format!(
        "the bus ended the connection {} (unit -, user {}): who it is could not be settled",
        peer.unique_name(),
        atomos_syscall::process::getuid().as_raw()
    )) {
        return Err(format!("the end was not said before the client met it: {said:?}").into());
    }
    let late = std::thread::spawn(move || Connection::open(&address, PATIENCE));
    let Report::Connected { peer: second, .. } = played.report() else {
        return Err("no second connection reported".into());
    };
    // No verdict: refused once the broker's patience has passed.
    if late.join().expect("the client's thread").is_ok() {
        return Err("a connection never judged was greeted".into());
    }
    let text = journal_text(&journal, |text| {
        text.contains("no verdict on who it is came in time")
    });
    for (connection, why) in [
        (peer, "its process ended while it was judged"),
        (second, "no verdict on who it is came in time"),
    ] {
        let named = format!("the bus ended the connection {}", connection.unique_name());
        if !text
            .lines()
            .any(|line| line.contains(&named) && line.contains(why))
        {
            return Err(format!("{named} for {why:?} not said: {text}").into());
        }
    }
    // Verdicts on connections the bus does not know are passed over, and
    // the bus goes on.
    played.tell(Command::Identified {
        peer: atomos_bus::broker::PeerId::new(99),
        identity: Identity::default(),
    });
    played.tell(Command::Unidentified {
        peer: atomos_bus::broker::PeerId::new(98),
        why: "unknown".to_owned(),
    });
    played.joined("atomos-example.service");
    Ok(())
}

/// Requirement: a connection of a user that holds as many connections as
/// one user may is refused as it is accepted, and said in the journal
/// naming its user; the bus goes on (decision 0240, amended 2026-12-26).
/// Technique: boundary -- a cap of one, at its second. Oracle: the cap,
/// and the journal's line.
fn a_connection_beyond_its_user_s_cap_is_refused_and_said() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut policy = session();
    policy.limits.connections = 1;
    let mut played = Played::start(false, policy, Some(&journal.file));
    let mut first = played.joined("atomos-example.service");
    if Connection::open(&played.address(), PATIENCE).is_ok() {
        return Err("a connection beyond its user's cap was greeted".into());
    }
    let user = atomos_syscall::process::getuid().as_raw();
    let said = format!(
        "the bus refused a connection: its user {user} holds 1 connections, as many as one \
         user may"
    );
    let text = journal_text(&journal, |text| text.contains(&said));
    if !text.contains(&said) {
        return Err(format!("the refusal is not said: {text}").into());
    }
    // The bus goes on: the first connection is still served.
    first
        .request_name(FIRST, 0, PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    Ok(())
}

/// Verifies: REQ-BUS-114. Technique: breaker -- the broker's `RLIMIT_NOFILE`
/// lowered to [`LIMITED`] and its user's share filled, twice. Oracle: the share
/// the lowered limit gives, to the descriptor; the journal's lines.
///
/// The bus takes the descriptors its users share from the kernel's own limit of
/// its process's, and holds one user to its share of them by its own count: a
/// connection beyond its user's share -- half of what the users share, a lone
/// user's -- is refused by the bus's count and said, once a window; no
/// connection is ended; the listening socket accepts throughout; a unit's
/// holder is read within its unit's reserve where it holds two reads'
/// descriptors, and the user's other unit is answered meanwhile; once the
/// holder lets go, connections are admitted again; and the launcher's message
/// carrying as many descriptors as one can is read whole (decision 0240,
/// amended 2026-12-26, 2026-12-28 and 2026-12-29; review of block busquotas,
/// finding 3). A lone user leaves the other half of what the users share free,
/// so the fill no longer comes to the kernel's limit, as it did before
/// 2026-12-29: that what the bus holds never passes what it may is the ledger's
/// model test's and the fuzz target's oracle (review of block busunitshare, fix
/// round 1).
fn under_the_kernel_s_limit_one_user_s_descriptors_are_refused_by_the_bus_s_count()
-> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::limited(session(), &journal.file);
    let mut watcher = played.joined("atomos-watcher.service");
    let mut clients = Vec::new();
    for _ in 1..HELD {
        clients.push(settled(&mut played, &mut watcher)?);
    }
    filled(&played, &journal, &mut clients)?;
    // The user's other unit is answered while the holder holds its own
    // unit's reserve.
    watcher
        .name_owner(":1.1", PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    // The holder, which passed descriptors, hangs up with another: let go;
    // two others admitted, and the share filled again -- its refusal
    // within the window counted, not said again.
    clients.drain(..2);
    // A call of the watcher's answered: the two hang-ups, which came
    // before it, are handled.
    watcher
        .name_owner(":1.1", PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    clients.push(settled(&mut played, &mut watcher)?);
    clients.push(settled(&mut played, &mut watcher)?);
    filled(&played, &journal, &mut clients)?;
    // The launcher's largest read: read whole, and refused as no command of
    // the set, which ends the bus.
    let null = std::fs::File::open("/dev/null")?;
    let configure = Command::Configure(session())
        .message()
        .map_err(|error| atomos_error::said(&error))?
        .lending(MAX_DESCRIPTORS);
    played
        .controller
        .send_lending(&configure, &vec![null.as_fd(); MAX_DESCRIPTORS], PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    ended_saying(
        played.helper.as_mut().ok_or("the broker")?,
        program::FAULT,
        &journal,
        "the launcher sent Configure's arguments are not the controller's",
    )
}

/// A client greeted, its verdict handled before the next connection is
/// accepted: until then it is a place of its own, with a reserve, and the
/// share holds no second such place. The watcher's call, sent after the
/// verdict, is answered in a round that read the verdict first -- the
/// launcher's word is read before any connection's.
fn settled(played: &mut Played, watcher: &mut Connection) -> Result<UnixStream, Failed> {
    let client = played.greeted();
    watcher
        .name_owner(":1.1", PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    Ok(client)
}

/// The first of `clients` passes two reads' descriptors, which its unit's
/// reserve holds; what its user's [`HELD`] connections and its two units'
/// reserves take leaves of its share 506, less than a connection more
/// takes as it is accepted, 508. A connection is refused, by the bus's
/// count -- the
/// first of the window said so -- and every one of `clients` is still
/// connected.
fn filled(played: &Played, journal: &Journal, clients: &mut [UnixStream]) -> Result<(), Failed> {
    flooded(clients.get(..1).ok_or("a client")?)?;
    let user = atomos_syscall::process::getuid().as_raw();
    let held = 2 * HELD + 2 * CONNECTION_DESCRIPTORS;
    let needed = 2 + CONNECTION_DESCRIPTORS;
    let share = format!(
        "the bus refused a connection: its user {user} holds its share of the bus's \
         descriptors: its 2 places and their connections take {held} of the {SHARE} its share \
         is, and the connection would take {needed} more"
    );
    refused_holding(played, journal, &share)?;
    for client in clients {
        still_open(client)?;
    }
    Ok(())
}

/// Each of `clients` sends a message's first two bytes, one at a time,
/// each with as many descriptors as a message carries: what waits for the
/// rest of the message.
fn flooded(clients: &[UnixStream]) -> Result<(), Failed> {
    let null = std::fs::File::open("/dev/null")?;
    let batch = vec![null.as_fd(); MAX_DESCRIPTORS];
    for client in clients {
        for byte in [b"l", b"\x01"] {
            sendmsg(client, byte, &batch, SendFlags::empty())
                .map_err(|errno| atomos_error::said(&errno))?;
        }
    }
    Ok(())
}

/// A connection made, closed by the bus unanswered -- so accepted, and
/// refused --, and `words`, the refusal of the first of the window, in
/// `journal` once: the bus says its refusal before it closes the
/// connection, so a refusal said again would be there.
fn refused_holding(played: &Played, journal: &Journal, words: &str) -> Result<(), Failed> {
    let socket = UnixStream::connect(played.directory.path().join("bus"))?;
    let mut said = Vec::new();
    Uninterrupted::new(socket, PATIENCE).read_to_end(&mut said)?;
    if !said.is_empty() {
        return Err("a connection beyond its user's share was answered".into());
    }
    let text = journal_text(journal, |text| text.contains(words));
    if text.matches(words).count() == 1 {
        Ok(())
    } else {
        Err(format!("{words:?} not said once: {text}").into())
    }
}

/// Whether `client`'s connection is still open: what the bus wrote to it
/// read, and no end.
fn still_open(client: &mut UnixStream) -> Result<(), Failed> {
    client.set_nonblocking(true)?;
    let mut chunk = [0_u8; 4096];
    loop {
        match client.read(&mut chunk) {
            Ok(0) => return Err("the bus ended a connection".into()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.to_string().into()),
        }
    }
}

/// Requirement: a broker started without its controller, not told its
/// bus first, or told a message of no part of the set ends, saying why;
/// its launcher's end ends it with nought. Technique: partition over the
/// controller's faults. Oracle: sysexits(3) -- `EX_USAGE`, `EX_PROTOCOL`.
#[expect(
    clippy::too_many_lines,
    reason = "one partition of the controller's faults, a broker started for each"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the broker, the bus's supervised child and no helper, by the launcher as the bus does (decision 0350)"
)]
fn a_broker_not_told_its_bus_ends_and_says_why() -> Result<(), Failed> {
    let unstarted = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-bus"))
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let said = String::from_utf8_lossy(&unstarted.stderr);
    if unstarted.status.code() != Some(64) || !said.contains("hands it its controller") {
        return Err(format!("{}: {said}", unstarted.status).into());
    }
    // Told something else first.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    // Not blocking, as the launcher makes the broker's end.
    theirs.set_nonblocking(true).expect("not blocking");
    let journal = kept_journal();
    let descriptors: [(BorrowedFd<'_>, RawFd); 2] = [
        (theirs.as_fd(), program::CONTROLLER),
        (journal.file.as_fd(), 2),
    ];
    let environment = program::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let mut helper = Helper::start(&Program {
        path: Path::new(env!("CARGO_BIN_EXE_atomos-bus")),
        arguments: atomos_bus::command_line::WORDS,
        descriptors: &descriptors,
        environment: &environment,
    })
    .expect("the broker");
    drop(theirs);
    let mut controller = PeerConnection::accept(OwnedFd::from(ours), Guid::new([3; 16]), PATIENCE)
        .expect("authenticated");
    controller
        .send(
            &Command::Configure(session()).message().expect("Configure"),
            PATIENCE,
        )
        .expect("told");
    let ended = helper.wait_within(PATIENCE).expect("waited");
    let text = journal_text(&journal, |text| text.contains("is not Start"));
    if ended
        != Some(atomos_syscall::process::ChildStatus::Exited(i32::from(
            program::FAULT,
        )))
        || !text.contains("the launcher's first message is not Start")
    {
        return Err(format!("{ended:?}: {text}").into());
    }
    // Told a message of no part of the set, then released.
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    let foreign = Message::signal(
        atomos_bus::controller::PATH,
        atomos_bus::controller::INTERFACE,
        "Stop",
    )
    .expect("a signal");
    played.controller.send(&foreign, PATIENCE).expect("told");
    let ended = played
        .helper
        .as_mut()
        .expect("the broker")
        .wait_within(PATIENCE)
        .expect("waited");
    let text = journal_text(&journal, |text| text.contains("the launcher sent"));
    if ended
        != Some(atomos_syscall::process::ChildStatus::Exited(i32::from(
            program::FAULT,
        )))
    {
        return Err(format!("{ended:?}: {text}").into());
    }
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    played.tell(Command::Start {
        listener: OwnedFd::from(UnixStream::pair().expect("a pair").0),
        guid: Guid::new([1; 16]),
        machine_id: None,
        configuration: session(),
    });
    let twice = played
        .helper
        .as_mut()
        .expect("the broker")
        .wait_within(PATIENCE)
        .expect("waited");
    let text = journal_text(&journal, |text| text.contains("Start a second time"));
    if twice
        != Some(atomos_syscall::process::ChildStatus::Exited(i32::from(
            program::FAULT,
        )))
    {
        return Err(format!("{twice:?}: {text}").into());
    }
    let journal = kept_journal();
    let Played {
        helper, controller, ..
    } = Played::start(false, session(), Some(&journal.file));
    drop(controller);
    let released = helper
        .expect("the broker")
        .wait_within(PATIENCE)
        .expect("waited");
    let text = journal_text(&journal, |text| text.contains("the launcher ended"));
    if released
        != Some(atomos_syscall::process::ChildStatus::Exited(i32::from(
            program::RELEASED,
        )))
    {
        return Err(format!("{released:?}: {text}").into());
    }
    Ok(())
}

/// The broker's program started with its controller and `journal`, the
/// test its launcher, authenticated and told nothing yet.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the broker, the bus's supervised child and no helper, by the launcher as the bus does (decision 0350)"
)]
fn untold(journal: &std::fs::File) -> (Helper, PeerConnection) {
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    // Not blocking, as the launcher makes the broker's end.
    theirs.set_nonblocking(true).expect("not blocking");
    let descriptors: [(BorrowedFd<'_>, RawFd); 2] =
        [(theirs.as_fd(), program::CONTROLLER), (journal.as_fd(), 2)];
    let environment = program::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let helper = Helper::start(&Program {
        path: Path::new(env!("CARGO_BIN_EXE_atomos-bus")),
        arguments: atomos_bus::command_line::WORDS,
        descriptors: &descriptors,
        environment: &environment,
    })
    .expect("the broker");
    drop(theirs);
    let controller = PeerConnection::accept(OwnedFd::from(ours), Guid::new([3; 16]), PATIENCE)
        .expect("authenticated");
    (helper, controller)
}

/// Whether `helper` ended with `status` within the test's patience, and
/// `journal` said `words`: the failure, said, where not.
fn ended_saying(
    helper: &mut Helper,
    status: u8,
    journal: &Journal,
    words: &str,
) -> Result<(), Failed> {
    let ended = helper.wait_within(PATIENCE).expect("waited");
    let text = journal_text(journal, |text| text.contains(words));
    if ended
        != Some(atomos_syscall::process::ChildStatus::Exited(i32::from(
            status,
        )))
        || !text.contains(words)
    {
        return Err(format!("{ended:?}, not {status}, or {words:?} not said: {text}").into());
    }
    Ok(())
}

/// Requirement: a broker handed a socket that does not listen, one whose
/// listening socket another holder shut, one whose launcher reads no
/// more, or one sent bytes of no message ends and says why (roadmap
/// M22.37, one life; REQ-BUS-170, REQ-SERVING-10). Technique: fault
/// injection, each way the socket or the controller fails the broker.
/// Oracle: sysexits(3) -- `EX_OSERR`, `EX_PROTOCOL`.
fn a_broker_whose_controller_or_socket_fails_ends_and_says_why() -> Result<(), Failed> {
    // A socket that is no listening socket: refused as the bus is made.
    let journal = kept_journal();
    let (mut helper, mut controller) = untold(&journal.file);
    let (listener, _other) = UnixStream::pair().expect("a pair");
    let start = Command::Start {
        listener: OwnedFd::from(listener),
        guid: Guid::new([4; 16]),
        machine_id: None,
        configuration: session(),
    };
    controller
        .send(&start.message().expect("Start"), PATIENCE)
        .expect("told");
    ended_saying(
        &mut helper,
        program::FAULT,
        &journal,
        "the bus could not be started: the bus's loop could not be made: the bus's socket does not listen",
    )?;
    // A listening socket another holder of it shut for reading: it
    // accepts nothing any more, and the bus ends.
    let journal = kept_journal();
    let (mut helper, mut controller) = untold(&journal.file);
    let directory = atomos_testkit::shallow::directory("shut").expect("a directory");
    let listener = UnixListener::bind(directory.path().join("bus")).expect("listening");
    listener.set_nonblocking(true).expect("not blocking");
    let start = Command::Start {
        listener: OwnedFd::from(listener.try_clone().expect("a copy")),
        guid: Guid::new([4; 16]),
        machine_id: None,
        configuration: session(),
    };
    controller
        .send(&start.message().expect("Start"), PATIENCE)
        .expect("told");
    atomos_syscall::net::shutdown_reading(&listener).map_err(|errno| atomos_error::said(&errno))?;
    ended_saying(
        &mut helper,
        program::BROKEN,
        &journal,
        "the bus's socket was shut for reading, and accepts no connection any more",
    )?;
    // A launcher that reads no more: the broker's report of a connection
    // is refused.
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    atomos_syscall::net::shutdown_reading(&played.controller)
        .map_err(|errno| atomos_error::said(&errno))?;
    let address = played.address();
    let client = std::thread::spawn(move || Connection::open(&address, PATIENCE).is_ok());
    ended_saying(
        played.helper.as_mut().ok_or("the broker")?,
        program::FAULT,
        &journal,
        "the launcher could not be told",
    )?;
    if client.join().expect("the client's thread") {
        return Err("a client was greeted by a bus its launcher could not hear".into());
    }
    // Bytes of no message on the controller.
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    let mut raw = std::fs::File::from(
        played
            .controller
            .as_fd()
            .try_clone_to_owned()
            .expect("a copy"),
    );
    raw.write_all(b"no message at all").expect("written");
    ended_saying(
        played.helper.as_mut().ok_or("the broker")?,
        program::FAULT,
        &journal,
        "the controller failed",
    )
}

/// Requirement: a connection whose process has ended and been reaped
/// before the bus accepts it is refused alone, and said (CVE-2026-16730's
/// rule; decision 0228). Technique: breaker -- the broker stopped while
/// the client comes and goes. Oracle: the kernel's `SO_PEERPIDFD`, which
/// names no reaped process; the journal; the next connection greeted.
fn a_connection_whose_process_is_gone_when_accepted_is_refused_and_said() -> Result<(), Failed> {
    let journal = kept_journal();
    let mut played = Played::start(false, session(), Some(&journal.file));
    let signal = |played: &Played, signal: Signal| {
        let broker = played.helper.as_ref().expect("the broker");
        atomos_syscall::process::pidfd_send_signal(broker.pidfd(), signal).expect("signalled");
    };
    signal(&played, Signal::STOP);
    let left = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
        .env(ROLE, "left")
        .arg(played.directory.path().join("bus"))
        .status()
        .expect("the client ran");
    signal(&played, Signal::CONT);
    if !left.success() {
        return Err(format!("the client {left}").into());
    }
    let text = journal_text(&journal, |text| {
        text.contains("before the bus could name it")
    });
    if !text.contains("the bus ended the connection :1.1 (unit -, user") {
        return Err(format!("the refusal is not said: {text}").into());
    }
    played.joined("atomos-example.service");
    Ok(())
}

/// Requirement: a launcher from whom the machine's processes are hidden --
/// a unit's `ProtectProc=invisible`, `/proc` mounted `hidepid=` -- refuses
/// to start, saying why, rather than refuse every other user's connection
/// (the review of buslauncher1, finding 2; decision 0228). Technique:
/// fault injection, the real mount option, in a user and PID namespace of
/// the test's own, process 1 undumpable and the launcher without a
/// capability. Oracle: proc(5)'s `hidepid=invisible`; sysexits(3)'s
/// `EX_CONFIG`.
fn a_launcher_from_whom_the_machine_s_processes_are_hidden_refuses_to_start() -> Result<(), Failed>
{
    let output = atomos_testkit::run::Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--mount-proc",
        ])
        .args([std::env::current_exe().expect("this binary")])
        .env(ROLE, "hiding")
        .timeout(Timeout::Start)
        .output()
        .map_err(|error| atomos_error::said(&error))?;
    let said = String::from_utf8_lossy(&output.stderr);
    if output.status.code() != Some(i32::from(atomos_bus::launcher::HIDDEN))
        || !said.contains("the machine's processes are hidden from the launcher")
    {
        return Err(format!("{}: {said}", output.status).into());
    }
    // A directory of processes in which process 1 is not: the same refusal,
    // in this process.
    let empty = tempfile::tempdir().expect("a directory");
    let mut journal = Vec::new();
    let status = atomos_bus::launcher::run(
        atomos_bus::launcher::Launch {
            bus: atomos_bus::launcher::Bus::Session { person: 1000 },
            monitored: false,
        },
        OwnedFd::from(UnixStream::pair().expect("a pair").0),
        Path::new(env!("CARGO_BIN_EXE_atomos-bus")),
        atomos_bus::launcher::Places {
            processes: empty.path(),
            ..atomos_bus::launcher::Places::machine()
        },
        &mut journal,
        &mut atomos_journal::notify::Systemd::default(),
    );
    let text = String::from_utf8_lossy(&journal);
    if status != atomos_bus::launcher::HIDDEN
        || !text.contains(atomos_bus::launcher::MACHINE_PROCESSES)
    {
        return Err(format!("{status}: {text}").into());
    }
    Ok(())
}

/// Requirement: the broker drops every capability it was started with,
/// its bounding set's among them (roadmap M22.37, research §3; the review
/// of buslauncher1, finding 1). Technique: breaker -- the broker started
/// as the root of a user namespace, every capability held, as a launcher
/// run as root would start it. Oracle: the kernel's
/// `/proc/<pid>/status` (proc(5)), each of `CapInh`, `CapPrm`, `CapEff`,
/// `CapBnd` and `CapAmb` nought.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the broker, the bus's supervised child and no helper, by the launcher as the bus does (decision 0350)"
)]
fn the_broker_drops_every_capability_it_was_started_with() -> Result<(), Failed> {
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    // Not blocking, as the launcher makes the broker's end.
    theirs.set_nonblocking(true).expect("not blocking");
    let journal = kept_journal();
    let descriptors: [(BorrowedFd<'_>, RawFd); 2] = [
        (theirs.as_fd(), program::CONTROLLER),
        (journal.file.as_fd(), 2),
    ];
    let environment = program::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let helper = Helper::start(&Program {
        path: Path::new("/usr/bin/unshare"),
        arguments: &[
            OsStr::new("--user"),
            OsStr::new("--map-root-user"),
            OsStr::new(env!("CARGO_BIN_EXE_atomos-bus")),
        ],
        descriptors: &descriptors,
        environment: &environment,
    })
    .expect("the broker");
    drop(theirs);
    // Its first byte to its launcher, which it says once confined. As the
    // namespace's root it names itself user 0, which no launcher of this
    // test's user takes: the conversation goes no further.
    let mut first = [0_u8; 1];
    Uninterrupted::new(ours, PATIENCE)
        .read_exact(&mut first)
        .map_err(|error| atomos_error::said(&error))?;
    let pid = fdinfo_pid(helper.pidfd());
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("its status");
    let sets: Vec<&str> = status
        .lines()
        .filter(|line| line.starts_with("Cap"))
        .collect();
    if sets.len() != 5
        || sets
            .iter()
            .any(|line| !line.ends_with("\t0000000000000000"))
    {
        return Err(format!("the broker holds capabilities: {sets:?}").into());
    }
    Ok(())
}

/// The process a pidfd names, as its `fdinfo` says.
fn fdinfo_pid(pidfd: BorrowedFd<'_>) -> u32 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .expect("the pidfd's fdinfo");
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse().ok())
        .expect("a process")
}

/// Verifies: REQ-ARG-15. Technique: partition over the ways it is started
/// wrongly. Oracle: its tree's refusal, said in the journal at error, with
/// the usage status; `sd_listen_fds(3)`; sysexits(3).
///
/// A launcher given no socket, an argument it does not know or no broker
/// ends at once and says why.
fn a_launcher_started_wrongly_ends_and_says_why() -> Result<(), Failed> {
    let run = |arguments: &[&str], role: &str| {
        let output = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
            .env(ROLE, role)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            // A refusal said on standard error, not in the journal the test
            // runs under.
            .env_remove("JOURNAL_STREAM")
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .expect("ran");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    for (arguments, status, said) in [
        (
            &["user"][..],
            atomos_bus::launcher::command_line::COMMAND_LINE.usage,
            "unknown command 'user'",
        ),
        (
            &["session", "1000"][..],
            atomos_bus::launcher::UNHANDED,
            "systemd handed no socket or more than one; a bus listens on exactly one",
        ),
    ] {
        let (code, text) = run(arguments, "launcher");
        if code != Some(i32::from(status)) || !text.contains(said) {
            return Err(format!("{arguments:?}: {code:?} {text}").into());
        }
    }
    // A broker that is not there: the launcher ends, unstarted -- run as
    // the program runs, on its one thread, where its loop and its signals'
    // sources are made before the broker is started.
    let (code, text) = run(&[], "unstarted");
    if code != Some(i32::from(atomos_bus::launcher::UNSTARTED))
        || !text.contains("the bus could not be started: its broker could not be started")
    {
        return Err(format!("{code:?}: {text}").into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A person's names started: the system's manager played on a test's bus.
// ---------------------------------------------------------------------------

/// The units the played manager was asked to start, each with its mode.
type Asked = Vec<(String, String)>;

/// The system's manager played on the system bus at `system_bus`, on a
/// thread of the test's own: it holds systemd's name, answers `Subscribe`,
/// and answers each `StartUnit` as systemd does -- the job's object, then
/// its end (`JobRemoved`) -- for the units of [`FIXTURE`] and [`FAILING`],
/// the first done and its service started once `released` says so, the
/// second failed; and `org.freedesktop.systemd1.NoSuchUnit`, as systemd
/// refuses a unit it does not have, for any other. The fixture service
/// connects to the person's bus at `person_bus`, takes [`FIXTURE`] and
/// answers one call `Answer` with `answered`. It ends once `starts` units
/// were asked of it, with the units it was asked, each once in the order
/// asked.
fn manager(
    system_bus: &str,
    person_bus: String,
    starts: usize,
    released: mpsc::Receiver<()>,
) -> std::thread::JoinHandle<Asked> {
    let mut connection = Connection::open(system_bus, PATIENCE).expect("the system bus");
    connection
        .request_name(
            const { ReverseDomainName::standard(atomos_namespace::Standard::FreeDesktop, SYSTEMD) },
            0,
            PATIENCE,
        )
        .expect("systemd's name");
    std::thread::spawn(move || {
        let mut asked = Asked::new();
        let mut services = Vec::new();
        let mut released = Some(released);
        while asked.len() < starts {
            let call = connection
                .receive(PATIENCE)
                .expect("the system bus")
                .expect("asked within the test's patience");
            // The bus's own signals, `NameAcquired` among them, ask nothing.
            if call.kind() == atomos_dbus::message::Kind::Signal {
                continue;
            }
            let member = call.member().map_or_else(String::new, ToString::to_string);
            let reply = match member.as_str() {
                "Subscribe" => Message::method_return(&call).expect("a reply"),
                "StartUnit" => {
                    let [Value::String(unit), Value::String(mode)] = call.body().expect("a body")
                    else {
                        panic!("StartUnit of another shape: {call:?}");
                    };
                    let (unit, mode) = (unit.clone(), mode.clone());
                    asked.push((unit.clone(), mode));
                    let number = u32::try_from(asked.len()).expect("a job's number");
                    let job = format!("{SYSTEMD_PATH}/job/{number}");
                    let result = match unit.strip_suffix(&format!("@{PERSON}.service")) {
                        Some("fixture") => {
                            let released = released.take().expect("the fixture started once");
                            services.push(fixture_service(person_bus.clone(), released));
                            "done"
                        }
                        Some("failing") => "failed",
                        _ => {
                            let refusal = Message::error_to(
                                call.sender().expect("its sender").as_ref(),
                                call.serial().expect("a serial"),
                                NO_SUCH_UNIT,
                                &format!("Unit {unit} not found."),
                            )
                            .expect("an error");
                            connection.send(&refusal, PATIENCE).expect("refused");
                            continue;
                        }
                    };
                    let path = atomos_dbus::names::ObjectPath::read(&job).expect("a path");
                    let queued = Message::method_return(&call)
                        .and_then(|reply| reply.with_body(vec![Value::ObjectPath(path.clone())]))
                        .expect("a reply");
                    connection.send(&queued, PATIENCE).expect("answered");
                    Message::signal(SYSTEMD_PATH, SYSTEMD_MANAGER, "JobRemoved")
                        .and_then(|signal| {
                            signal.with_body(vec![
                                Value::Uint32(number),
                                Value::ObjectPath(path),
                                unit.as_str().into(),
                                result.into(),
                            ])
                        })
                        .expect("a signal")
                }
                other => panic!("the played manager was asked {other}: {call:?}"),
            };
            connection.send(&reply, PATIENCE).expect("sent");
        }
        // The fixture keeps its name until the manager is asked no more.
        for service in services {
            drop(service.join().expect("the fixture service"));
        }
        asked
    })
}

/// The fixture service, as its unit runs it once `released` says so:
/// connected to the person's bus at `address`, [`FIXTURE`] taken, one call
/// answered; its connection, and so the name, kept by whoever joins it.
fn fixture_service(
    address: String,
    released: mpsc::Receiver<()>,
) -> std::thread::JoinHandle<Connection> {
    std::thread::spawn(move || {
        released
            .recv_timeout(PATIENCE)
            .expect("released within the test's patience");
        let mut connection = Connection::open(&address, PATIENCE).expect("the person's bus");
        connection
            .request_name(FIXTURE, 0, PATIENCE)
            .expect("the fixture's name");
        loop {
            let call = connection
                .receive(PATIENCE)
                .expect("the person's bus")
                .expect("called within the test's patience");
            if call.member().is_some_and(|member| **member == *"Answer") {
                let answer = Message::method_return(&call)
                    .and_then(|reply| reply.with_body(vec!["answered".into()]))
                    .expect("a reply");
                connection.send(&answer, PATIENCE).expect("answered");
                return connection;
            }
        }
    })
}

/// A call `Answer` to `name`.
fn answer_call(name: &str) -> Message {
    Message::method_call("/", "Answer")
        .and_then(|call| call.with_destination(name))
        .expect("a call")
}

/// The next message `connection` is sent that is no signal -- the bus's
/// `NameAcquired` of the connection's own name comes first -- or, failed,
/// `missed` once none comes within the test's patience.
fn answer(connection: &mut Connection, missed: &str) -> Result<Message, Failed> {
    loop {
        let message = connection
            .receive(PATIENCE)
            .map_err(|error| atomos_error::said(&error))?
            .ok_or(missed)?;
        if message.kind() != atomos_dbus::message::Kind::Signal {
            return Ok(message);
        }
    }
}

/// What `connection` is told the bus may start: the bus's own name and
/// `names`, in order.
fn listed_as_activatable(
    connection: &mut Connection,
    names: &[ReverseDomainName],
) -> Result<(), Failed> {
    let listed = connection
        .call(&bus_call("ListActivatableNames", Vec::new()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    let expected = std::iter::once(Value::from("org.freedesktop.DBus"))
        .chain(names.iter().map(|name| Value::from(name.word())))
        .collect();
    let expected = Value::from(
        atomos_dbus::value::Array::new(atomos_dbus::signature::Type::String, expected)
            .expect("names"),
    );
    if listed.body().map_err(|error| atomos_error::said(&error))? != [expected] {
        return Err(format!("activatable: {listed:?}").into());
    }
    Ok(())
}

/// A start whose job failed, asked by `asking`, and one the manager
/// refused, of a call by `caller`, each answer what waited with why.
fn failed_starts_answer_why(
    asking: &mut Connection,
    caller: &mut Connection,
) -> Result<(), Failed> {
    let refusal = |result: Result<Message, ConnectionError>| match result {
        Err(ConnectionError::Refused { name, text }) => Ok((name, text)),
        other => Err(format!("not refused: {other:?}")),
    };
    let (name, text) = refusal(asking.call(
        &bus_call(
            "StartServiceByName",
            vec![FAILING.word().into(), Value::Uint32(0)],
        ),
        PATIENCE,
    ))?;
    if name != "org.freedesktop.DBus.Error.Spawn.Failed"
        || !text.contains(&format!("failing@{PERSON}.service"))
        || !text.ends_with("ended failed")
    {
        return Err(format!("the failed start: {name}: {text}").into());
    }
    let (name, text) = refusal(caller.call(&answer_call(MISSING.word()), PATIENCE))?;
    if name != "org.freedesktop.systemd1.NoSuchUnit"
        || text != format!("Unit missing@{PERSON}.service not found.")
    {
        return Err(format!("the refused start: {name}: {text}").into());
    }
    Ok(())
}

/// Requirement: a person's bus starts a name its image's service files make
/// activatable as the person's instance of the unit the file names, a unit
/// of the system's manager, once for everything that waits for it; hands
/// the name's owner what waited; and answers what waited with the error
/// the start failed with (decision 0228, amended 2026-12-26; the brief
/// sessionactivation, items 1 and 2). Technique: integration -- the
/// launched bus, its launcher asking a system's manager played on a test's
/// own system bus; state transition, unowned to starting to owned, and to
/// failed by the job's end and by the manager's refusal. Oracle: the D-Bus
/// Specification's activation (`StartServiceByName`'s
/// `DBUS_START_REPLY_SUCCESS` and `ALREADY_RUNNING`), systemd's
/// `StartUnit` and `JobRemoved` (`org.freedesktop.systemd1(5)`), and the
/// one mapping (`atomos_peer::unit::person_instance`).
fn a_person_s_name_is_started_as_the_person_s_unit_of_the_system_s_manager() -> Result<(), Failed> {
    let directory = atomos_testkit::shallow::directory("activated").expect("a directory");
    let services = directory.path().join("services");
    std::fs::create_dir(&services).expect("a directory of service files");
    for (name, unit) in [
        (FIXTURE, Some("fixture.service")),
        (FAILING, Some("failing.service")),
        (MISSING, Some("missing.service")),
        (UNSTARTABLE, None),
    ] {
        let unit = unit.map_or_else(String::new, |unit| format!("SystemdService={unit}\n"));
        std::fs::write(
            services.join(format!("{}.service", name.word())),
            format!(
                "[D-BUS Service]\nName={}\nExec=/usr/libexec/fixture\n{unit}",
                name.word()
            ),
        )
        .expect("a service file");
    }
    let system_bus = atomos_testkit::bus::Bus::start("activated-system");
    let person_bus = format!("unix:path={}", directory.path().join("bus").display());
    let (release, released) = mpsc::channel();
    let manager = manager(system_bus.address(), person_bus, 3, released);
    let mut launched = Launched::starting(
        directory,
        &["session", PERSON],
        &services,
        system_bus.address(),
    );
    let mut asking = launched.connect();
    let mut caller = launched.connect();
    launched.heard_line("is left out: it names no unit (SystemdService=)");
    listed_as_activatable(&mut asking, &[FAILING, FIXTURE, MISSING])?;
    // A request for the fixture's start, and a call to its name, wait for
    // it -- each seen by the bus, its connection's next call answered,
    // before the service is let start: one start of its unit, the request
    // answered and the call delivered once the name is owned.
    let asked_serial = asking
        .send(
            &bus_call(
                "StartServiceByName",
                vec![FIXTURE.word().into(), Value::Uint32(0)],
            ),
            PATIENCE,
        )
        .map_err(|error| atomos_error::said(&error))?;
    let serial = caller
        .send(&answer_call(FIXTURE.word()), PATIENCE)
        .map_err(|error| atomos_error::said(&error))?;
    for connection in [&mut asking, &mut caller] {
        connection
            .call(&bus_call("GetId", Vec::new()), PATIENCE)
            .map_err(|error| atomos_error::said(&error))?;
    }
    release.send(()).map_err(|_| "the played manager is gone")?;
    let started = answer(
        &mut asking,
        "the request for the fixture's start was not answered",
    )?;
    if started.reply_serial() != Some(asked_serial)
        || started.body().map_err(|error| atomos_error::said(&error))? != [Value::Uint32(1)]
    {
        return Err(format!("StartServiceByName: {started:?}").into());
    }
    let answered = answer(
        &mut caller,
        "the call waited for the fixture was not answered",
    )?;
    if answered.reply_serial() != Some(serial)
        || answered
            .body()
            .map_err(|error| atomos_error::said(&error))?
            != [Value::from("answered")]
    {
        return Err(format!("the fixture's answer: {answered:?}").into());
    }
    let running = asking
        .call(
            &bus_call(
                "StartServiceByName",
                vec![FIXTURE.word().into(), Value::Uint32(0)],
            ),
            PATIENCE,
        )
        .map_err(|error| atomos_error::said(&error))?;
    if running.body().map_err(|error| atomos_error::said(&error))? != [Value::Uint32(2)] {
        return Err(format!("StartServiceByName of an owned name: {running:?}").into());
    }
    failed_starts_answer_why(&mut asking, &mut caller)?;
    let asked = manager.join().map_err(|_| "the played manager failed")?;
    let replace = |unit: &str| (format!("{unit}@{PERSON}.service"), "replace".to_owned());
    if asked != [replace("fixture"), replace("failing"), replace("missing")] {
        return Err(format!("the manager was asked {asked:?}").into());
    }
    launched.heard_line(&format!(
        "the name {} is started by its unit fixture@{PERSON}.service",
        FIXTURE.word()
    ));
    launched.heard_line(&format!("the name {} could not be started", MISSING.word()));
    Ok(())
}
