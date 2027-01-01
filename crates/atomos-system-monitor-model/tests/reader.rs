// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader, over a root a test lays out as a machine's -- its `proc`
//! and `sys` -- its accounts named by a user database of the test's own,
//! and over this machine's own: what a sample holds, what it passes over
//! and what it refuses.

use std::collections::BTreeSet;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_syscall_process::Errno;
use atomos_system_monitor_model::accounts::Accounts;
use atomos_system_monitor_model::open_files::{Kind, OpenFile};
use atomos_system_monitor_model::proc;
use atomos_system_monitor_model::reader::{self, Error, Reader};
use atomos_system_monitor_model::sample::{Extras, Found, Source as _, Wanted};
use atomos_system_monitor_model::signal::Target;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use tempfile::TempDir;

/// The user database a test's machine names its accounts by: `root`'s and
/// `ada`'s, at a socket in a directory of the test's own.
struct Named {
    _directory: atomos_testkit::shallow::Directory,
    multiplexer: Multiplexer,
}

impl Named {
    /// The database, asked at its socket.
    fn database(&self) -> Database {
        Database::at(self.multiplexer.socket().to_path_buf(), WITHIN)
    }
}

/// A user database of `root` and `ada`.
fn named() -> Named {
    let directory =
        atomos_testkit::shallow::directory("system-monitor-reader").expect("a directory");
    let multiplexer = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("root", 0), user("ada", 1000)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    Named {
        _directory: directory,
        multiplexer,
    }
}

/// A process's `stat` line, `name` its name.
fn stat_line(pid: u32, name: &str, user_ticks: u64) -> String {
    format!(
        "{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 {user_ticks} 5 0 0 20 0 1 0 {} 8970240 1365 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
        1000 + pid
    )
}

/// A look of `reader`'s for a table, its processes' accounts named as the
/// program names them: outside the reader, by its names' handle.
fn asked(reader: &mut Reader) -> Arc<Accounts> {
    let sample = reader.sample(&listed()).expect("a sample");
    reader.names().named(&sample.uids())
}

/// What a look for a table asks: the processes, without their extra files.
fn listed() -> Wanted {
    Wanted {
        processes: true,
        extras: Extras::default(),
    }
}

/// The process `pid` of the laid machine as the list shows it: its start is
/// `stat_line`'s.
fn target(pid: u32) -> Target {
    Target {
        pid,
        start_ticks: 1000 + u64::from(pid),
        uid: 1000,
        name: "bash".to_owned(),
    }
}

/// A file at `path` under `root` holding `bytes`, its directories made.
fn lay(root: &Path, path: &str, bytes: &[u8]) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("the directories");
    std::fs::write(&path, bytes).expect("the file");
}

/// A process `pid` of `uid` under `root`, with every file the reader
/// reads.
fn lay_process(root: &Path, pid: u32, name: &str, uid: u32) {
    lay(
        root,
        &format!("proc/{pid}/stat"),
        stat_line(pid, name, 7).as_bytes(),
    );
    lay(
        root,
        &format!("proc/{pid}/statm"),
        b"2190 300 100 230 0 160 0\n",
    );
    lay(
        root,
        &format!("proc/{pid}/status"),
        format!("Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n").as_bytes(),
    );
    lay(
        root,
        &format!("proc/{pid}/cmdline"),
        format!("/usr/bin/{name}\0--flag\0").as_bytes(),
    );
    lay(
        root,
        &format!("proc/{pid}/io"),
        b"rchar: 1\nwchar: 1\nsyscr: 1\nsyscw: 1\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 0\n",
    );
}

/// A machine of two processes, two interfaces of which one is a device,
/// and two disks of which one is.
fn machine() -> TempDir {
    let root = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let at = root.path();
    lay(at, "proc/uptime", b"1000.50 3000.00\n");
    lay(
        at,
        "proc/stat",
        b"cpu  10 0 10 100 0 0 0 0 0 0\ncpu0 10 0 10 100 0 0 0 0 0 0\nbtime 1766300000\n",
    );
    lay(
        at,
        "proc/meminfo",
        b"MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 500 kB\nBuffers: 10 kB\nCached: 20 kB\nSReclaimable: 30 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
    );
    lay(
        at,
        "proc/net/dev",
        b"Inter-| Receive | Transmit\n face |bytes|bytes\n  eth0: 900 1 0 0 0 0 0 0 700 1 0 0 0 0 0 0\n    lo: 50 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n",
    );
    lay(
        at,
        "proc/diskstats",
        b" 259 0 nvme0n1 1 0 20 0 1 0 40 0 0 0 0\n 259 1 nvme0n1p1 1 0 20 0 1 0 40 0 0 0 0\n 104 0 cciss/c0d0 1 0 2 0 1 0 4 0 0 0 0\n",
    );
    std::fs::create_dir_all(at.join("sys/class/net/eth0/device")).expect("a device");
    std::fs::create_dir_all(at.join("sys/class/net/lo")).expect("an interface");
    std::fs::create_dir_all(at.join("sys/block/nvme0n1/device")).expect("a disk");
    std::fs::create_dir_all(at.join("sys/block/cciss!c0d0/device")).expect("a disk");
    lay_process(at, 1, "systemd", 0);
    lay_process(at, 4242, "bash", 1000);
    lay(at, "proc/self", b"not a process");
    root
}

#[test]
fn a_sample_holds_the_machine_its_root_lays_out() {
    let named = named();
    let root = machine();
    let mut reader = Reader::open(root.path(), named.database()).expect("a reader");
    let sample = reader.sample(&listed()).expect("a sample all the same");
    assert_eq!(sample.uptime.centiseconds, 100_050);
    assert_eq!(sample.memory.available, 500 * 1024);
    let interfaces: Vec<&str> = sample
        .interfaces
        .iter()
        .map(|interface| interface.name.as_str())
        .collect();
    assert_eq!(interfaces, ["eth0"], "loopback is no device");
    let disks: Vec<&str> = sample.disks.iter().map(|disk| disk.name.as_str()).collect();
    assert_eq!(
        disks,
        ["cciss/c0d0", "nvme0n1"],
        "a partition is no whole disk"
    );
    assert_eq!(sample.omitted, 0);
    let pids: Vec<u32> = sample
        .processes
        .iter()
        .map(|process| process.stat.pid)
        .collect();
    assert_eq!(pids, [1, 4242]);
    let bash = &sample.processes[1];
    assert_eq!(bash.stat.name, "bash");
    assert_eq!(bash.uid, 1000);
    let page = u64::try_from(atomos_syscall_process::memory::page_size().expect("a page"))
        .expect("a size");
    assert_eq!((bash.resident, bash.shared), (300 * page, 100 * page));
    assert_eq!(bash.io.map(|io| io.write_bytes), Some(8192));
    assert_eq!(bash.arguments, ["/usr/bin/bash", "--flag"]);
    let accounts = reader.names().named(&sample.uids());
    assert_eq!(accounts.name(1000), Some("ada"));
}

#[test]
fn an_account_is_asked_once_while_its_processes_run_and_anew_after() {
    let named = named();
    let root = machine();
    let mut reader = Reader::open(root.path(), named.database()).expect("a reader");
    assert_eq!(
        reader.names().named(&BTreeSet::new()).name(1000),
        None,
        "nothing asked before a sample"
    );
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(1000), Some("ada"));
    assert_eq!(named.multiplexer.calls(), 2, "root's and ada's");
    asked(&mut reader);
    assert_eq!(named.multiplexer.calls(), 2, "both named while they run");
    // Ada's process ends; her number is another's by the time a process
    // of it runs again -- as a `DynamicUser=` number is handed on.
    std::fs::remove_dir_all(root.path().join("proc/4242")).expect("ended");
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(1000), None, "forgotten");
    named.multiplexer.answer(Records {
        users: vec![user("root", 0), user("bob", 1000)],
        ..Records::default()
    });
    lay_process(root.path(), 4243, "bash", 1000);
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(1000), Some("bob"));
    assert_eq!(named.multiplexer.calls(), 3);
    assert!(accounts.fault_begun().is_none());
}

#[test]
fn an_account_the_database_does_not_have_is_shown_by_its_number() {
    let named = named();
    let root = machine();
    lay_process(root.path(), 5000, "orphan", 4321);
    let mut reader = Reader::open(root.path(), named.database()).expect("a reader");
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(4321), None);
    assert_eq!(accounts.name_of(4321), "4321");
    assert_eq!(accounts.name_of(1000), "ada");
}

#[test]
fn a_database_that_does_not_answer_leaves_the_numbers_and_is_said_once() {
    let directory =
        atomos_testkit::shallow::directory("system-monitor-silent").expect("a directory");
    let socket = directory.path().join("io.systemd.Multiplexer");
    let root = machine();
    let mut reader =
        Reader::open(root.path(), Database::at(socket.clone(), WITHIN)).expect("a reader");
    let sample = reader.sample(&listed()).expect("a sample all the same");
    assert_eq!(sample.processes.len(), 2);
    let accounts = reader.names().named(&sample.uids());
    assert_eq!(accounts.name_of(1000), "1000");
    let fault = accounts.fault_begun().expect("said once");
    assert!(
        matches!(fault, atomos_user_database::Error::Unreachable { socket: at, .. } if *at == socket),
        "{fault:?}"
    );
    let accounts = asked(&mut reader);
    assert!(accounts.fault_begun().is_none(), "said once only");

    // The database comes, and every number is named at the next sample.
    let multiplexer = Multiplexer::serving(
        &socket,
        Records {
            users: vec![user("root", 0), user("ada", 1000)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(1000), Some("ada"));
    assert!(accounts.fault_begun().is_none());
    // It goes again: a process not named before is not named, and that is
    // said again.
    drop(multiplexer);
    lay_process(root.path(), 5000, "late", 4321);
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(1000), Some("ada"), "kept while it runs");
    assert!(accounts.fault_begun().is_some());
}

#[test]
fn a_record_systemd_refuses_leaves_its_number_and_is_said_once() {
    let directory =
        atomos_testkit::shallow::directory("system-monitor-refused").expect("a directory");
    let multiplexer = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("root", 0), user("-", 1000)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let root = machine();
    let database = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
    let mut reader = Reader::open(root.path(), database).expect("a reader");
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name_of(1000), "1000");
    assert_eq!(accounts.name(0), Some("root"), "the other named");
    let refusal = accounts.refusal_begun().expect("said");
    assert!(
        refusal.starts_with(
            "1 account(s) of the user database left out, their records refused by systemd's \
             rules; the first: "
        ),
        "{refusal}"
    );
    assert!(accounts.fault_begun().is_none());
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name_of(1000), "1000", "asked again");
    assert!(accounts.refusal_begun().is_none(), "said once");
    // The record is mended, and named at the next sample.
    multiplexer.answer(Records {
        users: vec![user("root", 0), user("ada", 1000)],
        ..Records::default()
    });
    let accounts = asked(&mut reader);
    assert_eq!(accounts.name(1000), Some("ada"));
    assert!(accounts.refusal_begun().is_none());
}

#[test]
fn a_look_for_the_graphs_after_the_database_failed_says_it_no_more() {
    let directory =
        atomos_testkit::shallow::directory("system-monitor-graphs").expect("a directory");
    let root = machine();
    let database = Database::at(directory.path().join("io.systemd.Multiplexer"), WITHIN);
    let mut reader = Reader::open(root.path(), database).expect("a reader");
    let accounts = asked(&mut reader);
    assert!(accounts.fault_begun().is_some(), "said");
    reader.sample(&Wanted::default()).expect("a sample");
    assert!(
        asked(&mut reader).fault_begun().is_none(),
        "said once, a look for the graphs between"
    );
}

#[test]
fn a_look_for_the_graphs_reads_no_process_and_asks_no_account() {
    let named = named();
    let root = machine();
    let mut reader = Reader::open(root.path(), named.database()).expect("a reader");
    let sample = reader.sample(&Wanted::default()).expect("a sample");
    assert_eq!(sample.processes, []);
    assert_eq!(sample.omitted, 0);
    assert_eq!(sample.uptime.centiseconds, 100_050);
    assert_eq!(named.multiplexer.calls(), 0);
}

#[test]
fn a_process_that_ended_while_it_was_read_is_passed_over() {
    let named = named();
    let root = machine();
    let at = root.path();
    // Listed, and gone before its directory is opened.
    symlink(at.join("proc/no-such"), at.join("proc/77")).expect("a link");
    // Its directory opened, and its files gone.
    std::fs::create_dir_all(at.join("proc/78")).expect("a directory");
    lay_process(at, 79, "cut", 1000);
    std::fs::remove_file(at.join("proc/79/cmdline")).expect("removed");
    let sample = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect("a sample");
    let pids: Vec<u32> = sample
        .processes
        .iter()
        .map(|process| process.stat.pid)
        .collect();
    assert_eq!(pids, [1, 4242]);
}

#[test]
fn a_process_the_kernel_does_not_show_is_passed_over() {
    use std::os::unix::fs::PermissionsExt as _;
    let named = named();
    let root = machine();
    let at = root.path();
    // Another user's directory under `hidepid=noaccess`: listed, and its
    // opening refused.
    lay_process(at, 80, "hidden", 1001);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the process directory this test laid, closed to provoke"
    )]
    std::fs::set_permissions(at.join("proc/80"), std::fs::Permissions::from_mode(0o000))
        .expect("a directory refused");
    // A process whose file a security module refuses.
    lay_process(at, 81, "guarded", 1001);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the stat file this test laid, closed to provoke"
    )]
    std::fs::set_permissions(
        at.join("proc/81/stat"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("a file refused");
    let sample = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect("a sample");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the process directory this test laid, opened again"
    )]
    std::fs::set_permissions(at.join("proc/80"), std::fs::Permissions::from_mode(0o755))
        .expect("removable again");
    let pids: Vec<u32> = sample
        .processes
        .iter()
        .map(|process| process.stat.pid)
        .collect();
    assert_eq!(pids, [1, 4242]);
}

#[test]
fn a_process_whose_storage_figures_are_refused_has_none() {
    let named = named();
    let root = machine();
    let at = root.path();
    std::fs::remove_file(at.join("proc/4242/io")).expect("removed");
    std::fs::create_dir(at.join("proc/4242/io")).expect("a directory read refuses");
    std::fs::remove_file(at.join("proc/1/io")).expect("removed");
    let sample = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect("a sample");
    assert_eq!(sample.processes.len(), 2);
    assert!(sample.processes.iter().all(|process| process.io.is_none()));
}

#[test]
fn a_long_command_line_is_cut_at_the_bound() {
    let named = named();
    let root = machine();
    let long = format!("/usr/bin/bash\0{}\0", "x".repeat(reader::PROCESS_FILE * 2));
    lay(root.path(), "proc/4242/cmdline", long.as_bytes());
    let sample = Reader::open(root.path(), named.database())
        .expect("a reader")
        .sample(&listed())
        .expect("a sample");
    let arguments = &sample.processes[1].arguments;
    assert_eq!(arguments[0], "/usr/bin/bash");
    assert_eq!(
        arguments[1].len(),
        reader::PROCESS_FILE - "/usr/bin/bash\0".len()
    );
}

#[test]
fn processes_beyond_the_bound_are_counted_and_left_out() {
    let named = named();
    let root = machine();
    let proc = root.path().join("proc");
    for pid in 100_000..100_000 + u32::try_from(reader::PROCESSES).expect("a count") {
        symlink("no-such", proc.join(pid.to_string())).expect("a link");
    }
    let sample = Reader::open(root.path(), named.database())
        .expect("a reader")
        .sample(&listed())
        .expect("a sample");
    assert_eq!(sample.omitted, 2, "the two highest IDs");
    let pids: Vec<u32> = sample
        .processes
        .iter()
        .map(|process| process.stat.pid)
        .collect();
    assert_eq!(pids, [1, 4242]);
}

/// `error` made text whole.
fn said(error: &Error) -> String {
    atomos_error::said(error)
}

#[test]
fn a_root_that_is_no_machine_s_is_refused_with_the_file() {
    let named = named();
    let root = machine();
    let at = root.path();
    let missing = at.join("nowhere");
    let refused = Reader::open(&missing, named.database()).expect_err("no root");
    assert!(
        matches!(&refused, Error::Unreadable { path, source: Errno::NOENT } if *path == missing),
        "{}",
        said(&refused)
    );
    let bare = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let refused = Reader::open(bare.path(), named.database()).expect_err("no proc");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == bare.path().join("proc"))
    );
}

#[test]
fn a_file_that_is_not_the_kernel_s_is_refused_with_its_path() {
    let named = named();
    let cases: [(&str, &[u8], &str); 3] = [
        ("proc/uptime", b"soon", "proc/uptime"),
        ("proc/4242/stat", b"4242 bash", "proc/4242/stat"),
        ("proc/4242/statm", b"1 2", "proc/4242/statm"),
    ];
    for (file, bytes, shown) in cases {
        let root = machine();
        lay(root.path(), file, bytes);
        let refused = Reader::open(root.path(), named.database())
            .expect("a reader")
            .sample(&listed())
            .expect_err("malformed");
        assert!(
            matches!(&refused, Error::Malformed { path, source: proc::Error::Malformed { .. } } if *path == root.path().join(shown)),
            "{}",
            said(&refused)
        );
    }
    // A status without its users, refused by their one reader.
    let root = machine();
    lay(root.path(), "proc/4242/status", b"Name:\tbash\n");
    let refused = Reader::open(root.path(), named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("malformed");
    assert!(
        matches!(&refused, Error::Malformed { path, source: proc::Error::Status(atomos_peer::status::Error::Missing) } if *path == root.path().join("proc/4242/status")),
        "{}",
        said(&refused)
    );
    let root = machine();
    lay(root.path(), "proc/4242/io", b"read_bytes: x\n");
    let refused = Reader::open(root.path(), named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("malformed");
    assert!(
        matches!(&refused, Error::Malformed { path, .. } if *path == root.path().join("proc/4242/io"))
    );
}

#[test]
fn a_file_the_reader_cannot_read_is_refused_with_its_path() {
    let named = named();
    let root = machine();
    let at = root.path();
    std::fs::remove_file(at.join("proc/4242/statm")).expect("removed");
    std::fs::create_dir(at.join("proc/4242/statm")).expect("a directory");
    let refused = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == at.join("proc/4242/statm")),
        "{}",
        said(&refused)
    );

    let root = machine();
    let at = root.path();
    lay(at, "proc/5", b"a file where a process's directory is");
    let refused = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, source: Errno::NOTDIR } if *path == at.join("proc/5/")),
        "{}",
        said(&refused)
    );

    let root = machine();
    let at = root.path();
    std::fs::remove_file(at.join("proc/meminfo")).expect("removed");
    std::fs::create_dir(at.join("proc/meminfo")).expect("a directory");
    let refused = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == at.join("proc/meminfo")),
        "{}",
        said(&refused)
    );

    let root = machine();
    let at = root.path();
    std::fs::remove_file(at.join("proc/uptime")).expect("removed");
    let refused = Reader::open(at, named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("not there");
    assert!(
        matches!(&refused, Error::Unreadable { path, source: Errno::NOENT } if *path == at.join("proc/uptime")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_proc_that_cannot_be_listed_is_refused_with_its_path() {
    let named = named();
    let root = machine();
    let mut reader = Reader::open(root.path(), named.database()).expect("a reader");
    std::fs::remove_dir_all(root.path().join("proc")).expect("removed");
    let refused = reader.sample(&listed()).expect_err("unlisted");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == root.path().join("proc")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_machine_file_beyond_the_bound_is_refused_not_cut() {
    let named = named();
    let root = machine();
    let mut long = b"cpu  10 0 10 100 0 0 0 0 0 0\nbtime 1\n".to_vec();
    long.resize(reader::SYSTEM_FILE + 1, b'\n');
    lay(root.path(), "proc/stat", &long);
    let refused = Reader::open(root.path(), named.database())
        .expect("a reader")
        .sample(&listed())
        .expect_err("too large");
    assert_eq!(
        said(&refused),
        format!(
            "{} is longer than {} bytes",
            root.path().join("proc/stat").display(),
            reader::SYSTEM_FILE
        )
    );
}

#[test]
fn the_mount_table_s_failure_is_said_with_its_cause() {
    let refused = Error::Mounts {
        source: atomos_mounts::Error::Malformed {
            line: 3,
            why: "it has no dash",
        },
    };
    assert_eq!(
        said(&refused),
        "the mount table cannot be read: line 3 of the mount table is not a mount: it has no dash"
    );
}

#[test]
fn this_machine_is_read_with_this_process_among_its_own() {
    let named = named();
    let mut reader = Reader::open(Path::new("/"), named.database()).expect("a reader");
    let sample = reader.sample(&listed()).expect("a sample");
    let own = std::process::id();
    let this = sample
        .processes
        .iter()
        .find(|process| process.stat.pid == own)
        .expect("this process");
    assert_eq!(this.uid, reader.own_uid());
    assert!(this.resident > 0);
    assert!(
        this.io.is_some(),
        "a process's own figures are its user's to read"
    );
    assert_ne!(this.arguments.len(), 0);
    assert_ne!(sample.cpus.each.len(), 0);
    assert!(sample.memory.total > 0);
    let file_systems = reader
        .mounts()
        .file_systems(false)
        .expect("the file systems");
    assert!(
        file_systems
            .iter()
            .all(|file_system| file_system.total > 0 && file_system.kind != "tmpfs")
    );
    let places: Vec<&PathBuf> = file_systems
        .iter()
        .map(|file_system| &file_system.directory)
        .collect();
    let mut sorted = places.clone();
    sorted.sort();
    assert_eq!(places, sorted);
}

#[test]
fn a_process_s_extra_files_are_read_where_they_are_wanted() {
    let named = named();
    let root = machine();
    let at = root.path();
    lay(
        at,
        "proc/4242/smaps_rollup",
        b"55d4c8a00000-7ffd00000000 ---p 00000000 00:00 0 [rollup]\nRss: 900 kB\nPrivate_Dirty: 640 kB\n",
    );
    lay(at, "proc/4242/attr/current", b"unconfined\n");
    lay(at, "proc/4242/wchan", b"do_select");
    lay(
        at,
        "proc/4242/cgroup",
        b"0::/user.slice/user-1000.slice/session-2.scope\n",
    );
    lay(at, "proc/1/attr/current", b"\0\n");
    lay(at, "proc/1/wchan", b"0");
    lay(at, "proc/1/cgroup", b"0::/\n");
    lay(at, "proc/1/smaps_rollup", b"not a map\n");
    let mut reader = Reader::open(at, named.database()).expect("a reader");
    let every = reader
        .sample(&Wanted {
            processes: true,
            extras: Extras::ALL,
        })
        .expect("a sample");
    assert_eq!(
        every.processes[1].extras,
        Found {
            writable: Some(640 * 1024),
            security_context: Some("unconfined".to_owned()),
            waiting_channel: Some("do_select".to_owned()),
            control_group: Some("/user.slice/user-1000.slice/session-2.scope".to_owned()),
        }
    );
    assert_eq!(every.processes[0].extras, Found::default());
    let plain = reader.sample(&listed()).expect("a sample");
    assert_eq!(plain.processes[1].extras, Found::default());
    let page = u64::try_from(atomos_syscall_process::memory::page_size().expect("a page"))
        .expect("a size");
    assert_eq!(plain.processes[1].virtual_size, 2190 * page);
    assert_eq!(plain.cpus.boot, 1_766_300_000);
}

#[test]
fn a_process_s_details_are_read_for_the_process_the_list_showed() {
    let named = named();
    let root = machine();
    let at = root.path();
    lay(at, "proc/4242/wchan", b"do_wait\n");
    let reader = Reader::open(at, named.database()).expect("a reader");
    let details = reader
        .process_files()
        .details(&target(4242))
        .expect("the details");
    assert_eq!(details.found.waiting_channel.as_deref(), Some("do_wait"));
    assert_eq!(details.found.writable, None);
    let later = Target {
        start_ticks: 1,
        ..target(4242)
    };
    let refused = reader
        .process_files()
        .details(&later)
        .expect_err("another process");
    assert!(
        matches!(refused, Error::Gone { pid: 4242 }),
        "{}",
        said(&refused)
    );
    assert_eq!(said(&refused), "the process 4242 has ended");
    let refused = reader
        .process_files()
        .details(&target(999))
        .expect_err("no process");
    assert!(
        matches!(refused, Error::Gone { pid: 999 }),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_process_that_is_not_one_is_refused_with_why() {
    let named = named();
    let root = machine();
    let at = root.path();
    lay(at, "proc/6", b"a file where a directory is");
    lay_process(at, 7, "odd", 1000);
    lay(at, "proc/7/stat", b"7 odd");
    lay_process(at, 8, "folded", 1000);
    std::fs::remove_file(at.join("proc/8/stat")).expect("removed");
    std::fs::create_dir(at.join("proc/8/stat")).expect("a directory");
    let reader = Reader::open(at, named.database()).expect("a reader");
    let refused = reader
        .process_files()
        .memory_maps(&target(6))
        .expect_err("no directory");
    assert!(
        matches!(&refused, Error::Unreadable { path, source: Errno::NOTDIR } if *path == at.join("proc/6/")),
        "{}",
        said(&refused)
    );
    let refused = reader
        .process_files()
        .open_files(&target(7))
        .expect_err("malformed");
    assert!(
        matches!(&refused, Error::Malformed { path, .. } if *path == at.join("proc/7/stat")),
        "{}",
        said(&refused)
    );
    let refused = reader
        .process_files()
        .details(&target(8))
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == at.join("proc/8/stat")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_process_s_memory_maps_are_read_and_bounded() {
    use std::os::unix::fs::PermissionsExt as _;
    let named = named();
    let root = machine();
    let at = root.path();
    lay(
        at,
        "proc/4242/smaps",
        b"55d4c8a00000-55d4c8a28000 r--p 00000000 fd:01 1310766 /usr/bin/bash\nPrivate_Clean: 4 kB\n7f00-7f10 rw-p 00000000 00:00 0\n",
    );
    let reader = Reader::open(at, named.database()).expect("a reader");
    let maps = reader
        .process_files()
        .memory_maps(&target(4242))
        .expect("the maps");
    assert_eq!(maps.len(), 2);
    assert_eq!(maps[0].path, "/usr/bin/bash");
    assert_eq!(maps[0].private_clean, 4096);
    lay(at, "proc/4242/smaps", b"garbage\n");
    let refused = reader
        .process_files()
        .memory_maps(&target(4242))
        .expect_err("malformed");
    assert!(
        matches!(&refused, Error::Malformed { path, .. } if *path == at.join("proc/4242/smaps")),
        "{}",
        said(&refused)
    );
    let mut long = b"10-20 r--p 0 00:00 0\n".to_vec();
    long.resize(reader::MEMORY_MAPS_FILE + 1, b'\n');
    lay(at, "proc/4242/smaps", &long);
    let refused = reader
        .process_files()
        .memory_maps(&target(4242))
        .expect_err("too large");
    assert_eq!(
        said(&refused),
        format!(
            "{} is longer than {} bytes",
            at.join("proc/4242/smaps").display(),
            reader::MEMORY_MAPS_FILE
        )
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the maps file this test laid, closed to provoke"
    )]
    std::fs::set_permissions(
        at.join("proc/4242/smaps"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("refused");
    let refused = reader
        .process_files()
        .memory_maps(&target(4242))
        .expect_err("refused");
    assert!(
        matches!(refused, Error::Refused { pid: 4242 }),
        "{}",
        said(&refused)
    );
    assert_eq!(
        said(&refused),
        "the process 4242 is not shown to this reader"
    );
    std::fs::remove_file(at.join("proc/4242/smaps")).expect("removed");
    std::fs::create_dir(at.join("proc/4242/smaps")).expect("a directory");
    let refused = reader
        .process_files()
        .memory_maps(&target(4242))
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == at.join("proc/4242/smaps")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_process_s_open_files_are_named_by_their_links_and_sockets() {
    use std::os::unix::fs::PermissionsExt as _;
    let named = named();
    let root = machine();
    let at = root.path();
    let descriptors = at.join("proc/4242/fd");
    std::fs::create_dir_all(&descriptors).expect("the descriptors");
    for (descriptor, link) in [
        ("0", "/dev/pts/1"),
        ("3", "socket:[23456]"),
        ("4", "pipe:[9]"),
        ("5", "socket:[7]"),
        ("6", "socket:[8]"),
    ] {
        symlink(link, descriptors.join(descriptor)).expect("a link");
    }
    lay(at, "proc/4242/fd/not-a-descriptor", b"");
    lay(
        at,
        "proc/4242/net/tcp",
        b"  sl  local_address rem_address   st\n   0: 0100007F:0277 00000000:0000 0A 0:0 0:0 0 0 0 7 1\n",
    );
    lay(
        at,
        "proc/4242/net/unix",
        b"Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 10000 1 1 23456 /run/user/1000/bus\n",
    );
    let mut huge = b"header\n".to_vec();
    huge.resize(reader::SYSTEM_FILE + 1, b'\n');
    lay(at, "proc/4242/net/udp", &huge);
    lay(at, "proc/4242/net/tcp6", b"header\nnot a socket\n");
    let reader = Reader::open(at, named.database()).expect("a reader");
    let file = |descriptor, kind, object: &str| OpenFile {
        descriptor,
        kind,
        object: object.to_owned(),
    };
    assert_eq!(
        reader
            .process_files()
            .open_files(&target(4242))
            .expect("the files"),
        [
            file(0, Kind::File, "/dev/pts/1"),
            file(3, Kind::LocalSocket, "/run/user/1000/bus"),
            file(4, Kind::Pipe, "pipe:[9]"),
            file(5, Kind::Ipv4, "127.0.0.1:631"),
            file(6, Kind::Unknown, "socket:[8]"),
        ]
    );
    let without_sockets = machine();
    std::fs::create_dir_all(without_sockets.path().join("proc/1/fd")).expect("none open");
    assert_eq!(
        Reader::open(without_sockets.path(), named.database())
            .expect("a reader")
            .process_files()
            .open_files(&target(1))
            .expect("no files"),
        []
    );
    lay(at, "proc/4242/fd/9", b"a file where a link is");
    let refused = reader
        .process_files()
        .open_files(&target(4242))
        .expect_err("no link");
    assert!(
        matches!(&refused, Error::Unreadable { path, source: Errno::INVAL } if *path == at.join("proc/4242/fd")),
        "{}",
        said(&refused)
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the descriptors' directory this test laid, closed to provoke"
    )]
    std::fs::set_permissions(&descriptors, std::fs::Permissions::from_mode(0o000))
        .expect("refused");
    let refused = reader
        .process_files()
        .open_files(&target(4242))
        .expect_err("refused");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the descriptors' directory this test laid, opened again"
    )]
    std::fs::set_permissions(&descriptors, std::fs::Permissions::from_mode(0o755))
        .expect("removable again");
    assert!(
        matches!(refused, Error::Refused { pid: 4242 }),
        "{}",
        said(&refused)
    );
}

#[test]
fn this_process_s_details_maps_and_files_are_its_own_to_read() {
    let named = named();
    let mut reader = Reader::open(Path::new("/"), named.database()).expect("a reader");
    let sample = reader.sample(&listed()).expect("a sample");
    let own = std::process::id();
    let this = sample
        .processes
        .iter()
        .find(|process| process.stat.pid == own)
        .expect("this process");
    let mine = Target {
        pid: own,
        start_ticks: this.stat.start_ticks,
        uid: this.uid,
        name: this.stat.name.clone(),
    };
    let details = reader.process_files().details(&mine).expect("the details");
    assert!(details.found.writable.is_some_and(|bytes| bytes > 0));
    let maps = reader.process_files().memory_maps(&mine).expect("the maps");
    let program = std::env::current_exe().expect("the test's program");
    assert!(
        maps.iter()
            .any(|map| std::path::Path::new(&map.path) == program),
        "the program is mapped"
    );
    let files = reader.process_files().open_files(&mine).expect("the files");
    assert!(
        files
            .windows(2)
            .all(|pair| pair[0].descriptor < pair[1].descriptor)
    );
    assert_ne!(files.len(), 0);
    let init = sample
        .processes
        .iter()
        .find(|process| process.stat.pid == 1)
        .expect("the first process");
    let first = Target {
        pid: 1,
        start_ticks: init.stat.start_ticks,
        uid: 0,
        name: "init".to_owned(),
    };
    let refused = reader
        .process_files()
        .memory_maps(&first)
        .expect_err("another user's");
    assert!(
        matches!(refused, Error::Refused { pid: 1 }),
        "{}",
        said(&refused)
    );
}
