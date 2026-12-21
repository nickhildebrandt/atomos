// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader, over a root a test lays out as a machine's -- its `proc`,
//! `sys` and `etc/passwd` -- and over this machine's own: what a sample
//! holds, what it passes over and what it refuses.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use atomos_system_monitor_model::proc;
use atomos_system_monitor_model::reader::{self, Error, Reader};
use atomos_system_monitor_model::sample::Source as _;
use tempfile::TempDir;

/// A process's `stat` line, `name` its name.
fn stat_line(pid: u32, name: &str, user_ticks: u64) -> String {
    format!(
        "{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 {user_ticks} 5 0 0 20 0 1 0 {} 8970240 1365 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
        1000 + pid
    )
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
    lay(
        at,
        "etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000::/home/ada:/bin/bash\n",
    );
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
    let root = machine();
    let mut reader = Reader::open(root.path()).expect("a reader");
    let sample = reader.sample(true).expect("a sample");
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
    let page = u64::try_from(atomos_syscall::system::page_size().expect("a page")).expect("a size");
    assert_eq!((bash.resident, bash.shared), (300 * page, 100 * page));
    assert_eq!(bash.io.map(|io| io.write_bytes), Some(8192));
    assert_eq!(bash.arguments, ["/usr/bin/bash", "--flag"]);
    assert_eq!(reader.accounts().name(1000), Some("ada"));
}

#[test]
fn the_accounts_are_read_again_with_each_sample() {
    let root = machine();
    let mut reader = Reader::open(root.path()).expect("a reader");
    assert_eq!(reader.accounts().name(1001), None);
    lay(
        root.path(),
        "etc/passwd",
        b"bob:x:1001:1001::/home/bob:/bin/sh\n",
    );
    reader.sample(true).expect("a sample");
    assert_eq!(reader.accounts().name(1001), Some("bob"));
}

#[test]
fn a_look_for_the_graphs_reads_no_process_and_no_account() {
    let root = machine();
    let mut reader = Reader::open(root.path()).expect("a reader");
    // The accounts are gone: a look that read them would fail. The
    // machine's two processes are not in the look.
    std::fs::remove_file(root.path().join("etc/passwd")).expect("the accounts removed");
    let sample = reader.sample(false).expect("a sample");
    assert_eq!(sample.processes, []);
    assert_eq!(sample.omitted, 0);
    assert_eq!(sample.uptime.centiseconds, 100_050);
    assert_eq!(reader.accounts().name(1000), Some("ada"));
    reader
        .sample(true)
        .expect_err("a look with the processes reads the accounts");
}

#[test]
fn a_process_that_ended_while_it_was_read_is_passed_over() {
    let root = machine();
    let at = root.path();
    // Listed, and gone before its directory is opened.
    symlink(at.join("proc/no-such"), at.join("proc/77")).expect("a link");
    // Its directory opened, and its files gone.
    std::fs::create_dir_all(at.join("proc/78")).expect("a directory");
    lay_process(at, 79, "cut", 1000);
    std::fs::remove_file(at.join("proc/79/cmdline")).expect("removed");
    let sample = Reader::open(at)
        .expect("a reader")
        .sample(true)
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
    let root = machine();
    let at = root.path();
    // Another user's directory under `hidepid=noaccess`: listed, and its
    // opening refused.
    lay_process(at, 80, "hidden", 1001);
    std::fs::set_permissions(at.join("proc/80"), std::fs::Permissions::from_mode(0o000))
        .expect("a directory refused");
    // A process whose file a security module refuses.
    lay_process(at, 81, "guarded", 1001);
    std::fs::set_permissions(
        at.join("proc/81/stat"),
        std::fs::Permissions::from_mode(0o000),
    )
    .expect("a file refused");
    let sample = Reader::open(at)
        .expect("a reader")
        .sample(true)
        .expect("a sample");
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
    let root = machine();
    let at = root.path();
    std::fs::remove_file(at.join("proc/4242/io")).expect("removed");
    std::fs::create_dir(at.join("proc/4242/io")).expect("a directory read refuses");
    std::fs::remove_file(at.join("proc/1/io")).expect("removed");
    let sample = Reader::open(at)
        .expect("a reader")
        .sample(true)
        .expect("a sample");
    assert_eq!(sample.processes.len(), 2);
    assert!(sample.processes.iter().all(|process| process.io.is_none()));
}

#[test]
fn a_long_command_line_is_cut_at_the_bound() {
    let root = machine();
    let long = format!("/usr/bin/bash\0{}\0", "x".repeat(reader::PROCESS_FILE * 2));
    lay(root.path(), "proc/4242/cmdline", long.as_bytes());
    let sample = Reader::open(root.path())
        .expect("a reader")
        .sample(true)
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
    let root = machine();
    let proc = root.path().join("proc");
    for pid in 100_000..100_000 + u32::try_from(reader::PROCESSES).expect("a count") {
        symlink("no-such", proc.join(pid.to_string())).expect("a link");
    }
    let sample = Reader::open(root.path())
        .expect("a reader")
        .sample(true)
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
    let root = machine();
    let at = root.path();
    let missing = at.join("nowhere");
    let refused = Reader::open(&missing).expect_err("no root");
    assert!(
        matches!(&refused, Error::Unreadable { path, source: Errno::NOENT } if *path == missing),
        "{}",
        said(&refused)
    );
    std::fs::remove_file(at.join("etc/passwd")).expect("removed");
    let refused = Reader::open(at).expect_err("no accounts");
    assert_eq!(
        said(&refused),
        format!(
            "{} cannot be read: {}",
            at.join("etc/passwd").display(),
            Errno::NOENT
        )
    );
    lay(at, "etc/passwd", b"+\nroot:x:0:0:root:/root:/bin/sh\n");
    let reader = Reader::open(at).expect("a compat line passed over");
    assert_eq!(reader.accounts().name(0), Some("root"));
    let bare = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let refused = Reader::open(bare.path()).expect_err("no proc");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == bare.path().join("proc"))
    );
}

#[test]
fn a_file_that_is_not_the_kernel_s_is_refused_with_its_path() {
    let cases: [(&str, &[u8], &str); 4] = [
        ("proc/uptime", b"soon", "proc/uptime"),
        ("proc/4242/stat", b"4242 bash", "proc/4242/stat"),
        ("proc/4242/statm", b"1 2", "proc/4242/statm"),
        ("proc/4242/status", b"Name:\tbash\n", "proc/4242/status"),
    ];
    for (file, bytes, shown) in cases {
        let root = machine();
        lay(root.path(), file, bytes);
        let refused = Reader::open(root.path())
            .expect("a reader")
            .sample(true)
            .expect_err("malformed");
        assert!(
            matches!(&refused, Error::Malformed { path, source: proc::Error::Malformed { .. } } if *path == root.path().join(shown)),
            "{}",
            said(&refused)
        );
    }
    let root = machine();
    lay(root.path(), "proc/4242/io", b"read_bytes: x\n");
    let refused = Reader::open(root.path())
        .expect("a reader")
        .sample(true)
        .expect_err("malformed");
    assert!(
        matches!(&refused, Error::Malformed { path, .. } if *path == root.path().join("proc/4242/io"))
    );
}

#[test]
fn a_file_the_reader_cannot_read_is_refused_with_its_path() {
    let root = machine();
    let at = root.path();
    std::fs::remove_file(at.join("proc/4242/statm")).expect("removed");
    std::fs::create_dir(at.join("proc/4242/statm")).expect("a directory");
    let refused = Reader::open(at)
        .expect("a reader")
        .sample(true)
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == at.join("proc/4242/statm")),
        "{}",
        said(&refused)
    );

    let root = machine();
    let at = root.path();
    lay(at, "proc/5", b"a file where a process's directory is");
    let refused = Reader::open(at)
        .expect("a reader")
        .sample(true)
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
    let refused = Reader::open(at)
        .expect("a reader")
        .sample(true)
        .expect_err("unreadable");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == at.join("proc/meminfo")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_proc_that_cannot_be_listed_is_refused_with_its_path() {
    let root = machine();
    let mut reader = Reader::open(root.path()).expect("a reader");
    std::fs::remove_dir_all(root.path().join("proc")).expect("removed");
    let refused = reader.sample(true).expect_err("unlisted");
    assert!(
        matches!(&refused, Error::Unreadable { path, .. } if *path == root.path().join("proc")),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_machine_file_beyond_the_bound_is_refused_not_cut() {
    let root = machine();
    let mut long = b"cpu  10 0 10 100 0 0 0 0 0 0\nbtime 1\n".to_vec();
    long.resize(reader::SYSTEM_FILE + 1, b'\n');
    lay(root.path(), "proc/stat", &long);
    let refused = Reader::open(root.path())
        .expect("a reader")
        .sample(true)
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
    let mut reader = Reader::open(Path::new("/")).expect("a reader");
    let sample = reader.sample(true).expect("a sample");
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
    let file_systems = reader.mounts().file_systems().expect("the file systems");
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
