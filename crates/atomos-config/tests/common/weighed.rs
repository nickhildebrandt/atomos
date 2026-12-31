// SPDX-License-Identifier: Apache-2.0

//! A machine's services as the kernel's out-of-memory killer weighs them,
//! stood in: what a claim about their weights decides where `systemctl
//! show -P` says what a case gives it, and the kernel's account of each
//! process (`/proc`), the control groups and the files a claim reads lie in
//! a directory of the case's own.

use std::fmt::Write as _;
use std::path::Path;

use atomos_config::expectations::Check;

/// A service on the stood-in machine.
pub(crate) struct Unit<'a> {
    /// Its unit: `systemd-logind.service`.
    pub(crate) name: &'a str,
    /// What systemd says of it besides its main process and its control
    /// group, each property by its name: `("OOMScoreAdjust", "-1000")`.
    pub(crate) said: &'a [(&'a str, &'a str)],
    /// Its processes, each by its number and its weight: the first its
    /// main process; none where it does not run.
    pub(crate) processes: &'a [(u32, i16)],
}

/// The paths a claim reads that the stood-in machine lays out under the
/// case's directory, each the start of a path as the claim names it.
const ROOTED: [&str; 8] = [
    "/proc/",
    "/etc/zfs/",
    "/run/zfs-zed/",
    "/sys/fs/cgroup",
    "/usr/share/dbus-1/",
    "/usr/lib/dbus-1/",
    "/usr/local/share/dbus-1/",
    "/dev/tcp/",
];

/// What `check` -- a script run by a shell -- decides, and what it printed,
/// on a machine running `units`, where each of `laid` is a file at a path
/// under one of [`ROOTED`] and what it holds: a connection read from, a
/// service of the bus's, what the bus's hoarder says (`/hoarded`), what a
/// zedlet of zed's weighs (`/zedlet-weighs`). Whom systemd was told to read
/// its configuration again is kept in `/told`.
pub(crate) fn decided(check: &Check, units: &[Unit<'_>], laid: &[(&str, &str)]) -> (bool, String) {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-weighed-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the case's own");
    let at = temporary.path();
    for unit in units {
        lay(at, unit);
    }
    for (path, holds) in laid {
        let file = at.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().expect("a file's directory")).expect("made");
        std::fs::write(file, holds).expect("written");
    }
    let bin = at.join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    atomos_testkit::executable::write(
        bin.join("systemctl"),
        format!(
            "#!/bin/sh\n[ \"$1 $2 $3\" = \"kill -s HUP\" ] && echo \"$4\" >> \"{at}/told\" && exit 0\n\
             [ \"$1 $2\" = \"show -P\" ] || exit 9\ncat \"{at}/said/$4/$3\"\n",
            at = at.display()
        ),
        0o755,
    );
    // An account's program, as `setpriv` would start it: the hoarder of the
    // bus's claim, which says what `/hoarded` holds, and ends as
    // `/hoarded-status` says, 0 where it says nothing.
    atomos_testkit::executable::write(
        bin.join("setpriv"),
        format!(
            "#!/bin/sh\ncat \"{at}/hoarded\"\nexit \"$(cat \"{at}/hoarded-status\" 2>/dev/null || echo 0)\"\n",
            at = at.display()
        ),
        0o755,
    );
    // A pool's event, as zed would meet it: where the claim laid its
    // zedlet, the zedlet's weight written as zed's child would write it --
    // what `/zedlet-weighs` holds -- and nothing where it laid none.
    std::fs::create_dir_all(at.join("run/zfs-zed")).expect("made");
    std::fs::create_dir_all(at.join("etc/zfs/zed.d")).expect("made");
    atomos_testkit::executable::write(
        bin.join("zpool"),
        format!(
            "#!/bin/sh\n[ -x \"{at}/etc/zfs/zed.d/all-atomos-weighed.sh\" ] || exit 0\n\
             cat \"{at}/zedlet-weighs\" > \"{at}/run/zfs-zed/atomos-zedlet-weighs\" 2>/dev/null\n",
            at = at.display()
        ),
        0o755,
    );
    let script = ROOTED.iter().fold(argv[2].clone(), |script, rooted| {
        script.replace(rooted, &format!("{}{rooted}", at.display()))
    });
    let ran = atomos_testkit::run::command(&argv[0])
        .args([&argv[1], &script])
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .expect("the shell runs");
    (
        ran.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        ),
    )
}

/// `unit` laid out under `at`: what systemd says of it, its control group
/// with its processes, and each process's weight as the kernel says it.
fn lay(at: &Path, unit: &Unit<'_>) {
    let said = at.join("said").join(unit.name);
    std::fs::create_dir_all(&said).expect("made");
    let group = format!("/system.slice/{}", unit.name);
    let main = unit.processes.first().map_or(0, |(pid, _)| *pid);
    let main = main.to_string();
    for (property, value) in [("MainPID", main.as_str()), ("ControlGroup", group.as_str())]
        .into_iter()
        .chain(unit.said.iter().copied())
    {
        std::fs::write(said.join(property), format!("{value}\n")).expect("written");
    }
    let cgroup = at.join(format!("sys/fs/cgroup{group}"));
    std::fs::create_dir_all(&cgroup).expect("made");
    let procs = unit
        .processes
        .iter()
        .fold(String::new(), |mut procs, (pid, _)| {
            writeln!(procs, "{pid}").expect("a string takes it");
            procs
        });
    std::fs::write(cgroup.join("cgroup.procs"), procs).expect("written");
    for (pid, weight) in unit.processes {
        let process = at.join(format!("proc/{pid}"));
        std::fs::create_dir_all(&process).expect("made");
        std::fs::write(process.join("oom_score_adj"), format!("{weight}\n")).expect("written");
        std::fs::write(process.join("comm"), "stand-in\n").expect("written");
    }
}
