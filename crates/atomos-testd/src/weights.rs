// SPDX-License-Identifier: Apache-2.0

//! The kernel's out-of-memory weights of a unit's processes, asked as the
//! claims of decision 0354's protected list ask them: `memory:protected/
//! <unit>`, `memory:protected_child/<unit>`, `ssh:connection_weighed` and
//! `ssh:outlives_a_killed_connection`. Each was a script its claim ran by
//! a shell; the fence of shell claims (D-20261227-1526-3) allows no new
//! one, so the daemon asks and judges them itself, and the claim runs it
//! by a direct argv.
//!
//! - `unit-weighs [--said-alone] [--policy <policy>] [--bus-services]
//!   [--connection <port> <weight>] <unit> <weight>`: the unit says the
//!   weight (`OOMScoreAdjust`) -- and, with `--policy`, that policy
//!   (`OOMPolicy`) --, its main process runs, and every process of its
//!   control group weighs it as the kernel reads it (`oom_score_adj` of
//!   proc(5)). `--said-alone` asks the manager's word alone, for a
//!   template's instance, which runs only while it works. `--connection`
//!   opens a connection to the unit on the loopback at `<port>`, reads
//!   its first line, and holds the main process to `<weight>` and every
//!   other process of the group to the connection's weight, at least one
//!   of them there; the unit's own word is not asked then, as the main
//!   process lifts itself out of reach (sshd).
//!   `--bus-services` holds every service of the system bus to a unit of
//!   systemd's (`SystemdService=`), or to systemd's own name, which runs
//!   `/bin/false`.
//! - `zedlet-weighs <unit> <pool> <weight> <zedlet> <said>`: a script
//!   `<unit>` (zed) runs for a pool's event weighs `<weight>`: the zedlet,
//!   laid at `<zedlet>`, writes its own weight to `<said>` as zed runs it
//!   for the event a scrub of `<pool>` makes, and is taken away again.
//!
//! Each says what it found on one line and ends 0, or says why not and
//! ends 1.

use std::io::{BufRead as _, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_error::said;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_systemd_client::manager::{self, Instance};
use atomos_systemd_client::service;

/// The daemon's word for [`unit_weighs`].
pub(crate) const UNIT_WEIGHS: &str = "unit-weighs";

/// The daemon's word for [`zedlet_weighs`].
pub(crate) const ZEDLET_WEIGHS: &str = "zedlet-weighs";

/// How long the manager is given to answer each call.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a connection's server is given to say its first line.
const GREETING: Duration = Duration::from_secs(10);

/// How often a pool is scrubbed for zed's event at the most, and how long
/// each scrub is given.
const SCRUBS: u32 = 5;

/// How long one scrub is given.
const SCRUB: Duration = Duration::from_secs(20);

/// Where the system bus's services are described, in the order the bus
/// reads them (dbus-daemon(1)).
const BUS_SERVICES: [&str; 3] = [
    "usr/share/dbus-1/system-services",
    "usr/lib/dbus-1/system-services",
    "usr/local/share/dbus-1/system-services",
];

/// What `unit-weighs` is told.
#[derive(Debug, PartialEq, Eq)]
struct Told {
    /// The unit.
    unit: String,
    /// The weight it is to say, and each of its processes to weigh.
    weight: i16,
    /// Only the manager's word, where the unit is a template's instance.
    alone: bool,
    /// The out-of-memory policy it is to say.
    policy: Option<String>,
    /// Whether the system bus's services are asked too.
    bus_services: bool,
    /// The port a connection is opened to, and the weight of its
    /// processes.
    connection: Option<(u16, i16)>,
}

/// What `arguments` tell `unit-weighs`, or why they tell nothing.
fn told(arguments: &[String]) -> Result<Told, String> {
    let mut rest = arguments;
    let (mut alone, mut policy, mut bus_services, mut connection) = (false, None, false, None);
    loop {
        match rest {
            [flag, tail @ ..] if flag == "--said-alone" => {
                alone = true;
                rest = tail;
            }
            [flag, tail @ ..] if flag == "--bus-services" => {
                bus_services = true;
                rest = tail;
            }
            [flag, value, tail @ ..] if flag == "--policy" => {
                policy = Some(value.clone());
                rest = tail;
            }
            [flag, port, weight, tail @ ..] if flag == "--connection" => {
                let port = port.parse().map_err(|_| format!("{port} is no port"))?;
                connection = Some((port, weighed(weight)?));
                rest = tail;
            }
            [flag, tail @ ..] if flag == "--" => {
                rest = tail;
                break;
            }
            _ => break,
        }
    }
    let [unit, weight] = rest else {
        return Err("told options, then a unit and its weight".to_owned());
    };
    if unit.is_empty() || unit.starts_with('-') {
        return Err(format!("{unit} is no unit"));
    }
    Ok(Told {
        unit: unit.clone(),
        weight: weighed(weight)?,
        alone,
        policy,
        bus_services,
        connection,
    })
}

/// A weight as proc(5) takes it: -1000 to 1000.
fn weighed(weight: &str) -> Result<i16, String> {
    weight
        .parse::<i16>()
        .ok()
        .filter(|weight| (-1000..=1000).contains(weight))
        .ok_or_else(|| format!("{weight} is no weight"))
}

/// What the manager says of a service.
#[derive(Debug, Default)]
struct Said {
    /// Its main process: 0 where none runs.
    main: u32,
    /// Its control group below the hierarchy's root.
    group: String,
    /// Its weight (`OOMScoreAdjust`).
    weight: i32,
    /// Its out-of-memory policy (`OOMPolicy`).
    policy: String,
}

/// What the manager on its private socket says of `unit`, loaded first
/// where it is not, as `systemctl show` loads it.
fn asked(unit: &str) -> Result<Said, String> {
    let mut bus = PeerConnection::open(manager::PRIVATE_SOCKET, PATIENCE)
        .map_err(|error| format!("its manager could not be reached: {}", said(&error)))?;
    let failed = |error: atomos_systemd_client::Error| format!("{unit}: {}", said(&error));
    let path = manager::load_unit(Instance::System, unit)
        .and_then(|call| call.on(&mut bus, PATIENCE))
        .map_err(failed)?;
    Ok(Said {
        main: service::MAIN_PID
            .of(Instance::System, &path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(failed)?,
        group: service::CONTROL_GROUP
            .of(Instance::System, &path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(failed)?,
        weight: service::OOM_SCORE_ADJUST
            .of(Instance::System, &path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(failed)?,
        policy: service::OOM_POLICY
            .of(Instance::System, &path)
            .and_then(|call| call.on(&mut bus, PATIENCE))
            .map_err(failed)?,
    })
}

/// The main process of `unit` as its manager says it: 0 where none runs.
pub(crate) fn main_of(unit: &str) -> Result<u32, String> {
    asked(unit).map(|said| said.main)
}

/// What the manager says of the unit, held to what `told` asks of it.
fn said_as_told(told: &Told, said: &Said) -> Result<(), String> {
    let unit = &told.unit;
    // A unit asked with a connection weighs its connections as its unit
    // says, and its main process lifts itself out of reach: its main
    // process's weight is asked of the kernel alone.
    if told.connection.is_none() && said.weight != i32::from(told.weight) {
        return Err(format!(
            "{unit} says OOMScoreAdjust={}, not {}",
            said.weight, told.weight
        ));
    }
    if let Some(policy) = &told.policy
        && said.policy != *policy
    {
        return Err(format!(
            "{unit} says OOMPolicy={}, not {policy}",
            said.policy
        ));
    }
    Ok(())
}

/// The weight of the process `pid` as the kernel under `root` reads it:
/// `None` where the process has ended.
fn weight_of(root: &Path, pid: u32) -> Option<i16> {
    std::fs::read_to_string(root.join(format!("proc/{pid}/oom_score_adj")))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// What the process `pid` runs, as the kernel under `root` names it.
fn command_of(root: &Path, pid: u32) -> String {
    std::fs::read_to_string(root.join(format!("proc/{pid}/comm")))
        .map(|comm| comm.trim().to_owned())
        .unwrap_or_default()
}

/// The processes of the control group `group` under `root`.
fn processes(root: &Path, group: &str) -> Result<Vec<u32>, String> {
    let file = root
        .join("sys/fs/cgroup")
        .join(group.trim_start_matches('/'))
        .join("cgroup.procs");
    let listed = std::fs::read_to_string(&file)
        .map_err(|error| format!("{} could not be read: {}", file.display(), said(&error)))?;
    Ok(listed
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect())
}

/// How many processes of `unit`'s group under `root` weigh `weight`, where
/// each one still running does and its main process `main` runs; with
/// `connection`, the main process weighs `weight` and each other process
/// the connection's weight, one at least. Or why not.
fn group_weighs(
    root: &Path,
    unit: &str,
    (main, group): (u32, &str),
    weight: i16,
    connection: Option<i16>,
) -> Result<String, String> {
    if main == 0 {
        return Err(format!("{unit} has no main process"));
    }
    let mut counted = 0_usize;
    for pid in processes(root, group)? {
        let Some(weighs) = weight_of(root, pid) else {
            continue;
        };
        let (expected, what) = match connection {
            Some(theirs) if pid != main => (theirs, "the connection's process"),
            _ if pid == main => (weight, "its main process"),
            _ => (weight, "process"),
        };
        if weighs != expected {
            return Err(format!(
                "{what} {pid} ({}) of {unit} weighs {weighs}, not {expected}",
                command_of(root, pid)
            ));
        }
        if connection.is_none() || pid != main {
            counted += 1;
        }
    }
    match connection {
        Some(theirs) if counted == 0 => Err(format!(
            "{unit} started no process for the connection it took, to weigh {theirs}"
        )),
        Some(theirs) => Ok(format!(
            "{unit}'s main process {main} weighs {weight}, the connection's {counted} processes {theirs}"
        )),
        None => Ok(format!(
            "{unit}: its {counted} processes weigh {weight}, its main process {main} among them"
        )),
    }
}

/// Whether every service of the system bus under `root` is started by
/// systemd as a unit of its own (`SystemdService=`), or is systemd's own
/// name, whose file runs `/bin/false`: a service the bus started itself
/// would run out of the killer's reach with it.
fn bus_services_started_by_systemd(root: &Path) -> Result<(), String> {
    for directory in BUS_SERVICES {
        let directory = root.join(directory);
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "service")
            })
            .collect();
        files.sort();
        for file in files {
            let text = std::fs::read_to_string(&file).map_err(|error| {
                format!("{} could not be read: {}", file.display(), said(&error))
            })?;
            let named = text.lines().any(|line| {
                line.starts_with("SystemdService=") || line.trim_end() == "Exec=/bin/false"
            });
            if !named {
                return Err(format!(
                    "{} names no unit of systemd's: the bus would start its program itself, out \
                     of the killer's reach",
                    file.display()
                ));
            }
        }
    }
    Ok(())
}

/// A connection to the loopback at `port`, its first line read: kept open
/// while the server's processes for it are weighed.
fn connected(port: u16) -> Result<TcpStream, String> {
    let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let stream = TcpStream::connect_timeout(&at, GREETING)
        .map_err(|error| format!("no connection was taken on {at}: {}", said(&error)))?;
    stream
        .set_read_timeout(Some(GREETING))
        .map_err(|error| format!("{at}: {}", said(&error)))?;
    let mut line = String::new();
    BufReader::new(&stream)
        .read_line(&mut line)
        .map_err(|error| format!("{at} said nothing within {GREETING:?}: {}", said(&error)))?;
    if line.is_empty() {
        return Err(format!("{at} closed the connection before it said a line"));
    }
    Ok(stream)
}

/// `unit-weighs`: what the unit and its processes weigh, held to what the
/// claim tells it, said on one line.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn unit_weighs(arguments: &[String]) -> ExitCode {
    let came = told(arguments).and_then(|told| {
        let manager_said = asked(&told.unit)?;
        said_as_told(&told, &manager_said)?;
        if told.bus_services {
            bus_services_started_by_systemd(Path::new("/"))?;
        }
        if told.alone {
            println!("{} says OOMScoreAdjust={}", told.unit, told.weight);
            return Ok(());
        }
        let _kept = told
            .connection
            .map(|(port, _)| connected(port))
            .transpose()?;
        let line = group_weighs(
            Path::new("/"),
            &told.unit,
            (manager_said.main, &manager_said.group),
            told.weight,
            told.connection.map(|(_, weight)| weight),
        )?;
        println!("{line}");
        Ok(())
    });
    crate::program::exited(UNIT_WEIGHS, came)
}

/// What `arguments` tell `zedlet-weighs`: the unit, the pool, the weight,
/// the zedlet's path and the path it writes its weight to.
fn told_zedlet(arguments: &[String]) -> Result<(&str, &str, i16, &Path, &Path), String> {
    let [unit, pool, weight, zedlet, written] = arguments else {
        return Err("told a unit, a pool, a weight, a zedlet's path and its file".to_owned());
    };
    Ok((
        unit,
        pool,
        weighed(weight)?,
        Path::new(zedlet),
        Path::new(written),
    ))
}

/// The zedlet's text: it writes the weight it runs at to `written`.
fn zedlet_text(written: &Path) -> String {
    format!(
        "#!/bin/sh\ncat /proc/$$/oom_score_adj > {}\n",
        written.display()
    )
}

/// `main` told to read its zedlets again.
fn reread(main: u32) -> Result<(), String> {
    let pid = i32::try_from(main)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| format!("{main} is no process"))?;
    kill_process(pid, Signal::HUP)
        .map_err(|error| format!("zed's process {main} could not be told: {}", said(&error)))
}

/// What a zedlet wrote, where it wrote anything.
fn written_weight(written: &Path) -> Option<String> {
    std::fs::read_to_string(written)
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// `zedlet-weighs`: the weight a script zed runs for a pool's event runs
/// at, held to the claim's, said on one line.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn zedlet_weighs(arguments: &[String]) -> ExitCode {
    let came = told_zedlet(arguments).and_then(|(unit, pool, weight, zedlet, written)| {
        let main = asked(unit)?.main;
        if main == 0 {
            return Err(format!("{unit} has no main process to lay a zedlet for"));
        }
        let _ = std::fs::remove_file(written);
        std::fs::write(zedlet, zedlet_text(written))
            .and_then(|()| std::fs::set_permissions(zedlet, std::fs::Permissions::from_mode(0o755)))
            .map_err(|error| format!("{} could not be laid: {}", zedlet.display(), said(&error)))?;
        let found = reread(main).map(|()| {
            for _ in 0..SCRUBS {
                let _ = crate::answer::ran_once(&["zpool", "scrub", "-w", pool], SCRUB);
                if written_weight(written).is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            written_weight(written)
        });
        let _ = std::fs::remove_file(zedlet);
        let _ = reread(main);
        let weighs = found?.unwrap_or_default();
        if weighs != weight.to_string() {
            return Err(format!(
                "a zedlet {unit} ran for an event of {pool} weighed '{weighs}', not {weight}"
            ));
        }
        println!("a zedlet {unit} ran for an event of {pool} weighed {weight}");
        Ok(())
    });
    crate::program::exited(ZEDLET_WEIGHS, came)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Told, bus_services_started_by_systemd, group_weighs, said_as_told, told, told_zedlet,
        zedlet_text,
    };

    /// A machine stood in under a directory of the test's own: each
    /// process with its weight and its command, in the control group
    /// `group`.
    fn machine(group: &str, processes: &[(u32, i16)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        let cgroup = root
            .path()
            .join("sys/fs/cgroup")
            .join(group.trim_start_matches('/'));
        std::fs::create_dir_all(&cgroup).expect("the group");
        let mut listed = String::new();
        for (pid, weight) in processes {
            use std::fmt::Write as _;
            let proc = root.path().join(format!("proc/{pid}"));
            std::fs::create_dir_all(&proc).expect("the process");
            std::fs::write(proc.join("oom_score_adj"), format!("{weight}\n")).expect("its weight");
            std::fs::write(proc.join("comm"), "thing\n").expect("its command");
            writeln!(listed, "{pid}").expect("written");
        }
        std::fs::write(cgroup.join("cgroup.procs"), listed).expect("the group's processes");
        root
    }

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// Verifies: decision 0354, item 2 (the protected list's weights).
    /// Technique: equivalence classes of a unit's processes -- each at the
    /// weight, one child not, the main process not, no main process, a
    /// process ended between the list and its weight. Oracle: every process
    /// of the group that still runs weighs the unit's weight.
    #[test]
    fn a_unit_weighs_its_weight_only_where_each_of_its_processes_does() {
        let group = "/system.slice/systemd-logind.service";
        let unit = "systemd-logind.service";
        let all = machine(group, &[(10, -1000), (11, -1000)]);
        let line = group_weighs(all.path(), unit, (10, group), -1000, None).expect("held");
        assert_eq!(
            line,
            "systemd-logind.service: its 2 processes weigh -1000, its main process 10 among them"
        );
        let child = machine(group, &[(10, -1000), (11, 0)]);
        let why = group_weighs(child.path(), unit, (10, group), -1000, None).expect_err("a child");
        assert_eq!(
            why,
            "process 11 (thing) of systemd-logind.service weighs 0, not -1000"
        );
        let main = machine(group, &[(10, 0)]);
        let why = group_weighs(main.path(), unit, (10, group), -1000, None).expect_err("main");
        assert!(why.starts_with("its main process 10"), "{why}");
        let why = group_weighs(all.path(), unit, (0, group), -1000, None).expect_err("none");
        assert_eq!(why, "systemd-logind.service has no main process");
        // A process listed whose weight can no longer be read has ended.
        let ended = machine(group, &[(10, -1000)]);
        let procs = ended
            .path()
            .join("sys/fs/cgroup/system.slice/systemd-logind.service/cgroup.procs");
        std::fs::write(&procs, "10\n12\n").expect("an ended process listed");
        let line = group_weighs(ended.path(), unit, (10, group), -1000, None).expect("held");
        assert!(line.contains("its 1 processes"), "{line}");
    }

    /// Verifies: decision 0354 (sshd's connection at any process's weight).
    /// Technique: equivalence classes -- the listener out of reach and the
    /// connection's processes at 0; the connection's at -1000, which a
    /// person's shell would inherit; no process for the connection.
    /// Oracle: the listener weighs -1000 and each other process 0, one at
    /// least.
    #[test]
    fn a_connection_s_processes_weigh_any_process_s_weight_beside_the_listener() {
        let group = "/system.slice/ssh.service";
        let held = machine(group, &[(20, -1000), (21, 0), (22, 0)]);
        let line =
            group_weighs(held.path(), "ssh.service", (20, group), -1000, Some(0)).expect("held");
        assert_eq!(
            line,
            "ssh.service's main process 20 weighs -1000, the connection's 2 processes 0"
        );
        let out = machine(group, &[(20, -1000), (21, -1000)]);
        let why = group_weighs(out.path(), "ssh.service", (20, group), -1000, Some(0))
            .expect_err("out of reach");
        assert_eq!(
            why,
            "the connection's process 21 (thing) of ssh.service weighs -1000, not 0"
        );
        let alone = machine(group, &[(20, -1000)]);
        let why = group_weighs(alone.path(), "ssh.service", (20, group), -1000, Some(0))
            .expect_err("none");
        assert!(why.contains("started no process"), "{why}");
    }

    /// Verifies: decision 0354, item 2 (the bus, an addition by purpose).
    /// Technique: equivalence classes of the bus's services. Oracle: a
    /// service the bus would start itself, out of reach with it, fails;
    /// systemd's own name, which runs `/bin/false`, and a unit of
    /// systemd's pass.
    #[test]
    fn the_bus_holds_only_where_every_service_of_it_is_started_by_systemd() {
        let root = tempfile::tempdir().expect("a directory");
        let services = root.path().join("usr/share/dbus-1/system-services");
        std::fs::create_dir_all(&services).expect("the directory");
        std::fs::write(
            services.join("org.freedesktop.login1.service"),
            "[D-BUS Service]\nName=org.freedesktop.login1\nExec=/bin/false\nUser=root\nSystemdService=dbus-org.freedesktop.login1.service\n",
        )
        .expect("a service");
        std::fs::write(
            services.join("org.freedesktop.systemd1.service"),
            "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
        )
        .expect("systemd's own");
        bus_services_started_by_systemd(root.path()).expect("held");
        std::fs::write(
            services.join("org.example.Thing.service"),
            "[D-BUS Service]\nName=org.example.Thing\nExec=/usr/libexec/thing\nUser=root\n",
        )
        .expect("a service of its own");
        let why = bus_services_started_by_systemd(root.path()).expect_err("started by the bus");
        assert!(
            why.ends_with("org.example.Thing.service names no unit of systemd's: the bus would start its program itself, out of the killer's reach"),
            "{why}"
        );
    }

    /// Verifies: decision 0354 (the claims' words). Technique: partition of
    /// the words told -- each option, none, a weight out of proc(5)'s range,
    /// a unit missing. Oracle: the words the claims write are read as
    /// written, anything else refused.
    #[test]
    fn unit_weighs_reads_the_words_its_claims_write_and_refuses_others() {
        assert_eq!(
            told(&words("systemd-logind.service -1000")),
            Ok(Told {
                unit: "systemd-logind.service".to_owned(),
                weight: -1000,
                alone: false,
                policy: None,
                bus_services: false,
                connection: None,
            })
        );
        assert_eq!(
            told(&words("--said-alone --policy continue -- ssh.service 0")),
            Ok(Told {
                unit: "ssh.service".to_owned(),
                weight: 0,
                alone: true,
                policy: Some("continue".to_owned()),
                bus_services: false,
                connection: None,
            })
        );
        assert_eq!(
            told(&words("--connection 22 0 ssh.service -1000")).map(|told| told.connection),
            Ok(Some((22, 0)))
        );
        assert_eq!(
            told(&words("--bus-services dbus.service -1000")).map(|told| told.bus_services),
            Ok(true)
        );
        assert!(told(&words("dbus.service -1001")).is_err());
        assert!(told(&words("dbus.service")).is_err());
        assert!(told(&words("--connection port 0 ssh.service 0")).is_err());
        assert!(told(&words("--unknown dbus.service -1000")).is_err());
    }

    /// Verifies: decision 0354 (what the manager says). Technique:
    /// equivalence classes of the weight and the policy said. Oracle: the
    /// weight the list gives, and the policy where one is asked.
    #[test]
    fn the_unit_says_the_weight_and_the_policy_it_is_told() {
        let told = told(&words("--policy continue ssh.service 0")).expect("told");
        let said = |weight, policy: &str| super::Said {
            weight,
            policy: policy.to_owned(),
            ..super::Said::default()
        };
        said_as_told(&told, &said(0, "continue")).expect("held");
        assert_eq!(
            said_as_told(&told, &said(0, "stop")),
            Err("ssh.service says OOMPolicy=stop, not continue".to_owned())
        );
        assert_eq!(
            said_as_told(&told, &said(-1000, "continue")),
            Err("ssh.service says OOMScoreAdjust=-1000, not 0".to_owned())
        );
        let connected = super::told(&words("--connection 22 0 ssh.service -1000")).expect("told");
        said_as_told(&connected, &said(0, "continue")).expect("its main process asked alone");
    }

    /// Verifies: decision 0354 (a listed unit's children). Technique:
    /// partition of the words told. Oracle: five words, the weight in
    /// proc(5)'s range; the zedlet writes its own weight where it is told.
    #[test]
    fn zedlet_weighs_reads_its_words_and_lays_a_zedlet_that_writes_its_weight() {
        let told = words("zfs-zed.service tank -1000 /etc/zfs/zed.d/all-atomos.sh /run/said");
        let (unit, pool, weight, zedlet, written) = told_zedlet(&told).expect("told");
        assert_eq!((unit, pool, weight), ("zfs-zed.service", "tank", -1000));
        assert_eq!(zedlet, Path::new("/etc/zfs/zed.d/all-atomos.sh"));
        assert_eq!(
            zedlet_text(written),
            "#!/bin/sh\ncat /proc/$$/oom_score_adj > /run/said\n"
        );
        assert!(told_zedlet(&words("zfs-zed.service tank -1000")).is_err());
        assert!(told_zedlet(&words("zfs-zed.service tank x /a /b")).is_err());
    }
}
