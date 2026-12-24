// SPDX-License-Identifier: Apache-2.0

//! The network a test program runs in (CONTRIBUTING §5d rule 33), and the
//! bond that ends it with its runner.
//!
//! **A network of its own.** A user and a network namespace made for the
//! program as it starts, its user and group mapped to themselves, the
//! loopback up and nothing else -- no card, no route -- and the program run
//! with no capability, as the user it is. A test that reaches past the
//! machine fails there at once and every time, where on the machine's
//! network it would ask the world and pass or fail by its answer.
//!
//! The driver forbids `unsafe` and links no `atomos-syscall`, whose calls a
//! child would make between its fork and its exec. So the namespace is made
//! by three programs in turn, each replacing the one before in the one
//! process the runner started -- the same ID, the same parent, the same
//! group, the same log:
//!
//! 1. util-linux's `unshare --user --map-current-user --net --keep-caps`,
//!    which makes the namespaces and keeps the capabilities a user
//!    namespace gives its creator, over that namespace alone;
//! 2. the driver's own stage, `cargo xtask programs enter` ([`enter`]):
//!    it binds itself to the runner (`PR_SET_PDEATHSIG`: the kernel kills
//!    the program where the runner dies first -- killed itself, by the
//!    OOM killer or a timeout's KILL, it can end no program's group --
//!    and it ends at once where the runner died before the bond was made),
//!    brings the loopback up (`ip link set lo up`) and keeps the ephemeral
//!    ports to a range where one is asked;
//! 3. util-linux's `setpriv --inh-caps=-all --ambient-caps=-all`, which
//!    gives every capability up before the program: run by a user who is
//!    not root, it holds none.
//!
//! **The machine's network.** A program that needs the machine itself
//! (`ci/machine-bound.tsv`), and the tests behind the `network` feature,
//! run on it: started through the driver's stage alone, which binds it to
//! the runner and makes no namespace.

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;
use atomos_syscall_process::process::{Signal, set_parent_process_death_signal};

use super::bound::Network;
use crate::process::Program;

/// util-linux's `unshare`, which makes the namespaces.
pub const UNSHARE: &str = "/usr/bin/unshare";

/// util-linux's `setpriv`, which gives the capabilities up.
pub const SETPRIV: &str = "/usr/bin/setpriv";

/// iproute2's `ip`, which brings the loopback up.
pub const IP: &str = "/usr/sbin/ip";

/// The task of the driver's own the stage of step 2 is.
pub const ENTER: [&str; 2] = ["programs", "enter"];

/// The status of a program that could not be started, as a shell says it
/// of a command it cannot run.
pub const NOT_STARTED: u8 = 126;

/// How long the loopback's `ip` may take.
const LOOPBACK: Duration = Duration::from_secs(60);

/// The file of the ephemeral ports' range of the network a process is in.
const PORTS: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// The ephemeral ports a program's network is kept to: `low` to `high`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// The lowest.
    pub low: u16,
    /// The highest.
    pub high: u16,
}

/// The program `program`, handed `arguments`, as the runner whose ID is
/// `runner` starts it in `network` through `driver`, the driver's own
/// program: the words of the one command, the first the program the
/// runner starts. A runner that is none binds nothing: the flakes stage's,
/// whose programs `timeout` starts, and ends.
#[must_use]
pub fn command(
    driver: &Path,
    runner: Option<u32>,
    network: Network,
    ports: Option<Ports>,
    program: &str,
    arguments: &[String],
) -> Vec<OsString> {
    let mut words: Vec<OsString> = Vec::new();
    if network == Network::Own {
        words.extend(
            [
                UNSHARE,
                "--user",
                "--map-current-user",
                "--net",
                "--keep-caps",
                "--",
            ]
            .map(OsString::from),
        );
    }
    words.push(driver.as_os_str().to_owned());
    words.extend(ENTER.map(OsString::from));
    words.push(
        runner
            .map_or_else(|| "-".to_owned(), |runner| runner.to_string())
            .into(),
    );
    words.push(network.word().into());
    words.push(
        ports
            .map_or_else(
                || "-".to_owned(),
                |ports| format!("{}-{}", ports.low, ports.high),
            )
            .into(),
    );
    words.push("--".into());
    words.push(program.into());
    words.extend(arguments.iter().map(OsString::from));
    words
}

/// What `programs enter` was handed: `<runner> own|machine <low>-<high>|-
/// -- <program> [<argument>...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entered {
    /// The runner's ID, where it binds the program to its runner.
    pub runner: Option<u32>,
    /// The network.
    pub network: Network,
    /// The ports, where kept to a range.
    pub ports: Option<Ports>,
    /// The program and its arguments.
    pub program: Vec<String>,
}

/// `arguments` read as `programs enter` takes them; none where they are no
/// such words.
#[must_use]
pub fn entered(arguments: &[String]) -> Option<Entered> {
    let [runner, network, ports, separator, program @ ..] = arguments else {
        return None;
    };
    if separator != "--" || program.is_empty() {
        return None;
    }
    let ports = match ports.as_str() {
        "-" => None,
        range => {
            let (low, high) = range.split_once('-')?;
            Some(Ports {
                low: low.parse().ok()?,
                high: high.parse().ok()?,
            })
        }
    };
    Some(Entered {
        runner: match runner.as_str() {
            "-" => None,
            runner => Some(runner.parse().ok()?),
        },
        network: Network::of(network)?,
        ports,
        program: program.to_vec(),
    })
}

/// `cargo xtask programs enter`: the program bound to its runner, in the
/// network made for it, and turned into it (the module's step 2). Says why
/// on its standard output -- the program's log -- and ends with
/// [`NOT_STARTED`] where the program is not started.
pub fn enter(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let Some(entered) = entered(arguments) else {
        output.error(
            "programs enter takes <runner> own|machine <low>-<high>|- -- <program> [<argument>...]",
        );
        return ExitCode::from(crate::task::USAGE);
    };
    let error = match prepared(&entered) {
        Ok(program) => Unstarted::Exec(program.replace_this_process()),
        Err(error) => error,
    };
    atomos_output::answer(&format!(
        "the program could not be started {}: {}\n",
        said(entered.network),
        atomos_error::said(&error)
    ));
    ExitCode::from(NOT_STARTED)
}

/// Why the stage did not turn into the program.
#[derive(Debug, thiserror::Error)]
pub enum Unstarted {
    /// It could not be bound to its runner.
    #[error("it could not be bound to its runner")]
    Bond(#[source] atomos_syscall_process::Errno),
    /// Its runner ended before it started.
    #[error("its runner ended before it started")]
    RunnerEnded,
    /// The loopback's `ip` could not be run.
    #[error(transparent)]
    Loopback(#[from] crate::process::Error),
    /// The loopback's `ip` refused.
    #[error("{IP} link set lo up ended with status {status}: {said}")]
    LoopbackRefused {
        /// Its status.
        status: i32,
        /// What it said.
        said: String,
    },
    /// The ephemeral ports could not be kept to their range.
    #[error("{PORTS} could not be written")]
    Ports(#[source] std::io::Error),
    /// The kernel refused to turn this process into the program.
    #[error(transparent)]
    Exec(std::io::Error),
}

/// Where a program runs, as a person reads it.
#[must_use]
pub fn said(network: Network) -> &'static str {
    match network {
        Network::Own => "in a network of its own",
        Network::Machine => "on the machine's network",
    }
}

/// The program `entered` names, this process bound to the runner and in
/// its network: what this process is turned into.
fn prepared(entered: &Entered) -> Result<Program, Unstarted> {
    if let Some(runner) = entered.runner {
        set_parent_process_death_signal(Some(Signal::KILL)).map_err(Unstarted::Bond)?;
        if std::os::unix::process::parent_id() != runner {
            return Err(Unstarted::RunnerEnded);
        }
    }
    let environment: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let (file, arguments) = match entered.network {
        Network::Machine => (entered.program[0].clone(), entered.program[1..].to_vec()),
        Network::Own => {
            let said = Program::new(IP)
                .args(["link", "set", "lo", "up"])
                .output(LOOPBACK)?;
            if !said.exit.success() {
                return Err(Unstarted::LoopbackRefused {
                    status: said.exit.status(),
                    said: String::from_utf8_lossy(&said.errors).trim_end().to_owned(),
                });
            }
            if let Some(ports) = entered.ports {
                std::fs::write(PORTS, format!("{} {}\n", ports.low, ports.high))
                    .map_err(Unstarted::Ports)?;
            }
            let mut arguments = vec![
                "--inh-caps=-all".to_owned(),
                "--ambient-caps=-all".to_owned(),
                "--".to_owned(),
            ];
            arguments.extend(entered.program.iter().cloned());
            (SETPRIV.to_owned(), arguments)
        }
    };
    Ok(Program::new(file).args(arguments).environment(environment))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{Entered, Network, Ports, command, entered};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-613. Technique: partition. Oracle: specification.
    /// Own and machine, with ports and without: the module's three steps.
    #[test]
    fn a_program_is_started_through_the_namespace_s_steps_or_the_bond_alone() {
        let own = command(
            Path::new("/driver"),
            Some(7),
            Network::Own,
            Some(Ports {
                low: 40_000,
                high: 41_023,
            }),
            "/test",
            &words(&["--exact", "a"]),
        );
        let expected: Vec<OsString> = [
            "/usr/bin/unshare",
            "--user",
            "--map-current-user",
            "--net",
            "--keep-caps",
            "--",
            "/driver",
            "programs",
            "enter",
            "7",
            "own",
            "40000-41023",
            "--",
            "/test",
            "--exact",
            "a",
        ]
        .map(OsString::from)
        .to_vec();
        assert_eq!(own, expected);
        let machine = command(
            Path::new("/driver"),
            Some(7),
            Network::Machine,
            None,
            "/test",
            &[],
        );
        assert_eq!(
            machine,
            [
                "/driver", "programs", "enter", "7", "machine", "-", "--", "/test"
            ]
            .map(OsString::from)
            .to_vec()
        );
    }

    /// Verifies: REQ-CI-613. Technique: syntax. Oracle: relation.
    /// The stage's words read back as the runner writes them, and each
    /// production broken once.
    #[test]
    fn the_stage_reads_what_the_runner_hands_it_and_refuses_anything_else() {
        let handed: Vec<String> = command(
            Path::new("/driver"),
            Some(7),
            Network::Own,
            Some(Ports { low: 1, high: 2 }),
            "/test",
            &words(&["a"]),
        )
        .iter()
        .skip(9)
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
        assert_eq!(
            entered(&handed),
            Some(Entered {
                runner: Some(7),
                network: Network::Own,
                ports: Some(Ports { low: 1, high: 2 }),
                program: words(&["/test", "a"]),
            })
        );
        assert_eq!(
            entered(&words(&["-", "machine", "-", "--", "/test"]))
                .map(|entered| (entered.runner, entered.ports)),
            Some((None, None))
        );
        assert_eq!(
            command(Path::new("/driver"), None, Network::Own, None, "/test", &[])[9],
            OsString::from("-")
        );
        for refused in [
            &["7", "own", "-", "--"][..],
            &["7", "own", "-", "-", "/test"],
            &["7", "world", "-", "--", "/test"],
            &["seven", "own", "-", "--", "/test"],
            &["7", "own", "1", "--", "/test"],
            &["7", "own", "a-2", "--", "/test"],
            &["7", "own", "1-b", "--", "/test"],
            &["7", "own"],
        ] {
            assert_eq!(entered(&words(refused)), None, "{refused:?}");
        }
    }
}
