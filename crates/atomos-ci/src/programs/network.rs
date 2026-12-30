// SPDX-License-Identifier: Apache-2.0

//! The network a test program runs in (CONTRIBUTING §5d rule 33).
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
//! by programs in turn around the program's stage ([`super::stage`]):
//!
//! 1. util-linux's `unshare --user --map-current-user --net --keep-caps`,
//!    which makes the namespaces and keeps the capabilities a user
//!    namespace gives its creator, over that namespace alone, and turns
//!    into
//! 2. the stage, `cargo xtask __programs enter`, which brings the loopback up
//!    (`ip link set lo up`) and keeps the ephemeral ports to a range where
//!    one is asked ([`made`]), and starts the program through
//! 3. util-linux's `setpriv --inh-caps=-all --ambient-caps=-all`, which
//!    gives every capability up before the program: run by a user who is
//!    not root, it holds none.
//!
//! **The machine's network.** A program that needs the machine itself
//! (`ci/machine-bound.tsv`), and the tests behind the `network` feature,
//! run on it: started through the stage alone, which makes no namespace.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::time::Duration;

use atomos_arguments::{Argument, Flag, FromArgument, Invocation, Kind, Unreadable};

use super::bound::Network;
use crate::process::Program;
use crate::task::{self, Misread};

/// util-linux's `unshare`, which makes the namespaces.
pub const UNSHARE: &str = "/usr/bin/unshare";

/// util-linux's `setpriv`, which gives the capabilities up.
pub const SETPRIV: &str = "/usr/bin/setpriv";

/// iproute2's `ip`, which brings the loopback up.
pub const IP: &str = "/usr/sbin/ip";

/// How long the loopback's `ip` may take.
const LOOPBACK: Duration = Duration::from_secs(60);

/// The file of the ephemeral ports' range of the network a process is in.
const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// The ephemeral ports a program's network is kept to: `low` to `high`,
/// the one range of ports of the driver's commands -- the stage's and the
/// flakes stage's (`--ports`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// The lowest.
    pub low: u16,
    /// The highest.
    pub high: u16,
}

impl FromArgument for Ports {
    /// `LOW-HIGH`, its low end not above its high: an inverted range is
    /// refused here, by name, before the kernel is handed it.
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|said| said.split_once('-'))
            .and_then(|(low, high)| Some((low.parse().ok()?, high.parse().ok()?)))
            .filter(|(low, high): &(u16, u16)| low <= high)
            .map(|(low, high)| Self { low, high })
            .ok_or_else(|| Unreadable::because("no range of ports, LOW-HIGH, LOW not above HIGH"))
    }
}

/// `--network`: the network a program runs in, of the driver's commands
/// that start one -- the stage's and the flakes stage's.
pub static NETWORK: Flag = Flag::long(
    "network",
    "the network it runs in: own, a user and a network namespace of its own with the loopback \
     alone, or machine, the machine's",
)
.takes(Argument::choice::<Network>("NETWORK"));

/// `--ports`: the ephemeral ports of a network of its own.
pub static PORTS: Flag = Flag::long(
    "ports",
    "the ephemeral ports of a network of its own, LOW to HIGH; the kernel's where none are named",
)
.takes(Argument::new("LOW-HIGH", Kind::Text).read_as::<Ports>());

/// `--runner`: the runner the stage binds itself to.
pub static RUNNER: Flag = Flag::long(
    "runner",
    "the process ID of the runner the stage binds itself to, whose end ends it; bound to none \
     where none is named",
)
.takes(Argument::new("ID", Kind::Number).read_as::<u32>());

/// `flag` as a command line writes it, `--` and its long name.
fn spelled(flag: &Flag) -> OsString {
    format!("--{}", flag.long.unwrap_or_default()).into()
}

/// What a command that starts a program says where `--ports` is named
/// with the machine's network, whose ports are the machine's.
pub const UNPAIRED: &str = "--ports names the ephemeral ports of a network of its own, not of \
                            --network machine";

/// The network and ports `invocation` names, `default` where it names no
/// network; none where it names ports for the machine's network
/// ([`UNPAIRED`]).
///
/// # Errors
///
/// [`Misread`]: the tree declares [`NETWORK`] or [`PORTS`] otherwise.
pub fn asked(
    invocation: &Invocation,
    default: Network,
) -> Result<Option<(Network, Option<Ports>)>, Misread> {
    let network = task::optional(invocation, &NETWORK)?.unwrap_or(default);
    let ports: Option<Ports> = task::optional(invocation, &PORTS)?;
    Ok((network == Network::Own || ports.is_none()).then_some((network, ports)))
}

/// The program `program`, handed `arguments`, as the runner whose ID is
/// `runner` starts it in `network` through `driver`, the driver's own
/// program: the words of the one command, the first the program the
/// runner starts, the stage of step 2 the driver's command
/// [`super::ENTER`] ([`super::stage::enter`]). A runner that is none binds
/// nothing: the flakes stage's, whose programs `timeout` starts, and ends.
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
    words.extend([super::PROGRAMS.name, super::ENTER.name].map(OsString::from));
    if let Some(runner) = runner {
        words.extend([spelled(&RUNNER), runner.to_string().into()]);
    }
    words.extend([spelled(&NETWORK), network.word().into()]);
    if let Some(ports) = ports {
        words.extend([
            spelled(&PORTS),
            format!("{}-{}", ports.low, ports.high).into(),
        ]);
    }
    words.push("--".into());
    words.push(program.into());
    words.extend(arguments.iter().map(OsString::from));
    words
}

/// What `__programs enter` was handed: `[--runner ID] --network
/// own|machine [--ports LOW-HIGH] -- PROGRAM [ARGUMENT...]`, as its tree
/// reads it ([`super::ENTER`]).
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

/// Where a program runs, as a person reads it.
#[must_use]
pub fn said(network: Network) -> &'static str {
    match network {
        Network::Own => "in a network of its own",
        Network::Machine => "on the machine's network",
    }
}

/// Why the program's network could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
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
    #[error("{PORT_RANGE} could not be written")]
    Ports(#[source] std::io::Error),
}

/// The network `entered` names made, this process in it: the words of the
/// program to start there, the program `entered` names, its capabilities
/// given up first in a network of its own.
///
/// # Errors
///
/// [`Unmade`] where the loopback could not be brought up, or the ports
/// kept to their range.
pub fn made(entered: &Entered) -> Result<Vec<String>, Unmade> {
    if entered.network == Network::Machine {
        return Ok(entered.program.clone());
    }
    let said = Program::new(IP)
        .args(["link", "set", "lo", "up"])
        .output(LOOPBACK)?;
    if !said.exit.success() {
        return Err(Unmade::LoopbackRefused {
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim_end().to_owned(),
        });
    }
    if let Some(ports) = entered.ports {
        std::fs::write(PORT_RANGE, format!("{} {}\n", ports.low, ports.high))
            .map_err(Unmade::Ports)?;
    }
    let mut words = vec![
        SETPRIV.to_owned(),
        "--inh-caps=-all".to_owned(),
        "--ambient-caps=-all".to_owned(),
        "--".to_owned(),
    ];
    words.extend(entered.program.iter().cloned());
    Ok(words)
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::path::Path;

    use atomos_arguments::FromArgument;

    use super::{Network, Ports, command};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-613. Technique: partition. Oracle: specification.
    /// Own and machine, with a runner and ports and without: the module's
    /// steps, the stage named by its options.
    #[test]
    fn a_program_is_started_through_the_namespace_s_steps_or_the_stage_alone() {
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
            "__programs",
            "enter",
            "--runner",
            "7",
            "--network",
            "own",
            "--ports",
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
            None,
            Network::Machine,
            None,
            "/test",
            &[],
        );
        assert_eq!(
            machine,
            [
                "/driver",
                "__programs",
                "enter",
                "--network",
                "machine",
                "--",
                "/test"
            ]
            .map(OsString::from)
            .to_vec()
        );
    }

    /// Verifies: REQ-CI-613. Technique: boundary -- a range of one port,
    /// the whole range, an inverted range and words of no range. Oracle:
    /// specification (`LOW-HIGH`, LOW not above HIGH, each a port).
    #[test]
    fn a_range_of_ports_is_read_low_to_high_and_an_inverted_one_refused() {
        let read = |word: &str| Ports::from_argument(OsStr::new(word)).ok();
        assert_eq!(
            read("40000-40000"),
            Some(Ports {
                low: 40_000,
                high: 40_000
            })
        );
        assert_eq!(
            read("0-65535"),
            Some(Ports {
                low: 0,
                high: 65_535
            })
        );
        for refused in ["41023-40000", "1", "a-2", "1-b", "1-65536", "-", ""] {
            assert_eq!(read(refused), None, "{refused}");
        }
    }
}
