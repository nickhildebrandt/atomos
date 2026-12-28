// SPDX-License-Identifier: Apache-2.0

//! The kernel and the units asked about the ingress program: the image's
//! object loaded through `atomos-ingress`'s own loader and run by
//! `BPF_PROG_TEST_RUN`, `ip` asked what runs on a port; and the machine
//! around it -- `/sys/class/net`, the claims' scripts, each network's Kea
//! and its packet sockets in `/proc`, the networks' statements, the journal
//! of the boot's assessment, the service manager's times, a unit's run
//! that ended and what it said at the error level, a card's unit's runs
//! refused by the links' pins' directory unwritable and the refusals the
//! units state, a card taken off its bus and found again, and the
//! capabilities of atomos's units' processes; and the live program run
//! once on a frame of the daemon's; and the daemon started again to make
//! runs of its own, stopped and continued by `SIGSTOP` and `SIGCONT`, its
//! stops told by the kernel and where it stopped read in `/proc`. Every
//! call acts on the kernel or the service manager of the booted machine
//! and needs root, `CAP_BPF` among it, which the daemon has there; so no
//! test outside a machine reaches it, and the file is on
//! `ci/coverage-machines.tsv`, measured in the gateway's machine of an
//! acceptance test (M0.101) -- but for the waits for a change of links or
//! units, which its tests drive on a socket and a service manager of their
//! own. It decides nothing: the verdicts and their
//! judging are `ingress`', the stopped runs' -- what they are told, how
//! a stop is waited for and where it fell, every deadline, what they say
//! and come to -- `stopped`'s, this file only the calls of its `Child`,
//! and what each check of the units shows is its own file's,
//! each covered whole, and the acceptance tests ask every claim through
//! it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use atomos_error::said;
use atomos_ingress::xdp::loader::{Loaded, Pinned, source};
use atomos_ingress_definition::attachment::Protection;
use atomos_ingress_definition::budgets::Class;
use atomos_ingress_definition::layout::{LINKS, OBJECT, PINS};
use atomos_ingress_definition::protected::{CARDS, DIRECTORY, FILE};

use super::stopped::asking::{self, Child, Signal, Stop, Stops};
use super::stopped::serving::{self, Runs};
use super::stopped::{self, Stopped};
use super::units::{
    Ended, Held, Kea, Process, Told, Units, cursor_in, machine_s_unit, queued, upholding,
};
use super::{Kernel, LOOPBACK, PORT_NETWORK, Ran, VLAN, VLAN_NETWORK};
use crate::answer::{Running, failed, output_within, talk_to};
use crate::probe::itself;

/// How long `ip` is given.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long `systemctl`, `journalctl` and a claim's script are given: a
/// restart of a network's unit, and of Kea after it.
const MANAGED: Duration = Duration::from_mins(1);

/// The units of the networks' Keas, as `systemctl` matches them.
const SERVERS: &str = "atomos-kea@*.service";

/// The kernel's interfaces.
const INTERFACES: &str = "/sys/class/net";

/// The PCI bus, where a card is taken off and found again.
const PCI: &str = "/sys/bus/pci";

/// The permission of the links' pins' directory's owner to write in it,
/// which the program's account is: taken away, the kernel refuses a
/// card's unit's run the pin of its card's link (`BPF_OBJ_PIN`, `EACCES`).
const OWNER_WRITES: u32 = 0o200;

/// The capabilities that permit the `bpf` call, by their numbers:
/// `CAP_SYS_ADMIN` and `CAP_BPF`.
const BPF_RIGHTS: [u32; 2] = [21, 39];

/// The machine the daemon runs on: and, once a check waits for a change,
/// the kernel's announcements of its links and the service manager's of
/// its units, heard from then on.
#[derive(Default)]
pub(super) struct Machine {
    links: Option<std::os::fd::OwnedFd>,
    manager: Option<crate::unit_state::Manager>,
}

/// rtnetlink's group of announcements of links (`RTMGRP_LINK`,
/// rtnetlink(7)).
const LINK_ANNOUNCEMENTS: u32 = 1;

/// Every datagram waiting on `socket` read away: whether one was, or
/// datagrams were lost to a burst (`ENOBUFS`), which may have told a change
/// too.
fn drained(socket: &std::os::fd::OwnedFd) -> Result<bool, String> {
    use atomos_syscall::net::RecvFlags;

    let mut datagram = vec![0_u8; 64 * 1024];
    let mut any = false;
    loop {
        match atomos_syscall::net::recv(socket, &mut datagram, RecvFlags::DONTWAIT) {
            Ok(_) | Err(atomos_syscall_process::Errno::NOBUFS) => any = true,
            Err(atomos_syscall_process::Errno::AGAIN) => return Ok(any),
            Err(error) => return Err(failed("the kernel's announcements of links")(error)),
        }
    }
}

/// The image's object, loaded afresh.
fn loaded() -> Result<Loaded, String> {
    let object = std::fs::read(OBJECT).map_err(|error| format!("{OBJECT}: {}", said(&error)))?;
    Loaded::new(&object).map_err(|error| said(&error))
}

/// The image's object, loaded afresh, as [`Kernel::verdicts`] runs it:
/// every protection set for the network that arrives tagged for [`VLAN`] on
/// the loopback and -- where `untagged` -- for the one that arrives
/// untagged there, `known` holding a lease on each.
fn instance(known: &[[u8; 6]], untagged: bool) -> Result<Loaded, String> {
    let mut instance = loaded()?;
    let every = Protection::ALL
        .into_iter()
        .fold(0, |bits, protection| bits | protection.bit());
    let networks: Vec<([u32; 2], u32)> = [
        ([LOOPBACK, 0], PORT_NETWORK),
        ([LOOPBACK, u32::from(VLAN)], VLAN_NETWORK),
    ]
    .into_iter()
    .filter(|([_, vlan], _)| untagged || *vlan != 0)
    .collect();
    let known: BTreeSet<[u8; 12]> = networks
        .iter()
        .flat_map(|(_, number)| known.iter().map(|hardware| source(*number, *hardware)))
        .collect();
    for (at, number) in networks {
        instance
            .enter(at, [every, number])
            .map_err(|error| said(&error))?;
    }
    instance.know(&known).map_err(|error| said(&error))?;
    Ok(instance)
}

/// An instance's runs, as the stopped runs' process makes them.
struct Instance(Loaded);

impl Runs for Instance {
    fn run(&mut self, frame: &[u8], repeat: u32) -> Result<(u32, u32), String> {
        let run = self
            .0
            .run(frame, LOOPBACK, repeat)
            .map_err(|error| said(&error))?;
        Ok((run.ran.0, run.interruptions))
    }
}

/// [`stopped::COMMAND`]'s process: runs of the frame its `arguments` name
/// ([`serving::told`]) on an instance of its own, as its standard input
/// tells, said on its standard output -- and an instance not loaded said
/// there too, as the first line, which the daemon reads.
///
/// # Errors
///
/// How it is called, where `arguments` are not that; why the instance was
/// not loaded, or the runs not told or said.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(super) fn stopped_runs(arguments: &[String]) -> Result<(), String> {
    let frame = serving::told(arguments)?;
    let mut out = std::io::stdout().lock();
    let mut instance = match instance(&[], true) {
        Ok(loaded) => Instance(loaded),
        Err(why) => {
            let _ = writeln!(out, "{}", stopped::Said::Failed(why.clone()));
            return Err(why);
        }
    };
    serving::serve(&frame, &mut instance, std::io::stdin().lock(), &mut out)
}

/// The daemon started again as [`stopped::COMMAND`] ([`talk_to`]): what it
/// is told on, and its process's identifier. Killed and waited for when
/// dropped.
struct Runner {
    running: Running,
    told: Box<dyn Write + Send>,
    pid: atomos_syscall_process::process::Pid,
    stops: Stops,
}

impl Runner {
    /// The daemon started on `frame`, and the lines it says, read by a
    /// thread of their own as it says them.
    fn started(frame: &[u8]) -> Result<(Self, Receiver<Result<String, String>>), String> {
        let myself = itself()?;
        let mut running = talk_to(&[&myself, stopped::COMMAND, &hex::encode(frame)])?;
        let pid = i32::try_from(running.id())
            .ok()
            .and_then(atomos_syscall_process::process::Pid::from_raw)
            .ok_or_else(|| format!("the runs' process has no identifier: {}", running.id()))?;
        let (Some(told), Some(out)) = (running.input(), running.output()) else {
            return Err("the runs' process has no pipes".to_owned());
        };
        let (says, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(out).lines() {
                if says.send(line.map_err(|error| said(&error))).is_err() {
                    break;
                }
            }
        });
        // Opened while it is not reaped: its number is still its own.
        let pidfd =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .map_err(failed("the runs' process's pidfd was not opened"))?;
        let runner = Self {
            running,
            told: Box::new(told),
            pid,
            stops: Stops::of(pidfd),
        };
        Ok((runner, lines))
    }
}

impl Child for Runner {
    fn tell(&mut self, command: &str) -> Result<(), String> {
        writeln!(self.told, "{command}")
            .and_then(|()| self.told.flush())
            .map_err(|error| said(&error))
    }

    fn signal(&mut self, signal: Signal) -> Result<(), String> {
        let (signal, name) = match signal {
            Signal::Stop => (atomos_syscall_process::process::Signal::STOP, "SIGSTOP"),
            Signal::Continue => (atomos_syscall_process::process::Signal::CONT, "SIGCONT"),
        };
        atomos_syscall_process::process::kill_process(self.pid, signal)
            .map_err(|error| format!("the runs' process was not sent {name}: {}", said(&error)))
    }

    fn stopped(&mut self, by: std::time::Instant) -> Result<Stop, String> {
        self.stops.by(by)
    }

    fn proc(&mut self, file: &str) -> Result<String, String> {
        let path = format!("/proc/{}/{file}", self.pid.as_raw_nonzero());
        std::fs::read_to_string(&path).map_err(|error| format!("{path}: {}", said(&error)))
    }

    fn ended(&mut self) -> Option<(String, String)> {
        let how = self.running.ended()?;
        let mut complained = String::new();
        if let Some(mut errors) = self.running.errors() {
            let _ = errors.read_to_string(&mut complained);
        }
        Some((how, complained))
    }
}

impl Kernel for Machine {
    fn tag(&mut self) -> Result<u64, String> {
        loaded()?.tag().map_err(|error| said(&error))
    }

    fn digest(&mut self) -> Result<String, String> {
        let object =
            std::fs::read(OBJECT).map_err(|error| format!("{OBJECT}: {}", said(&error)))?;
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        hasher.update(&object);
        Ok(hex::encode(hasher.finish()))
    }

    fn port(&mut self, interface: &str) -> Result<String, String> {
        let port =
            Units::port(self, interface).ok_or_else(|| format!("{interface} is not there"))?;
        named(port).ok_or_else(|| format!("no interface has {interface}'s port's index {port}"))
    }

    fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String> {
        let at = Path::new(INTERFACES).join(port);
        if !at.join("bonding").is_dir() {
            let index = number_of(port, "ifindex").ok_or_else(|| format!("{port} is not there"))?;
            return Ok(vec![(port.to_owned(), index)]);
        }
        let entries = std::fs::read_dir(&at)
            .map_err(|error| format!("{}: {}", at.display(), said(&error)))?;
        let mut cards: Vec<(String, u32)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter_map(|name| name.strip_prefix("lower_").map(str::to_owned))
            .filter_map(|card| number_of(&card, "ifindex").map(|index| (card, index)))
            .collect();
        cards.sort();
        Ok(cards)
    }

    fn tried(&mut self, frame: &[u8], at: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
        let pinned = Pinned::at(Path::new(PINS));
        pinned.tried(frame, at).map_err(|error| said(&error))?;
        Class::ALL
            .into_iter()
            .map(|class| pinned.records(class).map_err(|error| said(&error)))
            .collect()
    }

    fn shown(&mut self, interface: &str) -> Result<String, String> {
        ip(&["-details", "link", "show", "dev", interface])
    }

    fn refused(&mut self, card: u32) -> Result<Option<String>, String> {
        super::refusal_in(Path::new(CARDS), card)
    }

    fn verdicts(
        &mut self,
        known: &[[u8; 6]],
        untagged: bool,
        frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
    ) -> Result<Ran, String> {
        let mut instance = instance(known, untagged)?;
        let started = std::time::Instant::now();
        let mut interruptions = 0;
        let verdicts = frames
            .map(|(frame, repeat)| {
                let run = instance
                    .run(&frame, LOOPBACK, repeat)
                    .map_err(|error| said(&error))?;
                interruptions += run.interruptions;
                Ok(run.ran)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let took = started.elapsed();
        let records = Class::ALL
            .into_iter()
            .map(|class| instance.records(class).map_err(|error| said(&error)))
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Ran {
            verdicts,
            records,
            took,
            interruptions,
        })
    }

    fn stopped(&mut self, frame: &[u8]) -> Result<Stopped, String> {
        let (mut runner, says) = Runner::started(frame)?;
        asking::asked(&mut runner, says, asking::WITHIN)
    }
}

/// What `ip` prints, asked `arguments`.
fn ip(arguments: &[&str]) -> Result<String, String> {
    let command: Vec<&str> = ["ip"].iter().chain(arguments).copied().collect();
    let ran = output_within(&command, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(ran.said)
    }
}

/// A number the kernel writes in a file of an interface's under
/// [`INTERFACES`]: none where there is none.
fn number_of(interface: &str, file: &str) -> Option<u32> {
    std::fs::read_to_string(Path::new(INTERFACES).join(interface).join(file))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The name of the interface whose index is `index`.
fn named(index: u32) -> Option<String> {
    std::fs::read_dir(INTERFACES)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .find(|name| number_of(name, "ifindex") == Some(index))
}

/// What `command` prints, asked within [`MANAGED`].
fn printed(command: &[&str]) -> Result<String, String> {
    let ran = output_within(command, MANAGED)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(ran.said)
    }
}

/// What the service manager says of `unit`'s `properties`, by name.
fn properties(unit: &str, properties: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut command = vec!["systemctl", "show", unit];
    for property in properties {
        command.extend(["-p", property]);
    }
    Ok(printed(&command)?
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect())
}

/// The socket inodes `pid` holds open.
fn sockets_of(pid: &str) -> BTreeSet<u64> {
    std::fs::read_dir(format!("/proc/{pid}/fd")).map_or_default(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter_map(|target| {
                target
                    .to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?
                    .parse()
                    .ok()
            })
            .collect()
    })
}

/// The indices of the interfaces the packet sockets of `inodes` are bound
/// to, as `/proc/net/packet` lists them: `sk RefCnt Type Proto Iface R
/// Rmem User Inode`.
fn bound(inodes: &BTreeSet<u64>) -> Result<BTreeSet<u32>, String> {
    let listed = std::fs::read_to_string("/proc/net/packet")
        .map_err(|error| format!("/proc/net/packet: {}", said(&error)))?;
    Ok(listed
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let inode: u64 = fields.get(8)?.parse().ok()?;
            inodes
                .contains(&inode)
                .then(|| fields.get(4)?.parse().ok())
                .flatten()
        })
        .collect())
}

/// The processes of the machine, each with its identifier.
fn pids() -> Result<Vec<String>, String> {
    Ok(std::fs::read_dir("/proc")
        .map_err(|error| format!("/proc: {}", said(&error)))?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
        .collect())
}

impl Units for Machine {
    fn index(&mut self, interface: &str) -> Option<u32> {
        number_of(interface, "ifindex")
    }

    fn watch(&mut self, told: Told) -> Result<(), String> {
        match told {
            Told::Links => {
                if self.links.is_none() {
                    use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink, socket};
                    let heard = socket(ROUTE, atomos_syscall::net::Waiting::Returns)
                        .and_then(|heard| {
                            atomos_syscall::net::bind(
                                &heard,
                                &SocketAddrNetlink::new(0, LINK_ANNOUNCEMENTS),
                            )
                            .map(|()| heard)
                        })
                        .map_err(failed("the kernel's announcements of links"))?;
                    self.links = Some(heard);
                }
                // What was told before is passed: the look to come reads it.
                self.links.as_ref().map_or(Ok(false), drained).map(drop)
            }
            Told::Units => {
                let manager = match self.manager.take() {
                    Some(manager) => manager,
                    None => {
                        crate::unit_state::Manager::subscribed(atomos_dbus::address::SYSTEM_BUS)?
                    }
                };
                // What was told before is passed: the look to come reads it.
                let manager = self.manager.insert(manager);
                while manager.changed(None, std::time::Instant::now())? {}
                Ok(())
            }
            Told::Nobody => Ok(()),
        }
    }

    fn changed(&mut self, told: Told, deadline: std::time::Instant) -> Result<bool, String> {
        match (told, self.links.as_ref(), self.manager.as_mut()) {
            (Told::Links, Some(links), _) => {
                use atomos_syscall::event::{PollFd, PollFlags, poll_until};
                let ready = poll_until(&mut [PollFd::new(links, PollFlags::IN)], Some(deadline))
                    .map_err(failed("the kernel's announcements of links"))?;
                if ready == 0 {
                    return Ok(false);
                }
                drained(links)
            }
            (Told::Units, _, Some(manager)) => {
                let told = manager.changed(None, deadline)?;
                while told && manager.changed(None, std::time::Instant::now())? {}
                Ok(told)
            }
            _ => Err(format!("no change of {told:?} was asked to be told")),
        }
    }

    fn port(&mut self, interface: &str) -> Option<u32> {
        number_of(interface, "iflink")
    }

    fn run(&mut self, script: &str) -> Result<(), String> {
        printed(&["sh", "-c", script]).map(drop)
    }

    fn keas(&mut self) -> Result<BTreeMap<String, Kea>, String> {
        let listed = printed(&[
            "systemctl",
            "list-units",
            "--plain",
            "--no-legend",
            "--state=active",
            SERVERS,
        ])?;
        let mut out = BTreeMap::new();
        for unit in listed
            .lines()
            .filter_map(|line| line.split_whitespace().next())
        {
            let Some(network) = unit
                .strip_prefix("atomos-kea@")
                .and_then(|rest| rest.strip_suffix(".service"))
            else {
                continue;
            };
            let shown = properties(
                unit,
                &[
                    "MainPID",
                    "InvocationID",
                    "InactiveExitTimestampMonotonic",
                    "Job",
                ],
            )?;
            let pid = shown.get("MainPID").cloned().unwrap_or_default();
            if pid.is_empty() || pid == "0" {
                continue;
            }
            out.insert(
                network.to_owned(),
                Kea {
                    invocation: shown.get("InvocationID").cloned().unwrap_or_default(),
                    started: shown
                        .get("InactiveExitTimestampMonotonic")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or_default(),
                    sockets: bound(&sockets_of(&pid))?,
                    job: queued(&shown),
                },
            );
        }
        Ok(out)
    }

    fn statement(&mut self, interface: &str) -> Result<Option<String>, String> {
        let path = Path::new(DIRECTORY).join(interface).join(FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {}", path.display(), said(&error))),
        }
    }

    fn said(&mut self) -> Result<Vec<String>, String> {
        let field = format!(
            "_SYSTEMD_UNIT={}",
            atomos_ingress_definition::units::ASSESSMENT
        );
        Ok(crate::journal::read_synchronised(
            crate::journal::JOURNALCTL,
            &["--no-pager", "--boot", "-o", "cat", "-p", "crit", &field],
            MANAGED,
        )?
        .lines()
        .map(str::to_owned)
        .collect())
    }

    fn active_since(&mut self, unit: &str) -> Result<Option<u64>, String> {
        let shown = properties(unit, &["ActiveState", "ActiveEnterTimestampMonotonic"])?;
        if shown.get("ActiveState").map(String::as_str) != Some("active") {
            return Ok(None);
        }
        Ok(shown
            .get("ActiveEnterTimestampMonotonic")
            .and_then(|value| value.parse().ok()))
    }

    fn ended(&mut self, unit: &str) -> Result<Option<Ended>, String> {
        let shown = properties(
            unit,
            &["ActiveState", "SubState", "InvocationID", "ExecMainStatus"],
        )?;
        let state = |name: &str| shown.get(name).map(String::as_str);
        if state("ActiveState") != Some("active") || state("SubState") != Some("exited") {
            return Ok(None);
        }
        let status = state("ExecMainStatus").unwrap_or_default();
        Ok(Some(Ended {
            invocation: state("InvocationID").unwrap_or_default().to_owned(),
            status: status
                .parse()
                .map_err(|_| format!("{unit} ended with the status {status:?}"))?,
        }))
    }

    fn stopped(&mut self, unit: &str) -> Result<bool, String> {
        let shown = properties(unit, &["ActiveState"])?;
        Ok(matches!(
            shown.get("ActiveState").map(String::as_str),
            Some("inactive" | "failed")
        ))
    }

    fn erred(&mut self, invocation: &str) -> Result<Vec<String>, String> {
        let field = format!("_SYSTEMD_INVOCATION_ID={invocation}");
        Ok(printed(&[
            "journalctl",
            "--no-pager",
            "--boot",
            "-o",
            "cat",
            "-p",
            "err",
            &field,
        ])?
        .lines()
        .map(str::to_owned)
        .collect())
    }

    fn refusing(&mut self, refused: bool) -> Result<(), String> {
        let links = Path::new(PINS).join(LINKS);
        let unchanged = |error: std::io::Error| format!("{}: {}", links.display(), said(&error));
        let mode = std::fs::metadata(&links)
            .map_err(unchanged)?
            .permissions()
            .mode();
        let mode = if refused {
            mode & !OWNER_WRITES
        } else {
            mode | OWNER_WRITES
        };
        std::fs::set_permissions(&links, std::fs::Permissions::from_mode(mode)).map_err(unchanged)
    }

    fn card(&mut self, socket: &str) -> Option<(String, u32)> {
        let index = atomos_ingress::xdp::ports::card(Path::new(INTERFACES), socket)?;
        Some((named(index)?, index))
    }

    fn upheld(&mut self, interface: &str) -> Result<Option<BTreeSet<String>>, String> {
        Ok(upholding(&properties(
            &atomos_ingress_definition::units::device(interface),
            &["ActiveState", "Upholds"],
        )?))
    }

    fn unplug(&mut self, interface: &str) -> Result<(), String> {
        let port = Kernel::port(self, interface)?;
        let device = Path::new(INTERFACES).join(&port).join("device");
        let device = std::fs::canonicalize(&device)
            .map_err(|error| format!("{port} is on no card: {}", said(&error)))?;
        // The card on the PCI bus the device is, or is beneath: a
        // virtio-net interface's device is the virtio device its PCI card
        // carries, which no bus takes off.
        let card = device
            .ancestors()
            .find(|path| {
                std::fs::canonicalize(path.join("subsystem"))
                    .is_ok_and(|subsystem| subsystem == Path::new(PCI))
            })
            .ok_or_else(|| format!("{port} is on no PCI card: {}", device.display()))?;
        std::fs::write(card.join("remove"), "1")
            .map_err(|error| format!("{}: {}", card.display(), said(&error)))
    }

    fn rescan(&mut self) -> Result<(), String> {
        let rescan = Path::new(PCI).join("rescan");
        std::fs::write(&rescan, "1")
            .map_err(|error| format!("{}: {}", rescan.display(), said(&error)))
    }

    fn processes(&mut self) -> Result<Vec<Process>, String> {
        // The machine's user namespace: a right held in one of a process's
        // own is no right over the machine's, and the `bpf` call asks for
        // it in the machine's -- a browser's sandbox holds CAP_SYS_ADMIN in
        // the namespaces it makes for each page.
        let machine_s = std::fs::read_link("/proc/1/ns/user").ok();
        Ok(pids()?
            .into_iter()
            .filter_map(|pid| {
                // The process by its pidfd, whatever takes its number while
                // it is read: placed by the one reader of its group, and
                // still there once its status is read too.
                let number: u32 = pid.parse().ok()?;
                let named =
                    atomos_syscall_process::process::Pid::from_raw(i32::try_from(number).ok()?)?;
                let pidfd = atomos_syscall::process::pidfd_open(
                    named,
                    atomos_syscall::process::PidfdFlags::empty(),
                )
                .ok()?;
                let placement = atomos_peer::unit::holder(&pidfd, Path::new("/proc")).ok()??;
                let unit = machine_s_unit(&placement)?.to_owned();
                let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
                if atomos_syscall::process::pidfd_ended(&pidfd).unwrap_or(true) {
                    return None;
                }
                let holds = |key: &str| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix(key))
                        .and_then(|bits| u64::from_str_radix(bits.trim(), 16).ok())
                        .is_some_and(|bits| BPF_RIGHTS.iter().any(|right| bits & (1 << right) != 0))
                };
                let in_machine_s =
                    std::fs::read_link(format!("/proc/{pid}/ns/user")).ok() == machine_s;
                Some(Process {
                    unit,
                    pid: number,
                    bpf: in_machine_s && (holds("CapPrm:") || holds("CapEff:")),
                })
            })
            .collect())
    }

    fn hold(&mut self, address: &str) -> Result<Held, String> {
        Held::at(address, DHCP_SERVER)
    }

    fn release(&mut self, held: Held) {
        drop(held.0);
    }

    fn cursor(&mut self) -> Result<String, String> {
        cursor_in(&printed(&[
            "journalctl",
            "--no-pager",
            "-q",
            "-n",
            "0",
            "--show-cursor",
        ])?)
    }

    fn logged(&mut self, network: &str, after: &str, needle: &str) -> Result<bool, String> {
        let unit = format!("atomos-kea@{network}.service");
        let after = format!("--after-cursor={after}");
        Ok(printed(&[
            "journalctl",
            "--no-pager",
            "-q",
            "-o",
            "cat",
            "-u",
            &unit,
            &after,
        ])?
        .contains(needle))
    }
}

/// DHCP's server port (RFC 2131, 4.1).
const DHCP_SERVER: u16 = 67;

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Instant;

    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{Machine, Told, Units, drained};
    use crate::answer::failed;
    use crate::unit_state::Manager;
    use crate::unit_state::tests::Standing;

    /// The unit the manager of the test's own is asked about.
    const UNIT: &str = "/org/freedesktop/systemd1/unit/atomos_2dkea_40lan_2eservice";

    /// State transition of a wait for links, on a socket of the test's own in
    /// rtnetlink's place: what was told before the watch is passed; nothing
    /// told by the deadline is no change; a burst told is one, read away
    /// whole, so that the next wait finds none; a descriptor that is no
    /// socket is said as the kernel answered.
    #[test]
    fn a_change_of_links_is_what_the_announcements_tell_after_the_watch() {
        let (heard, kernel) = UnixDatagram::pair().expect("a pair");
        let mut machine = Machine {
            links: Some(OwnedFd::from(heard)),
            manager: None,
        };
        kernel.send(b"before").expect("told");
        assert_eq!(machine.watch(Told::Links), Ok(()));
        assert_eq!(machine.changed(Told::Links, Instant::now()), Ok(false));
        kernel.send(b"come").expect("told");
        kernel.send(b"gone").expect("told");
        let bound = Instant::now() + Timeout::Answer.duration();
        assert_eq!(machine.changed(Told::Links, bound), Ok(true));
        assert_eq!(machine.changed(Told::Links, Instant::now()), Ok(false));
        let (piped, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            drained(&OwnedFd::from(piped)),
            Err(failed("the kernel's announcements of links")(
                Errno::NOTSOCK
            ))
        );
    }

    /// State transition of a wait for units, on a service manager of the
    /// test's own: none told by the deadline is no change; the change it
    /// tells once it answered the unit's state is one.
    #[test]
    fn a_change_of_units_is_what_the_manager_tells_after_the_watch() {
        let standing = Standing::start(&["activating", "active"]);
        let mut machine = Machine {
            links: None,
            manager: Some(Manager::subscribed(standing.address()).expect("subscribed")),
        };
        assert_eq!(machine.watch(Told::Units), Ok(()));
        assert_eq!(machine.changed(Told::Units, Instant::now()), Ok(false));
        let asked = machine
            .manager
            .as_mut()
            .map(|manager| manager.active_state(UNIT));
        assert_eq!(asked, Some(Ok("activating".to_owned())));
        let bound = Instant::now() + Timeout::Answer.duration();
        assert_eq!(machine.changed(Told::Units, bound), Ok(true));
    }

    /// Equivalence partitioning of who tells: a look nobody tells watches
    /// nothing, and a change waited for of who was never watched is said.
    #[test]
    fn a_change_of_who_was_never_watched_is_said() {
        let mut machine = Machine::default();
        assert_eq!(machine.watch(Told::Nobody), Ok(()));
        for told in [Told::Links, Told::Units, Told::Nobody] {
            assert_eq!(
                machine.changed(told, Instant::now()),
                Err(format!("no change of {told:?} was asked to be told"))
            );
        }
    }
}
