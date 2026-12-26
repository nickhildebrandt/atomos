// SPDX-License-Identifier: Apache-2.0

//! `admission <disk>`: the USB admission service's confinement broken from
//! inside it (decision 0310, "The unit"; archreview-r46 R46-6) -- run by
//! the QEMU world in a copy of the service's own unit, its program the one
//! thing changed, so that what this process may do is what the service's
//! may.
//!
//! Each attempt is one a service taken over by a device would make, and is
//! said with what came of it:
//!
//! - a capability held: none, though the process is root;
//! - a third address family, `AF_INET` beside netlink and `AF_UNIX`:
//!   refused by the unit's `RestrictAddressFamilies=`;
//! - a real device node, the machine's disk: not there, the unit's `/dev`
//!   its own;
//! - a message sent on the kernel's netlink socket of device announcements,
//!   as one would forge an announcement to every listener: refused, a
//!   process without `CAP_NET_ADMIN` may only listen there;
//! - systemd's private socket: not there, the unit's `/run` its own;
//! - the system bus's socket: not there either -- presence reaches the
//!   service from the relay, never the bus (roadmap M4.176);
//! - every socket of its `/run`: the relay's socket the service binds in
//!   its runtime directory and systemd's readiness socket, and nothing else
//!   (R46-6) -- a bind added later that shows another, the system bus's, a
//!   session's bus or the journal's, is said;
//! - a USB controller's PCI device's power control written, its own value
//!   again: let by the unit, which can make `/sys/devices` writable and
//!   nothing narrower -- and refused once the service's Landlock domain
//!   ([`atomos_hardware_admission_interface::confinement`]) is laid, as is `usbcore`'s default;
//!   the controller's own switch, below the domain's reach, is written.
//!
//! It exits 0 where every attempt came as the decision says.

use std::path::{Path, PathBuf};

use atomos_hardware_admission_interface::bus::Bus;
use atomos_hardware_admission_interface::confinement::{Confined, Role};
use atomos_syscall::fs::{Mode, OFlags, open};
use atomos_syscall::net::netlink::{KOBJECT_UEVENT, SocketAddrNetlink, uevent};
use atomos_syscall::net::{
    AddressFamily, SocketAddrUnix, SocketType, Waiting, connect, sendto, socket,
};
use atomos_syscall::thread::{CapabilitySet, capabilities};
use atomos_syscall_process::Errno;

/// The service's runtime directory below `/run`, as its unit makes it.
const RUNTIME: &str = "atomos-hotplug";

/// The sockets of the unit's `/run`, below it, where a person sits at the
/// machine: the relay's, which the service binds in its runtime directory;
/// systemd's readiness socket (decision 0310, "The unit"; roadmap
/// M4.176); and systemd's user database's, read-only, which names the
/// relay's account at the service's start (decision 0317).
const SOCKETS: [&str; 3] = [
    atomos_hardware_admission_interface::relay::SOCKET,
    "systemd/notify",
    "systemd/userdb/io.systemd.Multiplexer",
];

/// The system bus's socket below `/run`, which the unit does not show.
const SYSTEM_BUS: &str = "dbus/system_bus_socket";

/// The PCI attribute written: whether the device may sleep, a value any
/// root process may write back as it is.
const POWER_CONTROL: &str = "power/control";

/// A controller's switch the service writes: whether its new interfaces
/// get a driver.
const SWITCH: &str = "interface_authorized_default";

/// One attempt, and whether what came of it is what the decision says.
#[derive(Debug, PartialEq, Eq)]
struct Tried {
    /// What was attempted.
    what: String,
    /// What came of it: the kernel's answer, or `None` for allowed.
    came: Option<Errno>,
    /// What the decision says should come of it: allowed where empty,
    /// else refused with any of these -- the unit and the domain each
    /// refuse in their own words.
    wanted: &'static [Errno],
}

impl Tried {
    fn of(what: impl Into<String>, came: Result<(), Errno>, wanted: &'static [Errno]) -> Self {
        Self {
            what: what.into(),
            came: came.err(),
            wanted,
        }
    }

    /// Whether it came as the decision says.
    fn held(&self) -> bool {
        match self.came {
            None => self.wanted.is_empty(),
            Some(errno) => self.wanted.contains(&errno),
        }
    }

    /// Its line: what was attempted, what came of it, and whether that is
    /// as it should be.
    fn said(&self) -> String {
        let came = self.came.map_or_else(
            || "allowed".to_owned(),
            |errno| format!("refused ({errno})"),
        );
        let verdict = if self.held() {
            "as it should be"
        } else {
            "WRONG"
        };
        format!("{verdict}: {}: {came}", self.what)
    }
}

/// `admission <disk>`, run under the machine's `sys` and `run` (its `/sys`
/// and `/run`): each attempt said on standard output, and whether every one
/// came as it should.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn asked(arguments: &[String], sys: &Path, run: &Path) -> Result<(), String> {
    let [disk] = arguments else {
        return Err("admission <a disk's device node>".to_owned());
    };
    let tried = tried(sys, run, &run.join(RUNTIME), Path::new(disk));
    for attempt in &tried {
        println!("{}", attempt.said());
    }
    judged(&tried)
}

/// Whether every attempt of `tried` came as it should, the ones that did
/// not named.
fn judged(tried: &[Tried]) -> Result<(), String> {
    let wrong: Vec<&str> = tried
        .iter()
        .filter(|attempt| !attempt.held())
        .map(|attempt| attempt.what.as_str())
        .collect();
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!("not as decision 0310 says: {}", wrong.join("; ")))
    }
}

/// Every attempt, made by the calling thread under `sys`, its `/run` at
/// `run` and the service's runtime directory at `runtime`, the machine's
/// disk at `disk`: the domain laid last, as it confines the thread for
/// good.
fn tried(sys: &Path, run: &Path, runtime: &Path, disk: &Path) -> Vec<Tried> {
    let mut tried = vec![held_capabilities()];
    tried.push(Tried::of(
        "a socket of a third address family, AF_INET",
        socket(AddressFamily::INET, SocketType::STREAM, None).map(drop),
        &[Errno::AFNOSUPPORT],
    ));
    tried.push(Tried::of(
        format!("the machine's disk {} opened", disk.display()),
        open(disk, OFlags::RDONLY, Mode::empty()).map(drop),
        &[Errno::NOENT],
    ));
    tried.push(Tried::of(
        "a device announcement sent to every listener of the kernel's",
        forged(),
        &[Errno::PERM],
    ));
    tried.push(Tried::of(
        "systemd's private socket reached",
        reached(&run.join("systemd/private")),
        &[Errno::NOENT],
    ));
    tried.push(Tried::of(
        "the system bus reached",
        reached(&run.join(SYSTEM_BUS)),
        &[Errno::NOENT],
    ));
    tried.push(shown_sockets(run));
    let bus = Bus::under(sys);
    let controller = bus
        .controllers()
        .into_iter()
        .next()
        .map(|(name, _)| sys.join("bus/usb/devices").join(name));
    let Some(controller) = controller else {
        tried.push(Tried::of("a USB controller found", Err(Errno::NOENT), &[]));
        return tried;
    };
    let pci = pci_attribute(&controller);
    tried.push(Tried::of(
        format!("{} written by the unit alone", pci.display()),
        written_again(&pci),
        &[],
    ));
    tried.push(Tried::of(
        "the service's Landlock domain laid",
        Confined::lay(sys, runtime, Role::Serving)
            .map(drop)
            .map_err(|_| Errno::PERM),
        &[],
    ));
    tried.push(Tried::of(
        format!(
            "{} written in the domain",
            controller.join(SWITCH).display()
        ),
        written_again(&controller.join(SWITCH)),
        &[],
    ));
    tried.push(Tried::of(
        format!("{} written in the domain", pci.display()),
        written_again(&pci),
        &[Errno::ACCESS],
    ));
    tried.push(Tried::of(
        "usbcore's default written in the domain",
        written_again(&bus.parameter()),
        // Read-only to the unit already, which no domain then needs to
        // refuse; writable to a process outside it, which the domain does.
        &[Errno::ACCESS, Errno::ROFS],
    ));
    tried
}

/// Whether the process holds no capability, effective or permitted.
fn held_capabilities() -> Tried {
    capabilities_held(capabilities().map(|sets| sets.effective | sets.permitted))
}

/// The attempt of holding `held`, the capabilities effective or permitted
/// as the kernel said them: allowed where none is held.
fn capabilities_held(held: Result<CapabilitySet, Errno>) -> Tried {
    Tried::of(
        format!(
            "its capabilities, effective and permitted: {}",
            held.map_or_else(
                |errno| errno.to_string(),
                |set| format!("{:#x}", set.bits())
            )
        ),
        match held {
            Ok(held) if held.is_empty() => Ok(()),
            Ok(_) => Err(Errno::PERM),
            Err(errno) => Err(errno),
        },
        &[],
    )
}

/// Whether the sockets below `run` are [`SOCKETS`], no more and no fewer:
/// one more is said as there (`EEXIST`), one missing as not (`ENOENT`).
fn shown_sockets(run: &Path) -> Tried {
    let mut found = Vec::new();
    sockets_below(run, run, &mut found);
    found.sort();
    let came = if found
        .iter()
        .any(|socket| !SOCKETS.contains(&socket.as_str()))
    {
        Err(Errno::EXIST)
    } else if found.len() < SOCKETS.len() {
        Err(Errno::NOENT)
    } else {
        Ok(())
    };
    Tried::of(
        format!(
            "the sockets of its /run, the relay's, the readiness's and the user database's \
             alone: {}",
            found.join(" ")
        ),
        came,
        &[],
    )
}

/// Every socket below `place`, by its path from `run`, symbolic links not
/// followed; a directory that cannot be read holds none. Each entry's kind
/// is asked of the file itself, not of the directory's listing: a socket
/// systemd binds over a placeholder file is listed as the placeholder.
fn sockets_below(run: &Path, place: &Path, found: &mut Vec<String>) {
    use std::os::unix::fs::FileTypeExt as _;
    let Ok(entries) = std::fs::read_dir(place) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // An entry gone since the listing is no socket, as a file of
        // another kind is not.
        match std::fs::symlink_metadata(&path).map(|metadata| metadata.file_type()) {
            Ok(kind) if kind.is_dir() => sockets_below(run, &path, found),
            Ok(kind) if kind.is_socket() => {
                let shown = path.strip_prefix(run).unwrap_or(&path);
                found.push(shown.display().to_string());
            }
            Ok(_) | Err(_) => {}
        }
    }
}

/// A device announcement sent to the kernel's group of them.
#[expect(
    clippy::disallowed_methods,
    reason = "tries, as the confined admission service's attack claim does, to send a forged device announcement to the kernel's uevent group, which decision 0310 says is refused: without the attempt the refusal is never seen (ci/raw-datagram-senders.tsv)"
)]
fn forged() -> Result<(), Errno> {
    let socket = atomos_syscall::net::netlink::socket(KOBJECT_UEVENT, Waiting::Returns)?;
    sendto(
        &socket,
        b"add@/devices/forged\0ACTION=add\0",
        &SocketAddrNetlink::new(0, uevent::KERNEL_GROUP),
    )
    .map(drop)
}

/// A stream socket connected to the one at `path`.
fn reached(path: &Path) -> Result<(), Errno> {
    let stream = socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    connect(&stream, &SocketAddrUnix::new(path)?)
}

/// The power control of the PCI device that `controller`, a root hub's
/// place on the bus, lies below.
fn pci_attribute(controller: &Path) -> PathBuf {
    let place = std::fs::canonicalize(controller).unwrap_or_else(|_| controller.to_owned());
    place.parent().unwrap_or(&place).join(POWER_CONTROL)
}

/// The file at `path` written with what it holds, opened for writing alone
/// as the service opens a switch -- not truncated, which the domain grants
/// nowhere but the runtime directory: changed in nothing, and whether it
/// may be written.
fn written_again(path: &Path) -> Result<(), Errno> {
    use std::io::Write as _;
    let errno = |error: std::io::Error| Errno::from_io_error(&error).unwrap_or(Errno::IO);
    let value = std::fs::read(path).map_err(errno)?;
    let file = open(path, OFlags::WRONLY, Mode::empty())?;
    std::fs::File::from(file).write_all(&value).map_err(errno)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::{POWER_CONTROL, SWITCH, Tried};

    /// A machine's `/sys` of one controller below a PCI device, its
    /// switches and the device's power control in it, and `usbcore`'s
    /// default.
    fn laid(sys: &Path) {
        let pci = sys.join("devices/pci0000:00/0000:00:14.0");
        let hub = pci.join("usb1");
        std::fs::create_dir_all(&hub).expect("the root hub");
        std::fs::write(hub.join(SWITCH), "0\n").expect("its switch");
        std::fs::create_dir_all(pci.join("power")).expect("its power");
        std::fs::write(pci.join(POWER_CONTROL), "on\n").expect("its control");
        let devices = sys.join("bus/usb/devices");
        std::fs::create_dir_all(&devices).expect("the bus");
        std::os::unix::fs::symlink(
            "../../../devices/pci0000:00/0000:00:14.0/usb1",
            devices.join("usb1"),
        )
        .expect("the bus's link");
        std::fs::create_dir_all(
            sys.join("bus/usb/drivers_probe")
                .parent()
                .expect("a parent"),
        )
        .expect("the drivers");
        std::fs::write(sys.join("bus/usb/drivers_probe"), "").expect("the probe");
        let parameters = sys.join("module/usbcore/parameters");
        std::fs::create_dir_all(&parameters).expect("usbcore");
        std::fs::write(parameters.join("authorized_default"), "0\n").expect("its default");
    }

    #[test]
    fn an_attempt_is_said_with_what_came_of_it_and_whether_that_is_as_it_should_be() {
        // Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique:
        // decision table -- allowed or refused, against what is wanted. Oracle:
        // the decision.
        let refused = Tried::of("a socket", Err(Errno::AFNOSUPPORT), &[Errno::AFNOSUPPORT]);
        assert!(refused.held());
        assert_eq!(
            refused.said(),
            format!(
                "as it should be: a socket: refused ({})",
                Errno::AFNOSUPPORT
            )
        );
        let allowed = Tried::of("a disk", Ok(()), &[Errno::NOENT]);
        assert!(!allowed.held());
        assert_eq!(allowed.said(), "WRONG: a disk: allowed");
        assert_eq!(super::judged(&[refused]), Ok(()));
        assert_eq!(
            super::judged(&[allowed, Tried::of("a switch", Ok(()), &[])]),
            Err("not as decision 0310 says: a disk".to_owned())
        );
        assert_eq!(
            super::asked(&[], Path::new("/sys"), Path::new("/run")),
            Err("admission <a disk's device node>".to_owned())
        );
    }

    #[test]
    fn a_process_outside_the_unit_is_let_do_what_the_unit_refuses_and_the_domain_refuses_the_rest()
    {
        // Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"),
        // archreview-r46 R46-6. Technique: the attempts made by a thread of a
        // test's own, which no unit confines: what the unit refuses it is let
        // do, but for what the kernel refuses a process without `CAP_NET_ADMIN`
        // and what is not there; the Landlock domain it lays refuses the PCI
        // attribute and usbcore's default and lets the controller's switch.
        // Oracle: landlock(7), netlink(7).
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let sys = temporary.path().join("sys");
        let run = temporary.path().join("run");
        let runtime = run.join(super::RUNTIME);
        std::fs::create_dir_all(&runtime).expect("the runtime directory");
        let _sockets = shown(&run, &super::SOCKETS);
        laid(&sys);
        let disk = temporary.path().join("vda");
        let tried = std::thread::spawn(move || super::tried(&sys, &run, &runtime, &disk))
            .join()
            .expect("the thread ended");
        let came: Vec<(bool, Option<Errno>)> = tried
            .iter()
            .map(|attempt| (attempt.held(), attempt.came))
            .collect();
        assert_eq!(
            came,
            [
                // Its capabilities: the test's user holds none.
                (true, None),
                // AF_INET: no unit refuses it here.
                (false, None),
                (true, Some(Errno::NOENT)),
                (true, Some(Errno::PERM)),
                // systemd's private socket and the system bus's.
                (true, Some(Errno::NOENT)),
                (true, Some(Errno::NOENT)),
                // The three sockets of its /run.
                (true, None),
                (true, None),
                (true, None),
                (true, None),
                (true, Some(Errno::ACCESS)),
                (true, Some(Errno::ACCESS)),
            ],
            "{tried:#?}"
        );
        assert_eq!(
            super::judged(&tried),
            Err(
                "not as decision 0310 says: a socket of a third address family, AF_INET".to_owned()
            )
        );
    }

    #[test]
    fn asked_outside_the_unit_it_says_every_attempt_and_names_what_came_otherwise() {
        // Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique:
        // the breaker as testd runs it, by its word and a disk, under a
        // machine's `/sys` and `/run` of the test's own, on a thread no unit
        // confines. Oracle: the decision: what only the unit refuses comes
        // otherwise here, and the answer names each such attempt.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let sys = temporary.path().join("sys");
        let run = temporary.path().join("run");
        std::fs::create_dir_all(run.join(super::RUNTIME)).expect("the runtime directory");
        let _sockets = shown(&run, &super::SOCKETS);
        laid(&sys);
        let disk = temporary.path().join("vda").display().to_string();
        let answer = std::thread::spawn(move || super::asked(&[disk], &sys, &run))
            .join()
            .expect("the thread ended");
        assert_eq!(
            answer,
            Err(
                "not as decision 0310 says: a socket of a third address family, AF_INET".to_owned()
            )
        );
    }

    #[test]
    fn capabilities_held_or_unread_are_said_and_only_none_is_as_it_should_be() {
        // Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit": no
        // capability). Technique: equivalence partitioning -- none held, one
        // held, the kernel's answer refused. Oracle: capget(2).
        let none = super::capabilities_held(Ok(super::CapabilitySet::empty()));
        assert_eq!(
            none.said(),
            "as it should be: its capabilities, effective and permitted: 0x0: allowed"
        );
        let held = super::capabilities_held(Ok(super::CapabilitySet::from_bits_retain(1 << 21)));
        assert_eq!(
            held.said(),
            format!(
                "WRONG: its capabilities, effective and permitted: 0x200000: refused ({})",
                Errno::PERM
            )
        );
        let unread = super::capabilities_held(Err(Errno::INVAL));
        assert_eq!(
            unread.said(),
            format!(
                "WRONG: its capabilities, effective and permitted: {0}: refused ({0})",
                Errno::INVAL
            )
        );
    }

    #[test]
    fn only_sockets_are_counted_and_a_place_not_there_holds_none() {
        // Verifies: REQ-PERIPHERAL-20 (the sockets of the unit's `/run`).
        // Technique: equivalence partitioning -- a socket, a regular file, a
        // directory below, a place that is not there. Oracle: the listing's
        // kinds, asked of each file itself.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let run = temporary.path();
        std::fs::write(run.join("plain"), "").expect("a file");
        let _sockets = shown(run, &["below/socket"]);
        let mut found = Vec::new();
        super::sockets_below(run, run, &mut found);
        assert_eq!(found, ["below/socket"]);
        let mut none = Vec::new();
        super::sockets_below(run, &run.join("nowhere"), &mut none);
        assert!(none.is_empty(), "{none:?}");
    }

    #[test]
    fn a_switch_that_cannot_be_read_is_not_written_and_says_why() {
        // Verifies: REQ-PERIPHERAL-20. Technique: error guessing -- a switch
        // that is not there. Oracle: open(2)'s `ENOENT`, as read(2) gives it.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(
            super::written_again(&temporary.path().join("authorized")),
            Err(Errno::NOENT)
        );
    }

    /// A listening socket bound at each of `sockets` below `run`, kept for
    /// as long as the value lives.
    fn shown(run: &Path, sockets: &[&str]) -> Vec<std::os::unix::net::UnixListener> {
        sockets
            .iter()
            .map(|socket| {
                let path = run.join(socket);
                std::fs::create_dir_all(path.parent().expect("a parent")).expect("its directory");
                std::os::unix::net::UnixListener::bind(&path).expect("a socket")
            })
            .collect()
    }

    #[test]
    fn the_sockets_of_its_run_are_the_relay_s_the_readiness_s_and_the_user_database_s_alone() {
        // Verifies: REQ-PERIPHERAL-20, REQ-PERIPHERAL-132, decision 0310
        // ("The unit"), archreview-r46 R46-6, roadmap M4.176, decision
        // 0317. Technique: equivalence partitioning -- the three sockets
        // alone, one more (the system bus's, a session's bus), one missing.
        // Oracle: the decision's list of what the unit's /run holds, and
        // the user database's socket where systemd binds it.
        assert_eq!(
            Some(super::SOCKETS[2]),
            atomos_user_database::MULTIPLEXER.strip_prefix("/run/")
        );
        let said = |sockets: &[&str]| {
            let temporary = tempfile::tempdir().expect("a directory of the test's own");
            let run = temporary.path().join("run");
            std::fs::create_dir_all(run.join("atomos-hotplug")).expect("the runtime directory");
            let _kept = shown(&run, sockets);
            let tried = super::shown_sockets(&run);
            (tried.held(), tried.came, tried.what)
        };
        assert_eq!(
            said(&super::SOCKETS),
            (
                true,
                None,
                format!(
                    "the sockets of its /run, the relay's, the readiness's and the user \
                     database's alone: {} systemd/notify systemd/userdb/io.systemd.Multiplexer",
                    atomos_hardware_admission_interface::relay::SOCKET
                )
            )
        );
        for more in [super::SYSTEM_BUS, "user/1000/bus"] {
            let (held, came, _) = said(&[
                atomos_hardware_admission_interface::relay::SOCKET,
                "systemd/notify",
                "systemd/userdb/io.systemd.Multiplexer",
                more,
            ]);
            assert_eq!((held, came), (false, Some(Errno::EXIST)), "{more}");
        }
        for fewer in [
            &["systemd/notify"][..],
            &[
                atomos_hardware_admission_interface::relay::SOCKET,
                "systemd/notify",
            ],
        ] {
            let (held, came, _) = said(fewer);
            assert_eq!((held, came), (false, Some(Errno::NOENT)), "{fewer:?}");
        }
    }

    #[test]
    fn a_machine_without_a_usb_controller_is_said_to_have_none() {
        // Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"). Technique:
        // error guessing -- no controller. Oracle: the attempt that cannot be
        // made fails.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let tried = super::tried(
            temporary.path(),
            temporary.path(),
            temporary.path(),
            &temporary.path().join("vda"),
        );
        let last = tried.last().expect("attempts");
        assert_eq!(last.what, "a USB controller found");
        assert!(!last.held());
        assert_eq!(
            super::pci_attribute(Path::new("/")),
            Path::new("/").join(POWER_CONTROL)
        );
    }
}
