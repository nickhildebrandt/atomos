// SPDX-License-Identifier: Apache-2.0

//! No Bluetooth on an atomos machine (decision 0406), as the kernel shows
//! it: booted with the image's line -- the blocklist's word among its
//! words -- Debian's own `bluetooth` module, signed, is refused by the
//! kernel by its name, and the kernel's virtual controller, `hci_vhci`,
//! which needs it, is refused with it, its symbols not there (the
//! blocklist names the stack alone, [`blocklist::Category::needing`]);
//! the kernel answers `EAFNOSUPPORT` for Bluetooth's family,
//! and lists no controller (`/sys/class/bluetooth` is not there). And the
//! breaker of `hardening:bluetooth/no_socket` and `/no_controller`, which a
//! running machine has none of: the same guest, its line without the word,
//! loads both modules, opens the family, and the virtual controller, given
//! its first packet, is a controller the kernel drives -- what an adapter
//! with its driver bound is, without BlueZ. The family is asked a second
//! time walled as the claims' unit is, by a filter that passes the
//! families its `RestrictAddressFamilies=` passes
//! (`atomos_program_manifest::facts::claims_passed`) and answers
//! `EAFNOSUPPORT` for every other: the kernel answers through it, refused
//! where the word holds and made where it does not, so the claim asked
//! under that wall is red on the breaker's boot (the coordinator's ruling
//! of 2027-01-02, (a) (4)).
//!
//! The modules a machine ships do not hold them (dpkg leaves them out), so
//! this guest carries them, out of the kernel's package, itself, beside what
//! they need: `crc16`, `rfkill` and `ecdh_generic`, none of them blocked,
//! which load in both boots. The guest's first process is this very test,
//! run again there, as `radios` runs: the kernel starts it with the test
//! named and the guest's variable set, and the guest restarts once it has
//! said what it found, which ends its QEMU ([`machine::Reboot::Ends`]).

use std::io::Write;
use std::path::Path;

use atomos_config::expectations::{
    BLUETOOTH_CONTROLLERS, BLUETOOTH_FAMILY, PtraceScope, blocklist, kernel_command_line,
};
use atomos_error::said;
use atomos_initramfs::{Content as Entry, Initramfs};
use atomos_kernel_modules::Name;
use atomos_program_manifest::facts;
use atomos_qemu::machine;
use atomos_syscall::mount::{MountFlags, mount};
use atomos_syscall::net::{AddressFamily, SocketType, socket};
use atomos_syscall::seccomp::{
    AUDIT_ARCH_X86_64, Action, Argument, Half, Instruction, SystemCall, seccomp_set_mode_filter,
};
use atomos_syscall::system::{ModuleFlags, RebootCommand, finit_module, reboot};
use atomos_testkit::elf::with_their_libraries;
use atomos_testkit::qemu::{Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::measured_script;
use super::{Parts, firmware, uki_of, vm_disk};

/// What Bluetooth's modules need, below the kernel's `kernel/` directory,
/// in the order each needs the ones before (Debian 13's `modules.dep`):
/// none of them blocked.
pub(super) const NEEDED: [&str; 3] = [
    "lib/crc16.ko.xz",
    "net/rfkill/rfkill.ko.xz",
    "crypto/ecdh_generic.ko.xz",
];

/// Bluetooth's stack and the kernel's virtual controller, in the order the
/// second needs the first: both blocked, the first refused by its name.
pub(super) const BLUETOOTH: [&str; 2] = [
    "net/bluetooth/bluetooth.ko.xz",
    "drivers/bluetooth/hci_vhci.ko.xz",
];

/// Set in the guest's environment, by the kernel's command line: the test
/// runs there as the guest's part.
const GUEST: &str = "ATOMOS_TESTKIT_BLUETOOTH_GUEST";

/// What the guest's findings follow on its console.
const SAID: &str = "@@bluetooth ";

/// The test, as the guest's first process is asked to run it.
const NAME: &str =
    "bluetooth::bluetooth_is_refused_by_the_kernel_and_driven_where_the_line_leaves_it_out";

/// Where the guest keeps the modules.
const MODULES: &str = "modules";

/// The virtual controller's device, which `hci_vhci` makes.
const VHCI: &str = "/dev/vhci";

/// The packet that makes the virtual controller a controller at once: a
/// vendor packet (`HCI_VENDOR_PKT`, `0xff`) asking for a primary one
/// (`0x00`), as BlueZ's emulator writes it.
const PRIMARY_CONTROLLER: [u8; 2] = [0xff, 0x00];

/// Verifies: REQ-PERIPHERAL-133. Technique: scenario. Oracle:
/// specification (the kernel's `module_blacklist=`, `socket(2)`,
/// `hci_vhci`).
#[test]
fn bluetooth_is_refused_by_the_kernel_and_driven_where_the_line_leaves_it_out() {
    if std::env::var_os(GUEST).is_some() {
        bluetooth_guest();
    }
    // The claims' family is the kernel's, the blocklist blocks both
    // modules the guest is given, and the kernel's line names the stack.
    assert_eq!(
        BLUETOOTH_FAMILY, 31,
        "AF_BLUETOOTH in include/linux/socket.h"
    );
    for module in BLUETOOTH {
        assert!(
            blocklist::blocked(&Name::new(module_name(module))),
            "{module} is a module every image blocks"
        );
    }
    for module in NEEDED {
        assert!(
            !blocklist::blocked(&Name::new(module_name(module))),
            "{module}"
        );
    }
    assert!(blocklist::LISTED.split(',').any(|name| name == "bluetooth"));

    let at = workspace();
    let parts = Parts::fetched();

    // The image's line: every word that hardens the kernel, the
    // blocklist's among them.
    let line = kernel_command_line(PtraceScope::Administrators);
    assert_eq!(
        booted_and_found(&parts, &at.join("blocked"), &line),
        findings([
            ("needed", "loaded"),
            ("bluetooth", "refused: Operation not permitted (os error 1)"),
            (
                "hci_vhci",
                "refused: No such file or directory (os error 2)"
            ),
            (
                "socket",
                "refused: Address family not supported by protocol (os error 97)",
            ),
            (
                "walled",
                "refused: Address family not supported by protocol (os error 97)",
            ),
            ("controllers", "none"),
        ])
    );

    // The breaker: the same line without the word. Both modules load --
    // signed, so nothing but the word refused the one and, through it, the
    // other -- the family opens, and the virtual controller is driven.
    let without: Vec<&str> = line
        .iter()
        .copied()
        .filter(|word| *word != blocklist::WORD)
        .collect();
    assert_eq!(without.len(), line.len() - 1);
    assert_eq!(
        booted_and_found(&parts, &at.join("broken"), &without),
        findings([
            ("needed", "loaded"),
            ("bluetooth", "loaded"),
            ("hci_vhci", "loaded"),
            ("socket", "made"),
            ("walled", "made"),
            ("controllers", "hci0"),
        ])
    );
}

/// The guest's findings as [`booted_and_found`] reads them: each by its name.
fn findings(pairs: [(&str, &str); 6]) -> std::collections::BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(name, found)| (name.to_owned(), found.to_owned()))
        .collect()
}

/// What the guest found, booted with `words` after the serial console's,
/// in a workspace of its own below `at`: each finding by its name.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn booted_and_found(
    parts: &Parts,
    at: &Path,
    words: &[&str],
) -> std::collections::BTreeMap<String, String> {
    std::fs::create_dir_all(at).expect("a directory for the boot");
    let disk = vm_disk(at, &bluetooth_guest_image(parts, words), Vec::new());
    let mut machine = Machine::start(
        &firmware(at),
        at,
        &machine::Machine {
            memory: machine::mebibytes(1024),
            reboot: machine::Reboot::Ends,
            disks: vec![booted_from(&disk)],
            ..described(at)
        },
    );
    let console = plain(&machine.finished(Timeout::Boot.duration()));
    drop(machine);
    // The whole console, kept in the run's log as its evidence.
    println!("the guest booted with {}:\n{console}", words.join(" "));
    let said = console
        .lines()
        .find_map(|line| line.split_once(SAID).map(|(_, said)| said.to_owned()))
        .unwrap_or_else(|| panic!("the guest said nothing it found:\n{console}"));
    said.split(" | ")
        .filter_map(|finding| finding.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// The guest's UKI: this test as its first process with the libraries it
/// needs, and the modules of [`NEEDED`] and [`BLUETOOTH`]. Its line is
/// `words`, then the test named, which the kernel hands the first process
/// as its arguments, and [`GUEST`] set in its environment.
fn bluetooth_guest_image(parts: &Parts, words: &[&str]) -> Vec<u8> {
    let me = std::fs::read(std::env::current_exe().expect("the test's own binary"))
        .expect("the test's own binary is readable");
    let mut fs = Initramfs::new();
    for (path, bytes) in with_their_libraries(Path::new("/"), vec![("init", me)]) {
        fs.add(&path, 0o755, Entry::File(bytes)).unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
    // Where the guest mounts the kernel's view of its devices, which no
    // archive holds of itself.
    fs.add("sys", 0o755, Entry::Directory).unwrap();
    for module in NEEDED.iter().chain(&BLUETOOTH) {
        fs.add(
            &format!("{MODULES}/{}", module_file(module)),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    // A name without `=` the kernel does not know is the first process's
    // argument, one with it a variable of its environment.
    let line = measured_script(
        parts,
        &mut fs,
        &format!(
            "console=ttyS0 panic=1 {} {GUEST}=1 RUST_TEST_THREADS=1 --exact {NAME} --nocapture",
            words.join(" ")
        ),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// A module's file's name, out of its path.
fn module_file(module: &str) -> &str {
    module.rsplit('/').next().unwrap_or(module)
}

/// A module's name, out of its path: its file's, without `.ko.xz`.
fn module_name(module: &str) -> &str {
    module_file(module).trim_end_matches(".ko.xz")
}

/// The guest's part, as its first process: what it found on the console,
/// then the machine restarted, which ends its QEMU. Never returns.
#[expect(
    clippy::print_stdout,
    reason = "the guest's findings, on the console the kernel gave its first process, which the test outside reads: no tool's output (CONTRIBUTING.md §6b)"
)]
fn bluetooth_guest() -> ! {
    let found = match bluetooth_in_the_guest() {
        Ok(found) => found,
        Err(why) => format!("broken={why}"),
    };
    // A line of its own: the kernel's may have left one unended.
    println!("\n{SAID}{found}");
    atomos_syscall::system::sync();
    let refused = reboot(RebootCommand::Restart);
    panic!("the guest was not restarted: {refused}");
}

/// What the guest found, each finding `name=value` and apart by ` | `:
/// whether what Bluetooth needs loaded, whether each Bluetooth module
/// loaded or how the kernel refused it, whether Bluetooth's family made a
/// socket or how the kernel refused it, and the controllers the kernel
/// lists -- once the virtual controller, where its device is there, was
/// given its first packet.
fn bluetooth_in_the_guest() -> Result<String, String> {
    mount("devtmpfs", "/dev", "devtmpfs", MountFlags::empty(), "")
        .map_err(|error| format!("/dev not mounted: {}", said(&error)))?;
    mount("sysfs", "/sys", "sysfs", MountFlags::empty(), "")
        .map_err(|error| format!("/sys not mounted: {}", said(&error)))?;
    let load = |module: &str| -> Result<(), String> {
        let name = module_file(module);
        let file = std::fs::File::open(Path::new("/").join(MODULES).join(name))
            .map_err(|error| format!("{name}: {}", said(&error)))?;
        finit_module(&file, c"", ModuleFlags::COMPRESSED_FILE)
            .map_err(|error| format!("refused: {}", std::io::Error::from(error)))
    };
    for module in NEEDED {
        load(module).map_err(|why| format!("{} {why}", module_name(module)))?;
    }
    let mut found = vec!["needed=loaded".to_owned()];
    for module in BLUETOOTH {
        let outcome = match load(module) {
            Ok(()) => "loaded".to_owned(),
            Err(why) => why,
        };
        found.push(format!("{}={outcome}", module_name(module)));
    }
    // The family's own protocol, L2CAP's, which the stack's module holds.
    let socket = match socket(
        AddressFamily::from_raw(BLUETOOTH_FAMILY),
        SocketType::RAW,
        None,
    ) {
        Ok(_) => "made".to_owned(),
        Err(error) => format!("refused: {}", std::io::Error::from(error)),
    };
    found.push(format!("socket={socket}"));
    // The same, walled as the claims' unit is, on a thread of its own: a
    // filter is its thread's.
    let walled = std::thread::spawn(walled_socket)
        .join()
        .unwrap_or_else(|_| "unasked: its thread panicked".to_owned());
    found.push(format!("walled={walled}"));
    // Held open while the controllers are listed: the controller goes with
    // its device's last descriptor.
    let _controller = if Path::new(VHCI).exists() {
        let mut vhci = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(VHCI)
            .map_err(|error| format!("{VHCI}: {}", said(&error)))?;
        vhci.write_all(&PRIMARY_CONTROLLER)
            .map_err(|error| format!("{VHCI}: {}", said(&error)))?;
        Some(vhci)
    } else {
        None
    };
    let controllers = match std::fs::read_dir(BLUETOOTH_CONTROLLERS) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names.join(",")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "none".to_owned(),
        Err(error) => format!("unread: {}", said(&error)),
    };
    found.push(format!("controllers={controllers}"));
    Ok(found.join(" | "))
}

/// Bluetooth's family asked under a filter of the calling thread's that
/// walls it as the claims' unit's `RestrictAddressFamilies=` does: a
/// socket of a family [`facts::claims_passed`] names reaches the kernel,
/// one of any other is answered `EAFNOSUPPORT` by the filter itself.
fn walled_socket() -> String {
    let Ok(socket_call) = "socket".parse::<SystemCall>() else {
        return "unasked: socket(2) is no call of the table".to_owned();
    };
    let mut program = vec![
        Instruction::load_architecture(),
        Instruction::jump_if_equal(AUDIT_ARCH_X86_64, 1, 0),
        Instruction::give(Action::KillProcess),
        Instruction::load_system_call(),
        Instruction::jump_if_equal(socket_call.number(), 1, 0),
        Instruction::give(Action::Allow),
        Instruction::load_argument(Argument::First, Half::Low),
    ];
    for number in facts::claims_passed() {
        program.push(Instruction::jump_if_equal(number, 0, 1));
        program.push(Instruction::give(Action::Allow));
    }
    program.push(Instruction::give(Action::FamilyUnsupported));
    if let Err(error) = seccomp_set_mode_filter(&program) {
        return format!("unwalled: {}", std::io::Error::from(error));
    }
    match socket(
        AddressFamily::from_raw(BLUETOOTH_FAMILY),
        SocketType::RAW,
        None,
    ) {
        Ok(_) => "made".to_owned(),
        Err(error) => format!("refused: {}", std::io::Error::from(error)),
    }
}
