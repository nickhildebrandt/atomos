// SPDX-License-Identifier: Apache-2.0

//! What the firmware's overwrite of memory costs a start, measurement 0583
//! (roadmap M4.332): the TCG Memory Overwrite Request -- the variable
//! `MemoryOverwriteRequestControl`, its bit 0 `ClearMemory` (TCG PC Client
//! Platform Reset Attack Mitigation 1.2, section 4.1) -- set, as atomos-init
//! sets it at every start, `ClearMemory` and `DisableAutoDetect` both (0x11,
//! decision 0250), against cleared before the stop, under
//! OVMF with its TPM. The pooled machine is given 8 GiB, so that a firmware
//! that overwrites its memory takes seconds more for it.
//!
//! A power-off and a start of a new QEMU from the variable store the stop left,
//! six times, the request in it set and cleared in turn: its time before the
//! kernel the kernel's own (`kvm-clock: using sched offset of N cycles`,
//! nanoseconds from the virtual machine's start). The store the stop left is
//! read on the host by atomos's own reader ([`atomos_qemu::variables`]) -- the
//! request as the stop left it -- and the request written into it there, set or
//! cleared, before the next start: the image carries no writer of the variable,
//! whose efivarfs file is immutable (no `chattr`), and to the firmware a store
//! cleared on the host is one cleared by the stop. Whether the firmware
//! overwrote the memory at all is read beside the time: QEMU's resident memory
//! on the host as the kernel says [`STARTED`], which a firmware that wrote
//! every page of the 8 GiB has made all resident, and one that did not leaves
//! at what the firmware and the kernel's first steps touched. And three
//! restarts in place, the request as atomos-init set it, from the reset QEMU
//! reports to the next kernel's early line on the console ([`STARTED`]);
//! kvm-clock's offset says nothing of them, its clock counting on through a
//! reset in place.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_hardware_harness::claims::memory_overwrite::microseconds;
use atomos_qemu::variables::Guid;
use atomos_testkit::qemu::{Firmware, Machine, workspace};
use atomos_testkit::timeout::Timeout;
use atomos_uefi_identifiers::{Variable, Vendor};
use atomos_uefi_variables::{EFIVARS, Value};

use crate::acceptance::booted::{claim_held, tail};
use crate::acceptance::building::enrolled_firmware;
use crate::acceptance::pooled::{as_root, booted_on_its_pool, pooled_built, pooled_started_on};
use crate::acceptance::vm::root_logs_in;

/// The variable the request is, named once by the one reader of firmware
/// variables.
const REQUEST: Variable = Variable::MEMORY_OVERWRITE_REQUEST;

/// The request's attributes as the store holds them: non-volatile, seen at
/// boot and at runtime (section 4.1.2).
const REQUEST_ATTRIBUTES: u32 = 7;

/// The machine's memory, in mebibytes.
const MEBIBYTES: u64 = 8192;

/// What the kernel says once in every start, early, on the console: its
/// word of the Secure Boot state, which marks a start.
const STARTED: &str = "Secure boot enabled";

/// What every start of the machine says last of its first round, once.
const ROUND: &str = "TESTD summary";

/// The request each stop leaves, in turn: set as atomos-init set it, and
/// cleared.
const POWER_ONS: [Left; 6] = [
    Left::Set,
    Left::Cleared,
    Left::Set,
    Left::Cleared,
    Left::Set,
    Left::Cleared,
];

/// The request a stop leaves for the firmware's next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Left {
    /// `ClearMemory` and `DisableAutoDetect` set, as atomos-init set them
    /// at the start.
    Set,
    /// The byte 0 written before the next start.
    Cleared,
}

impl Left {
    /// Its word in the measurement's table.
    const fn word(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Cleared => "cleared",
        }
    }

    /// The request's byte.
    const fn byte(self) -> u8 {
        match self {
            Self::Set => 0x11,
            Self::Cleared => 0,
        }
    }
}

/// What a start said of itself, read as root.
#[derive(Debug)]
struct StartRead {
    /// The kernel's time before it started, in nanoseconds from the
    /// virtual machine's start: `kvm-clock`'s sched offset -- a start of a
    /// new QEMU's alone, the clock counting on through a reset in place.
    before_the_kernel: u64,
    /// systemd-boot's `LoaderTimeInitUSec`: the microseconds from the
    /// processor's reset to the loader's start, the firmware's hand-over,
    /// as the hardware harness's claim reads it; none where the loader said
    /// none.
    loader_started: Option<i64>,
    /// systemd-boot's `LoaderTimeExecUSec`: to its hand-over to the kernel.
    loader_handed_over: Option<i64>,
    /// The request's file as efivarfs shows it, its four bytes of
    /// attributes and its value, or why it could not be read.
    request: String,
    /// The request's and its lock's files, as efivarfs lists them.
    listed: String,
    /// `MemTotal`, as the kernel counts it.
    memory: String,
}

/// Verifies: M4.332. Technique: example. Oracle: specification -- the
/// claim on every machine answered `ok` by the test daemon on a real
/// efivarfs, never `elsewhere`, under OVMF with its TPM, which keeps the
/// request; both its bits standing after the start, as atomos-init wrote
/// them over the kernel's 0x01 (decision 0250); and the store an orderly
/// power-off left, read on the host, holding them: nothing of atomos clears
/// the request at a stop.
#[test]
fn the_request_is_held_set_at_a_start_and_left_set_by_an_orderly_stop() {
    let at = workspace();
    let (mut machine, port, root, said) = booted_on_its_pool(&at);
    assert!(
        claim_held(&said, "hardening:memory_overwrite_requested"),
        "the request is not set: {}",
        tail(&said)
    );
    set_at_the_start(port, &root);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        requested_in(&at.join("vars.fd")),
        Some(Left::Set.byte()),
        "the store an orderly stop left does not hold the request set"
    );
}

/// Verifies: M4.332. Technique: example. Oracle: observation.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0583 is taken again"]
fn the_firmware_s_overwrite_of_memory_measured_at_restarts_and_power_ons() {
    let at = workspace();
    let own = pooled_built(&at);
    let root = at.join("keys/ssh-root");
    let enrolled = enrolled_firmware(&at.join("keys"), &at);

    // The first start makes the pool and is not measured.
    let first = at.join("start-0");
    std::fs::create_dir_all(&first).expect("a directory for the first start");
    let (mut machine, mut port) = pooled_started_on(&enrolled, (&at, &first), &own, MEBIBYTES);
    let touched = resident_at_the_kernel(&machine);
    let said = machine.until(&[ROUND], Timeout::Boot.duration());
    root_logs_in(&machine, port, &root);
    let found = read_at_the_start(port, &root);
    println!(
        "the first start: {touched} KiB resident at the kernel; {found:?}\n  the firmware's variables: {}",
        as_root(
            port,
            &root,
            &format!("ls {EFIVARS} | grep -e Memory -e Mor -e Tcg -e Tpm || true")
        )
    );
    assert!(said.transcript().contains(ROUND), "{}", tail(&said.plain()));
    if !found
        .listed
        .split_whitespace()
        .any(|name| name == REQUEST.file_name())
    {
        // No request to set or clear, and nothing set it: whether
        // the firmware overwrites memory is its own (section 3.1 item 3).
        println!(
            "measurement 0583: the firmware keeps no {}: {}",
            REQUEST.name().as_str(),
            found.request
        );
        return;
    }

    // Restarts in place, the request as atomos-init set it.
    let mut restarts = Vec::new();
    for n in 0..3 {
        set_at_the_start(port, &root);
        let (kernel, start) = restarted_in_place(&machine, port, &root, n + 2);
        println!(
            "restart {n}, the request set: {kernel:?} from the reset to the kernel's {STARTED:?}; {start:?}"
        );
        restarts.push((kernel, start));
    }

    // Power-offs, and starts of a new QEMU from the store each left.
    let mut power_ons = Vec::new();
    for (n, left) in POWER_ONS.into_iter().enumerate() {
        set_at_the_start(port, &root);
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("{why}"));
        let stored = if n == 0 {
            first.join("vars.fd")
        } else {
            at.join(format!("power-on-{}", n - 1)).join("vars.fd")
        };
        // The stop left the request as atomos-init set it: nothing clears it.
        let held = requested_in(&stored);
        assert_eq!(
            held,
            Some(Left::Set.byte()),
            "the store the stop left holds the request {held:?}"
        );
        drop(machine);
        let next = at.join(format!("power-on-{n}"));
        std::fs::create_dir_all(&next).expect("a directory for the power-on");
        let firmware = from_the_store(&enrolled, &next, &stored, left);
        (machine, port) = pooled_started_on(&firmware, (&at, &next), &own, MEBIBYTES);
        let touched = resident_at_the_kernel(&machine);
        let said = machine.until(&[ROUND], Timeout::Boot.duration());
        assert!(said.transcript().contains(ROUND), "{}", tail(&said.plain()));
        root_logs_in(&machine, port, &root);
        let start = read_at_the_start(port, &root);
        println!(
            "power-on {n}, the request {}: {} ns before the kernel, {touched} KiB resident at it; {start:?}",
            left.word(),
            start.before_the_kernel
        );
        power_ons.push((left, touched, start));
    }
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    println!("{}", table(&restarts, &power_ons));
}

/// Measurement 0583's table: each restart in place, the time from its
/// reset to the kernel, and each power-on, its time before the kernel and
/// QEMU's resident memory then, each with what the start said of itself.
fn table(restarts: &[(Duration, StartRead)], power_ons: &[(Left, u64, StartRead)]) -> String {
    use std::fmt::Write as _;
    let mut table = format!("measurement 0583, {MEBIBYTES} MiB:\n");
    for (kernel, start) in restarts {
        let _ = writeln!(
            table,
            "  restart  set      reset to kernel {:>8.3} s  loader started {:?} us, handed over {:?} us  {}  request {}  listed {}",
            kernel.as_secs_f64(),
            start.loader_started,
            start.loader_handed_over,
            start.memory,
            start.request,
            start.listed
        );
    }
    for (left, touched, start) in power_ons {
        let _ = writeln!(
            table,
            "  power-on {:7}  before the kernel {:>8.3} s  loader started {:?} us, handed over {:?} us  resident at it {touched:>9} KiB  {}  request {}  listed {}",
            left.word(),
            Duration::from_nanos(start.before_the_kernel).as_secs_f64(),
            start.loader_started,
            start.loader_handed_over,
            start.memory,
            start.request,
            start.listed
        );
    }
    table
}

/// QEMU's resident memory on the host, in KiB (`VmRSS`), as `machine`'s
/// kernel says [`STARTED`] -- once, at a new QEMU's first start: what the
/// firmware wrote of the guest's memory, and the kernel's first steps.
fn resident_at_the_kernel(machine: &Machine) -> u64 {
    let said = machine.waiting_for(
        "the kernel's word of the Secure Boot state",
        Timeout::Boot.duration(),
        |said| said.matches(STARTED).count() > 0,
    );
    let status = format!("/proc/{}/status", machine.pid());
    let held = std::fs::read_to_string(&status).unwrap_or_else(|why| panic!("{status}: {why}"));
    assert_eq!(
        said.matches(STARTED).count(),
        1,
        "the machine started more than once before its resident memory was read"
    );
    let Some(kibibytes) = held
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().strip_suffix(" kB"))
        .and_then(|value| value.trim().parse().ok())
    else {
        panic!("no VmRSS in {status}:\n{held}");
    };
    kibibytes
}

/// That the machine reached through `port` as root by `root`'s key holds the
/// request as atomos-init set it at its start: its attributes, 7, and the
/// byte 0x11, `ClearMemory` and `DisableAutoDetect`, read back before the
/// stop.
fn set_at_the_start(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!("od -An -tx1 {EFIVARS}/{}", REQUEST.file_name()),
    );
    assert_eq!(
        said.split_whitespace().collect::<Vec<_>>(),
        ["07", "00", "00", "00", "11"],
        "the request is not as atomos-init set it: {said}"
    );
}

/// The machine restarted in place, by root's `systemctl reboot` through
/// `port`, until its `boots`th start answered and root logs in again: the
/// time from the reset QEMU reports to the next kernel's [`STARTED`], and
/// what the start said of itself.
fn restarted_in_place(
    machine: &Machine,
    port: u16,
    root: &Path,
    boots: usize,
) -> (Duration, StartRead) {
    let before = machine.said().matches(STARTED).count();
    let mut events = machine.monitor().expect("QEMU's monitor answers");
    as_root(
        port,
        root,
        &format!(
            "systemd-run --quiet --on-active=1 --unit=atomos-measured-restart-{boots} systemctl reboot"
        ),
    );
    events
        .awaited("RESET", Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let reset = Instant::now();
    let next = machine.waiting_for(
        "the next kernel's word of the Secure Boot state",
        Timeout::Boot.duration(),
        |said| said.matches(STARTED).count() > before,
    );
    let kernel = reset.elapsed();
    let round = machine.waiting_for(
        &format!("{ROUND:?} {boots} times"),
        Timeout::Boot.duration(),
        |said| said.transcript().matches(ROUND).count() >= boots,
    );
    // The start measured is the one that answered: one kernel more than
    // before the reset, and no start more than that.
    assert_eq!(
        (
            next.matches(STARTED).count(),
            round.matches(STARTED).count()
        ),
        (before + 1, before + 1),
        "the machine started more than once after its reset"
    );
    root_logs_in(machine, port, root);
    (kernel, read_at_the_start(port, root))
}

/// What the start of the machine reached through `port` as root by `root`'s
/// key says of itself: the kernel's time before it, the request and its
/// lock as efivarfs shows them, and its memory.
fn read_at_the_start(port: u16, root: &Path) -> StartRead {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl --boot --dmesg --no-pager --output=cat | sed -n \
             's/.*kvm-clock: using sched offset of \\([0-9]*\\) cycles.*/offset \\1/p'; \
             echo \"request $(od -An -tx1 {EFIVARS}/{request} 2>&1)\"; \
             echo \"listed $(ls {EFIVARS} | grep -e '^{request}$' -e '^{lock}$' | tr '\\n' ' ')\"; \
             echo \"init $(od -An -v -tx1 {EFIVARS}/{init} | tr '\\n' ' ')\"; \
             echo \"exec $(od -An -v -tx1 {EFIVARS}/{exec} | tr '\\n' ' ')\"; \
             grep '^MemTotal:' /proc/meminfo",
            request = REQUEST.file_name(),
            lock = Variable::MEMORY_OVERWRITE_REQUEST_LOCK.file_name(),
            init = Variable::LOADER_TIME_INIT.file_name(),
            exec = Variable::LOADER_TIME_EXEC.file_name(),
        ),
    );
    let line = |key: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(key))
            .map_or_else(
                || panic!("no {key:?} in what the start said:\n{said}"),
                str::trim,
            )
            .to_owned()
    };
    StartRead {
        before_the_kernel: line("offset")
            .parse()
            .unwrap_or_else(|why| panic!("kvm-clock's offset: {why}:\n{said}")),
        loader_started: loader_time(&line("init")),
        loader_handed_over: loader_time(&line("exec")),
        request: line("request"),
        listed: line("listed"),
        memory: line("MemTotal:"),
    }
}

/// A loader's time as the hardware harness's claim reads it, from its
/// efivarfs file as `od -An -tx1` wrote it in `hex`, two digits a byte: none
/// where the file was not there or holds no time.
fn loader_time(hex: &str) -> Option<i64> {
    let file: Vec<u8> = hex
        .split_whitespace()
        .map_while(|pair| u8::from_str_radix(pair, 16).ok())
        .collect();
    Value::read(&file)
        .ok()
        .flatten()
        .as_ref()
        .and_then(microseconds)
}

/// The byte the request holds in the variable store at `stored`, read by
/// atomos's own reader: none where the store holds no request.
fn requested_in(stored: &Path) -> Option<u8> {
    let held = std::fs::read(stored).unwrap_or_else(|why| panic!("{}: {why}", stored.display()));
    let store = atomos_qemu::variables::read(&held)
        .unwrap_or_else(|why| panic!("{}: {}", stored.display(), atomos_error::said(&why)));
    store
        .find(REQUEST.name().as_str(), guid_of(REQUEST.vendor()))
        .and_then(|variable| variable.data.first().copied())
}

/// The firmware `enrolled` with the store at `stored` in place of its own --
/// the one a stop left -- its request written `left`, under the attributes
/// the specification gives it, into `workspace`.
fn from_the_store(enrolled: &Firmware, workspace: &Path, stored: &Path, left: Left) -> Firmware {
    let held = std::fs::read(stored).unwrap_or_else(|why| panic!("{}: {why}", stored.display()));
    enrolled.changed(workspace, "left.vars.fd", |store| {
        *store = atomos_qemu::variables::read(&held)
            .unwrap_or_else(|why| panic!("{}: {}", stored.display(), atomos_error::said(&why)));
        store
            .set(
                REQUEST.name().as_str(),
                guid_of(REQUEST.vendor()),
                REQUEST_ATTRIBUTES,
                &[left.byte()],
            )
            .unwrap_or_else(|why| panic!("{}: {}", stored.display(), atomos_error::said(&why)));
    })
}

/// The GUID the variable store holds `vendor` by, read from the text
/// efivarfs names it by: its fields in the order the text writes them.
fn guid_of(vendor: Vendor) -> Guid {
    let hex: String = vendor.word().chars().filter(|&c| c != '-').collect();
    let field = |from: usize, to: usize| {
        u32::from_str_radix(&hex[from..to], 16)
            .unwrap_or_else(|why| panic!("{}: {why}", vendor.word()))
    };
    let narrow =
        |from: usize| u16::try_from(field(from, from + 4)).unwrap_or_else(|why| panic!("{why}"));
    Guid::new(
        field(0, 8),
        narrow(8),
        narrow(12),
        std::array::from_fn(|n| {
            u8::try_from(field(16 + 2 * n, 18 + 2 * n)).unwrap_or_else(|why| panic!("{why}"))
        }),
    )
}
