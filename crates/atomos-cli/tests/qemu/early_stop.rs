// SPDX-License-Identifier: Apache-2.0

//! The lab of the study earlybootstop, kept as measurement 0548: the
//! desktop machine of the acceptance tests, two processors, started again
//! and again -- each start a first start of a disk and a TPM of its own --
//! until its kernel's first line, on two firmwares in one run: atomos's
//! OVMF, as the sysroot lays it, which resends a start-up IPI a processor
//! missed (decision 0300 §1's exception of 2026-12-30), and Debian's
//! `ovmf 2025.02-8+deb13u1`, which does not, a pinned input of this lab's
//! own. The arms take turns start by start, [`AT_ONCE`] machines at once,
//! so that both meet the same load -- the load those machines make of the
//! build VM -- at the same moments.
//!
//! A start whose kernel says nothing while a boot is given its time, the
//! test kit's [`Timeout::Boot`] -- five minutes, the firmware's watchdog's,
//! by which a machine merely slow would have been reset -- is a stop: the
//! study's stops (18 in 6,461 starts on Debian's firmware) never spoke
//! again. Debian's arm must stop, or the lab did not load the machine
//! enough to say anything of atomos's; and atomos's never may.
//!
//! One run makes [`STARTS_PER_ARM`] starts on each firmware; the
//! measurement takes [`RUNS`] runs, each in a unit of its own, and adds
//! their counts. A run says its counts as it goes, every [`TALLIED`]
//! starts, so that a run cut short still adds what it counted.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use atomos_qemu::firmware::Firmware as Flashed;
use atomos_qemu::machine;
use atomos_testkit::qemu::{Cut, Firmware, Machine, asked, booted_from, user_network, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::building::{db_certificate, started_from};
use crate::acceptance::desktop::{a_desktop_built, its_hardware};

/// What starts every line of the measurement.
const MEASURED: &str = "MEASURED 0548";

/// The kernel's first line on the serial line.
const KERNEL: &str = "Linux version";

/// The first line of the machine's init on its serial line. A start runs
/// on until it: by then its kernel has made its first audit record, which
/// the machine's console is judged on as it ends, and has run its own
/// start, clearing its memory as the study's machines did
/// (`init_on_free`).
const INIT: &str = "systemd[1]:";

/// The starts one run makes on each firmware: [`RUNS`] of them make 5,000,
/// near the study's 6,461, in which it saw 18 stops on Debian's -- one
/// run of 5,000 on the two together within `vm-qemu`'s three hours, the
/// desktop's build included, at the 73 starts a minute run 4 of 0548 made.
const STARTS_PER_ARM: usize = 2_500;

/// The runs the measurement takes, their counts added.
const RUNS: usize = 2;

/// How many starts, both arms together, a run counts between two lines of
/// its counts so far.
const TALLIED: usize = 500;

/// How many machines run at once: two processors each, 80 of the build
/// VM's 64, so that a processor's thread waits for its turn as the study's
/// did.
const AT_ONCE: usize = 40;

/// Debian's `ovmf 2025.02-8+deb13u1`, the package the study's stops came
/// on: from Debian's archive or, once a point release has replaced it
/// there, from snapshot.debian.org by its SHA-1
/// (`e22ebb3da0cbf61fb9b0fefa2d7f79d08c878885`).
const DEBIAN: DebianPackage = DebianPackage {
    sources: &[
        "https://deb.debian.org/debian/pool/main/e/edk2/ovmf_2025.02-8+deb13u1_all.deb",
        "https://snapshot.debian.org/file/e22ebb3da0cbf61fb9b0fefa2d7f79d08c878885",
    ],
    sha256: "78e0d54df11fc77406cb7a0bc9a39e5bca6d1cbe06556b91d9a73491c52decdf",
    size: 5_779_964,
};

/// A file published elsewhere, pinned: where it is, its SHA-256 and size.
struct DebianPackage {
    /// Where it is, in the order asked.
    sources: &'static [&'static str],
    /// Its SHA-256.
    sha256: &'static str,
    /// Its size, in bytes.
    size: u64,
}

/// The files of [`DEBIAN`] a machine starts on, each with its SHA-256 as
/// the package lays it: the firmware built for Secure Boot, and its empty
/// variable store.
const DEBIAN_FILES: [(&str, &str); 2] = [
    (
        "usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
        "1a46295574430cfb7f825ee3e4dc64b052acbef08e310377ed7c64cb757a9dc1",
    ),
    (
        "usr/share/OVMF/OVMF_VARS_4M.fd",
        "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e",
    ),
];

/// The firmware of each arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// atomos's OVMF.
    Atomos,
    /// Debian's.
    Debian,
}

impl Arm {
    /// The arm of start `number`: the two take turns.
    const fn of(number: usize) -> Self {
        if number.is_multiple_of(2) {
            Self::Atomos
        } else {
            Self::Debian
        }
    }

    /// Its word in the measurement's lines.
    const fn word(self) -> &'static str {
        match self {
            Self::Atomos => "atomos's OVMF",
            Self::Debian => "Debian's ovmf 2025.02-8+deb13u1",
        }
    }
}

/// How one start ended.
#[derive(Debug, Clone, Copy, PartialEq)]
enum StartEnd {
    /// Its kernel said its first line this many seconds after its start was
    /// asked: its TPM and QEMU started, and its firmware run.
    Kernel(f64),
    /// Its kernel said nothing within [`Timeout::Boot`], QEMU running on.
    Stopped,
    /// The start failed before its kernel for another cause: QEMU, its TPM
    /// or its files, or QEMU ended or the machine halted, which no stop
    /// does.
    Failed,
}

/// Debian's firmware, fetched into the acceptance tests' downloads where
/// it is not, its two files unpacked into `into`, each held to its
/// SHA-256.
fn debian_s(into: &Path) -> Flashed {
    let package = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("acceptance-downloads/ovmf")
        .join(DEBIAN.sha256);
    std::fs::create_dir_all(package.parent().expect("a directory")).expect("the downloads");
    atomos_oci::fetch::Fetcher::default()
        .have(&atomos_oci::fetch::Wanted {
            sources: DEBIAN
                .sources
                .iter()
                .map(|&source| source.to_owned())
                .collect(),
            sha256: DEBIAN.sha256.to_owned(),
            size: DEBIAN.size,
            into: package.clone(),
            need: 0,
        })
        .unwrap_or_else(|why| panic!("Debian's ovmf: {}", atomos_error::said(&why)));
    let bytes = std::fs::read(&package).expect("the package fetched reads");
    let mut contents = atomos_engine::deb::contents(&bytes)
        .unwrap_or_else(|why| panic!("Debian's ovmf: {}", atomos_error::said(&why)));
    let mut unpacked = Vec::new();
    while let Some(member) = contents
        .next_member()
        .unwrap_or_else(|why| panic!("Debian's ovmf: {}", atomos_error::said(&why)))
    {
        let name = String::from_utf8_lossy(&member.name).into_owned();
        let path = name.trim_start_matches("./");
        if let Some((file, sha256)) = DEBIAN_FILES.iter().find(|(file, _)| *file == path) {
            let at = into.join(file.rsplit('/').next().expect("a name"));
            let data = contents
                .contents(member.size)
                .unwrap_or_else(|why| panic!("{file}: {}", atomos_error::said(&why)));
            std::fs::write(&at, data).expect("unpacked");
            let pinned: [u8; 32] = atomos_hexadecimal::decode(sha256).expect("a SHA-256 in hex");
            unpacked.push((*file, at, pinned));
        }
    }
    // In the order the files are named, whatever the package's.
    unpacked.sort_by_key(|(file, _, _)| DEBIAN_FILES.iter().position(|(named, _)| named == file));
    let unpacked: Vec<(PathBuf, [u8; 32])> = unpacked
        .into_iter()
        .map(|(_, at, pinned)| (at, pinned))
        .collect();
    let [(code, code_sha256), (variables, variables_sha256)] = unpacked.as_slice() else {
        panic!("Debian's ovmf holds not both of {DEBIAN_FILES:?}: {unpacked:?}");
    };
    Flashed::pinned((code, code_sha256), (variables, variables_sha256))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// One start of the machine built in `at`, in `one`, on the firmware whose
/// code is `code`, its store enrolling `certificate`.
fn one_start(at: &Path, one: &Path, code: &Path, certificate: &[u8]) -> StartEnd {
    if std::fs::create_dir(one).is_err()
        || std::fs::copy(started_from(at), started_from(one)).is_err()
    {
        return StartEnd::Failed;
    }
    let started = std::panic::catch_unwind(|| {
        let firmware = Firmware::enrolled(certificate, one);
        let began = Instant::now();
        let machine = Machine::start(
            &firmware,
            one,
            &machine::Machine {
                firmware: code.to_owned(),
                disks: vec![booted_from(&started_from(one))],
                ports: vec![asked(one)],
                display: machine::Display::Vga,
                ..its_hardware(one, user_network())
            },
        );
        (machine, began)
    });
    let Ok((machine, began)) = started else {
        return StartEnd::Failed;
    };
    let ended =
        match machine.try_waiting_for(Timeout::Boot.duration(), |said| said.contains(KERNEL)) {
            Ok(_) => StartEnd::Kernel(began.elapsed().as_secs_f64()),
            Err(unheard) => match unheard.cut {
                Cut::Patience(_) => StartEnd::Stopped,
                Cut::Ended | Cut::Halted => StartEnd::Failed,
            },
        };
    if matches!(ended, StartEnd::Kernel(_)) {
        // A start that reached its kernel counts as reached whatever
        // follows: what the console shows after the kernel is no
        // firmware's, and its machine's judgement, said by its own panic
        // when it ends, is in the log.
        let _initialised =
            machine.try_waiting_for(Timeout::Boot.duration(), |said| said.contains(INIT));
    }
    let _judged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(machine)));
    ended
}

/// The measurement's line of `arm` from `ended`, its starts' ends.
fn figures(arm: Arm, ended: &[StartEnd]) -> String {
    let times: Vec<f64> = ended
        .iter()
        .filter_map(|end| match end {
            StartEnd::Kernel(took) => Some(*took),
            StartEnd::Stopped | StartEnd::Failed => None,
        })
        .collect();
    let count = |which: StartEnd| ended.iter().filter(|end| **end == which).count();
    // The median, the 99th percentile and the most, as every measurement
    // takes them; none where no start reached its kernel.
    let (median, p99, most) =
        atomos_statistics::Sample::new(&times).map_or((f64::NAN, f64::NAN, f64::NAN), |sample| {
            (
                sample.median(),
                sample.quantile(atomos_statistics::Level::percent::<99>()),
                sample.most(),
            )
        });
    format!(
        "{MEASURED} {}: {} starts, {} reached the kernel, {} stopped, {} failed to start; \
         the kernel at median {:.2} s, p99 {:.2} s, max {:.2} s",
        arm.word(),
        ended.len(),
        times.len(),
        count(StartEnd::Stopped),
        count(StartEnd::Failed),
        median,
        p99,
        most,
    )
}

/// The counts of `ended` so far, each arm's: one line of a run that goes
/// on, which a run cut short leaves as its last.
fn tally(ended: &[(Arm, StartEnd)]) -> String {
    let counted = |arm: Arm, which: fn(&StartEnd) -> bool| {
        ended
            .iter()
            .filter(|(of, end)| *of == arm && which(end))
            .count()
    };
    let arm = |arm: Arm| {
        format!(
            "{} {} starts, {} reached the kernel, {} stopped, {} failed to start",
            arm.word(),
            counted(arm, |_| true),
            counted(arm, |end| matches!(end, StartEnd::Kernel(_))),
            counted(arm, |end| *end == StartEnd::Stopped),
            counted(arm, |end| *end == StartEnd::Failed),
        )
    };
    format!(
        "{MEASURED} so far: {}; {}",
        arm(Arm::Atomos),
        arm(Arm::Debian)
    )
}

/// Requirement: atomos's OVMF never stops before the kernel where
/// Debian's, which lacks edk2's start-up IPI resend, does -- both started
/// in turn on the same machine under the same load (decision 0300 §1's
/// exception of 2026-12-30; D-20261229-1353-2; ovmfsipi test (b)).
/// Technique: a controlled measurement, two arms interleaved start by
/// start. Oracle: the study earlybootstop's stop, a kernel that never
/// speaks, and its rate on Debian's firmware, 0.28 % of starts.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0548 is taken again"]
fn atomos_s_ovmf_never_stops_before_the_kernel_where_debian_s_does() {
    let at = workspace();
    let _ada = a_desktop_built(&at);
    let certificate = db_certificate(&at.join("keys"));
    let atomos = atomos_testkit::qemu::laid();
    let debian = debian_s(&at);
    // One store enrolled serves both arms: the two empty stores are the
    // same bytes.
    assert_eq!(
        std::fs::read(atomos.variables()).expect("atomos's empty store"),
        std::fs::read(debian.variables()).expect("Debian's empty store"),
        "the two firmwares' empty stores"
    );
    let codes: [PathBuf; 2] = [atomos.code().to_owned(), debian.code().to_owned()];
    let next = AtomicUsize::new(0);
    let starts = 2 * STARTS_PER_ARM;
    let ended: Mutex<Vec<(Arm, StartEnd)>> = Mutex::new(Vec::with_capacity(starts));
    let first = Instant::now();
    let (built, certificate, codes) = (at.to_path_buf(), &certificate, &codes);
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE {
            scope.spawn(|| {
                loop {
                    let number = next.fetch_add(1, Ordering::SeqCst);
                    if number >= starts {
                        break;
                    }
                    let arm = Arm::of(number);
                    let code = &codes[usize::from(arm == Arm::Debian)];
                    let one = built.join(format!("start-{number}"));
                    let end = one_start(&built, &one, code, certificate);
                    if end == StartEnd::Stopped {
                        println!("{MEASURED} start {number}, {}: stopped", arm.word());
                    }
                    let mut all = ended.lock().expect("the ends");
                    all.push((arm, end));
                    if all.len().is_multiple_of(TALLIED) {
                        println!("{}", tally(&all));
                    }
                    drop(all);
                    // A failed start may leave nothing to take away.
                    if one.exists() {
                        std::fs::remove_dir_all(&one).expect("the machine's directory, removed");
                    }
                }
            });
        }
    });
    let ended = ended.into_inner().expect("the ends");
    let of = |arm: Arm| -> Vec<StartEnd> {
        ended
            .iter()
            .filter(|(of, _)| *of == arm)
            .map(|(_, end)| *end)
            .collect()
    };
    let (atomos_s, debian_s) = (of(Arm::Atomos), of(Arm::Debian));
    println!(
        "{MEASURED}: one run of the {RUNS} the measurement adds, {} starts in {:.0} s, \
         {AT_ONCE} at once",
        ended.len(),
        first.elapsed().as_secs_f64()
    );
    println!("{}", figures(Arm::Atomos, &atomos_s));
    println!("{}", figures(Arm::Debian, &debian_s));
    assert!(
        debian_s.contains(&StartEnd::Stopped),
        "Debian's firmware never stopped: the lab did not load the machine as the study's did"
    );
    assert!(
        !atomos_s.contains(&StartEnd::Stopped),
        "atomos's OVMF stopped before the kernel"
    );
}
