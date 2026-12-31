// SPDX-License-Identifier: Apache-2.0

//! What reading the system from its slot costs ([measurement
//! 0196](../../../../docs/measurements/0196-the-system-read-from-its-slot.md)):
//! one of three reference machines -- the office's gateway, its file server,
//! and a desktop -- built several times and booted several times, each boot
//! asked by the test daemon's `read-cost` what its boot, its page cache, the
//! cold start of its largest programs -- to their end or to their
//! readiness -- and random reads of its system cost.
//!
//! A measurement, run by hand on a build VM: it measures whatever packing
//! the `atomos` it runs with packs with, so a run for each packing is a run
//! with an `atomos` built for it. Told by the environment:
//!
//! - `ATOMOS_SLOT_READS_MACHINE`: `gateway`, `server` or `desktop`;
//! - `ATOMOS_SLOT_READS_INTO`: the directory the results go to, which the
//!   measurement's record reads;
//! - `ATOMOS_SLOT_READS_SEED`: a cache to start every build from, copied
//!   (by reflink where the file system has it) so that the machine's steps
//!   are taken from it and its image is packed afresh each time. Where it is
//!   not there yet, the machine is built once into it, and nothing else is
//!   done: built by an `atomos` of a packing none of the measured ones has,
//!   it holds no block a measured build finds;
//! - `ATOMOS_SLOT_READS_PROGRAMS`: the programs started cold, apart by
//!   spaces, each as `read-cost` reads a start (`docs/boot/testd.md`): run
//!   to its end, `<path>[,<argument>]...`; a service to its readiness,
//!   `service:<unit>`; or a program of a person's session to its first
//!   window's first frame, `window:<person>:<path>[,<argument>]...`;
//! - `ATOMOS_SLOT_READS_BUILDS` and `ATOMOS_SLOT_READS_BOOTS`, five each
//!   where unset, and `ATOMOS_SLOT_READS_READS`, 2,048.
//!
//! Each build's time is its timeline's (`ATOMOS_TIMINGS`, roadmap M15.49,
//! the one build-time instrument): the build's route whole, and its phases
//! in the timeline copied beside its results.
//!
//! Every boot starts from the disk as the build wrote it and from pool disks
//! not yet made into a pool, so that each is a first start, and from a disk
//! file the host has just let go of from its own page cache, so that the
//! machine reads its slot from the host's disk.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, Machines, described, described_with_a_harness_line, plain, user_network,
    workspace,
};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{beside_its_own, judged_alone, pool_disks, pool_listed, tail};
use crate::acceptance::building::{
    Starting, a_virtual_machine, around, atomos_build, enrolled_firmware, fitted_for_a_test,
    flagship_in, flagship_sealed, installer_written, listed_on, output,
};
use crate::acceptance::login::{BOUNDED_CONFIGURATION, SLEEPS};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::acceptance::vm::{changed_in_its_project, looked_up_as_recommended};

/// What begins each line `read-cost` says: the daemon's
/// `read_cost::MARK`, which this crate may not name.
const MARK: &str = "SLOT-READS\t";

/// The line `read-cost` ends with.
const END: &str = "SLOT-READS\tend";

/// What the compositor says once it serves on the machine's screen.
const SERVING: &str = "serving wayland-1 on DISPLAY-1";

/// The memory each measured machine boots in, in mebibytes.
const MEMORY: NonZeroU64 = machine::mebibytes(3072);

/// The seed of the random reads: the same for every packing, so that each
/// is asked the same pages of the same tree.
const SEED: u64 = 1;

/// One of the three machines measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reference {
    /// The office's gateway, `examples/office/gw01.atomos.yaml`.
    Gateway,
    /// The office's file server, `examples/office/files.atomos.yaml`.
    Server,
    /// The desktop fixture with its person's session, the desktop tests'
    /// machine.
    Desktop,
}

impl Reference {
    fn named(name: &str) -> Self {
        match name {
            "gateway" => Self::Gateway,
            "server" => Self::Server,
            "desktop" => Self::Desktop,
            _ => panic!("ATOMOS_SLOT_READS_MACHINE is gateway, server or desktop, not {name}"),
        }
    }

    /// The pool its disks hold, and how many disks.
    fn pool(self) -> Option<(&'static str, u32)> {
        match self {
            Self::Gateway => Some(("system", 2)),
            Self::Server => Some(("data", 2)),
            Self::Desktop => None,
        }
    }

    /// The cards it is bound to, by hardware address and slot: each
    /// network it runs on a card of its own, as its settings bind it, so that
    /// no network waits for an interface the machine has not got.
    fn cards(self) -> &'static [(&'static str, &'static str, u8)] {
        match self {
            Self::Gateway => &[
                ("external", "52:54:00:00:30:01", 0x10),
                ("private", "52:54:00:00:30:02", 0x11),
                ("admin", "52:54:00:00:30:03", 0x12),
            ],
            Self::Server => &[("private", "52:54:00:00:32:01", 0x10)],
            // The bounded fixture binds its `lan` to the slot itself.
            Self::Desktop => &[("lan", "52:54:00:00:04:03", 0x10)],
        }
    }

    /// The settings it is built with (Q-052): its name, and each network on
    /// its card. None for the desktop fixture, which binds its own.
    fn settings(self) -> Option<String> {
        let hostname = match self {
            Self::Gateway => "gw01",
            Self::Server => "files",
            Self::Desktop => return None,
        };
        let mut said = format!("hostname: {hostname}\nnetworks:\n");
        for (network, address, _) in self.cards() {
            said.push_str("  - network: ");
            said.push_str(network);
            said.push_str("\n    socket: ");
            said.push_str(address);
            said.push_str("\n    tagged: false\n");
        }
        Some(said)
    }

    /// Whether the test stands in for atomos Setup at its first start
    /// (decision 0258), as `atomos test` does: the gateway's vault is opened
    /// by its TPM, its seal made once at that start, which starts it again;
    /// the server keeps no vault, and the desktop's is sealed by its
    /// installer.
    fn sealed_at_first_start(self) -> bool {
        self == Self::Gateway
    }

    /// What its first start is handed beside the claims left out, built in
    /// `at`: for a machine [`Reference::sealed_at_first_start`], the
    /// passphrase of its vault, which the stand-in seals.
    fn sealed(self, at: &Path) -> Option<machine::Credential> {
        self.sealed_at_first_start().then(|| flagship_sealed(at))
    }

    /// The `atomos build` of `file`, in `at`, with the settings, programs
    /// and passphrase the reference machine's project asks for.
    fn command(self, at: &Path, file: &Path) -> Run {
        let configuration = file.display().to_string();
        let settings = self.settings().map(|settings| {
            let path = at.join("machine.settings.yaml");
            std::fs::write(&path, settings).expect("the settings");
            path
        });
        // A desktop's manual and desktop are read where the effect stage
        // lays them, in the directory of programs every build is handed
        // (`--programs`).
        let build = atomos_build(at, &configuration, settings.as_deref());
        // The administrator key's passphrase, for a project that admits an
        // administrator, whose builds sign the machine's manifest.
        let project = std::fs::read_to_string(file.with_file_name(atomos_config::project::FILE))
            .expect("the project");
        let build = if project.contains("\nadministrators:") {
            build
                .args(["--yes", "--passphrase-file", "-"])
                .stdin(format!("{PASSPHRASE}\n"))
        } else {
            build
        };
        // The build's own timeline, apart from any later `atomos` of the
        // run -- a desktop's installer -- which is given none.
        build.env("ATOMOS_TIMINGS", at.join("timeline.json"))
    }

    /// Its configuration, written into `at` with the operator's test that
    /// runs `read-cost` appended, and built -- by `atomos build` itself, from
    /// whatever cache is in `at` already, which the acceptance tests' own
    /// builds refuse, as theirs start from nothing -- into the disk a boot
    /// starts from, made for a test as `atomos test` makes one, and kept as
    /// it was written.
    fn built(self, at: &Path, operator_test: &str) -> PathBuf {
        let appended = |file: &Path| {
            let mut text = std::fs::read_to_string(file).expect("the machine's file");
            text.push_str(operator_test);
            std::fs::write(file, text).expect("the machine's file, written");
        };
        let file = match self {
            Self::Gateway | Self::Server => {
                let gateway = flagship_in(at);
                let file = match self {
                    Self::Server => gateway.with_file_name("files.atomos.yaml"),
                    _ => gateway,
                };
                appended(&file);
                file
            }
            Self::Desktop => {
                let file = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
                    format!("{fixture}\ndesktop:\n  users: [ada]\n{SLEEPS}{operator_test}")
                });
                looked_up_as_recommended(at);
                crate::acceptance::desktop::starting_clean(at, &file);
                crate::common::fixtures::session_acknowledged(at, "bounded.atomos.yaml");
                file
            }
        };
        let out = self
            .command(at, &file)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            out.status.success(),
            "the build failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        crate::acceptance::concordance::joined_to_its_run(
            at,
            &at.join("keys"),
            &std::fs::read_to_string(at.join("image.manifest.json")).expect("the record"),
        );
        // The stand-in for atomos Setup, with the program a release lays
        // beside atomos (decision 0258 as amended 2026-12-23), as every test
        // image of the tests asks it ([`fitted_for_a_test`]): on the way its
        // file opens its vault, and for atomos's NV indices where it takes
        // updates.
        let fitted = fitted_for_a_test(
            at,
            &file,
            &std::fs::read(output(at, "efi")).expect("the image"),
            &[],
        );
        // Every claim but the operator's tests left out: what the daemon
        // would otherwise ask first and wait on is no part of a boot.
        judged_alone(&fitted, &["tests:"], &left_out(at));
        let pristine = at.join("pristine.qcow2");
        if let Some((pool, disks)) = self.pool() {
            around(
                &pristine,
                &fitted,
                pool_listed(pool, disks).as_bytes(),
                Starting::Built(&output(at, "efi")),
            );
        } else {
            let disk = output(at, "img");
            let machine = a_virtual_machine(&file).expect("a virtual machine");
            installer_written(
                at,
                (&file, &machine),
                (&disk, atomos_boot_disk::sector::Size::Bytes512),
            );
            around(&pristine, &fitted, &listed_on(&disk), Starting::Disk(&disk));
        }
        pristine
    }
}

/// The credential that leaves every claim but the operator's tests out,
/// beside the build in `at`.
fn left_out(at: &Path) -> PathBuf {
    at.join("left-out.credential")
}

/// What the measurement is told, read from the environment.
#[derive(Debug)]
struct Told {
    reference: Reference,
    into: PathBuf,
    seed: PathBuf,
    programs: String,
    builds: u32,
    boots: u32,
    reads: u32,
}

impl Told {
    fn read() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let number = |name: &str, unset: u32| {
            var(name).map_or(unset, |value| {
                value
                    .parse()
                    .unwrap_or_else(|_| panic!("{name} is a number, not {value}"))
            })
        };
        let path = |name: &str| {
            PathBuf::from(var(name).unwrap_or_else(|| panic!("{name} names a directory")))
        };
        Self {
            reference: Reference::named(
                &var("ATOMOS_SLOT_READS_MACHINE").unwrap_or_else(|| "gateway".to_owned()),
            ),
            into: path("ATOMOS_SLOT_READS_INTO"),
            seed: path("ATOMOS_SLOT_READS_SEED"),
            programs: var("ATOMOS_SLOT_READS_PROGRAMS").unwrap_or_default(),
            builds: number("ATOMOS_SLOT_READS_BUILDS", 5),
            boots: number("ATOMOS_SLOT_READS_BOOTS", 5),
            reads: number("ATOMOS_SLOT_READS_READS", 2048),
        }
    }

    /// The command of the operator's test: `read-cost` of the system
    /// under `/usr`, its report on the console, the programs told started.
    fn command(&self) -> Vec<String> {
        let mut command = vec![
            atomos_config::expectations::reading::TESTD.to_owned(),
            "read-cost".to_owned(),
            "/usr".to_owned(),
            self.reads.to_string(),
            SEED.to_string(),
            "/dev/console".to_owned(),
        ];
        command.extend(self.programs.split_whitespace().map(str::to_owned));
        command
    }

    /// The operator's test that runs `read-cost` once the machine has
    /// settled, its report on the console, as YAML to append to the
    /// machine's file.
    fn test(&self) -> String {
        // Each word a YAML double-quoted scalar, its backslashes and quotes
        // escaped.
        let quoted: Vec<String> = self
            .command()
            .iter()
            .map(|word| format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect();
        format!(
            "\ntests:\n  - name: slot-reads\n    command: [{}]\n    timeout: 10min\n",
            quoted.join(", ")
        )
    }
}

/// `source` copied to `copy` as `cp -a --reflink=auto` copies: blocks
/// shared on a file system that shares them.
fn reflinked(source: &Path, copy: &Path) {
    let ran = atomos_testkit::run::command("cp")
        .args(["-a", "--reflink=auto"])
        .arg(source)
        .arg(copy)
        .status()
        .expect("cp runs");
    assert!(
        ran.success(),
        "{} not copied to {}",
        source.display(),
        copy.display()
    );
}

/// The file at `path` written out and let go of from the host's page cache,
/// so that a machine reading it reads the host's disk.
fn let_go(path: &Path) {
    let file = std::fs::File::open(path).expect("the file");
    file.sync_all().expect("written out");
    atomos_syscall::fs::fadvise(&file, 0, None, atomos_syscall::fs::Advice::DontNeed)
        .expect("let go of");
}

/// The size of each file a build writes, by its ending, a line each.
fn sizes(at: &Path) -> String {
    let mut said = String::new();
    for ending in ["efi", "root.raw", "root-verity.raw", "loader.efi"] {
        let bytes = std::fs::metadata(output(at, ending)).map_or(0, |file| file.len());
        said.push_str(&["size", ending, &bytes.to_string()].join("\t"));
        said.push('\n');
    }
    said
}

/// The host's load as the kernel counts it, `/proc/loadavg`.
fn load() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default()
}

/// One build of the machine into `at`, from a copy of the seed cache: how
/// long it took by its timeline, the files it wrote and their sizes in
/// `into`, and the timeline beside them.
fn build_once(told: &Told, at: &Path, round: u32) -> PathBuf {
    std::fs::create_dir_all(at).expect("the build's directory");
    reflinked(&told.seed, &at.join("cache"));
    let load = load();
    let disk = told.reference.built(at, &told.test());
    let timeline = at.join("timeline.json");
    let mut said = format!(
        "build\t{round}\ttimeline-ms\t{}\nload\t{}",
        route_whole(&timeline).as_millis(),
        load
    );
    said.push_str(&sizes(at));
    std::fs::write(told.into.join(format!("build-{round}.tsv")), said)
        .expect("the build's results");
    reflinked(
        &timeline,
        &told.into.join(format!("build-{round}.timeline.json")),
    );
    disk
}

/// How long the build's route took as its timeline says it: the one event
/// of the category `route` whose name is the build's, `Build ...` --
/// microseconds in the Trace Event Format, its closing bracket optional.
fn route_whole(timeline: &Path) -> std::time::Duration {
    let text = std::fs::read_to_string(timeline).expect("the build's timeline");
    let text = text.trim_end().trim_end_matches(',');
    let closed = if text.ends_with(']') {
        text.to_owned()
    } else {
        format!("{text}]")
    };
    let events: Vec<atomos_json::Value> =
        atomos_json::from_str(&closed).expect("the timeline in the Trace Event Format");
    let routes: Vec<u64> = events
        .iter()
        .filter(|event| {
            event["cat"] == "route"
                && event["name"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("Build "))
        })
        .filter_map(|event| event["dur"].as_u64())
        .collect();
    assert_eq!(routes.len(), 1, "one build route in {}", timeline.display());
    std::time::Duration::from_micros(routes[0])
}

/// One boot from `pristine`, in a directory of its own beside the build in
/// `at`: the disk copied afresh and let go of -- and, for an overlay, the
/// disk beneath it -- pool disks made anew, a TPM of its own, the machine
/// started, and everything it said up to the end of `read-cost`'s report,
/// with when the host saw that end.
fn boot_once(told: &Told, at: &Path, pristine: &Path, round: u32) {
    let here = at.join(format!("boot-{round}"));
    std::fs::create_dir_all(&here).expect("the boot's directory");
    let disk = here.join("booted.qcow2");
    reflinked(pristine, &disk);
    let_go(&disk);
    if told.reference == Reference::Desktop {
        let_go(&output(at, "img"));
    }
    let members = told
        .reference
        .pool()
        .map_or_else(Vec::new, |(pool, disks)| pool_disks(&here, pool, disks));
    // The desktop a virtual machine's, read on its serial console; the
    // gateway and the server installations, whose console is their screen.
    let usual = if told.reference == Reference::Desktop {
        described(&here)
    } else {
        described_with_a_harness_line(&here)
    };
    let hardware = machine::Machine {
        memory: MEMORY,
        processors: std::num::NonZeroU32::new(2).expect("two"),
        disks: beside_its_own(&disk, (&members, atomos_qemu::machine::BLOCK)),
        credentials: std::iter::once(machine::Credential::File(left_out(at)))
            .chain(told.reference.sealed(at))
            .collect(),
        cards: told
            .reference
            .cards()
            .iter()
            .map(|(_, address, slot)| {
                atomos_testkit::qemu::card(address, Some(*slot), user_network())
            })
            .collect(),
        ..usual
    };
    let load = load();
    let began = Instant::now();
    let machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &here),
        &here,
        &hardware,
    );
    let said = plain(&machine.until(
        &[END],
        Timeout::Boot.duration() + Timeout::Scenario.duration(),
    ));
    let seen = began.elapsed();
    drop(machine);
    std::fs::write(told.into.join(format!("boot-{round}.console")), &said).expect("the console");
    assert!(
        said.contains(END),
        "read-cost did not report:\n{}",
        tail(&said)
    );
    let mut report = format!(
        "boot\t{round}\thost-ms-to-report\t{}\nload\t{load}",
        seen.as_millis()
    );
    // The desktop's moment, by the kernel's clock as the journal stamps
    // the compositor's line on the console.
    if let Some((stamp, _)) = said
        .lines()
        .find(|line| line.contains(SERVING))
        .and_then(|line| line.trim_start().strip_prefix('['))
        .and_then(|line| line.split_once(']'))
    {
        report.push_str("boot\tserving-s\t");
        report.push_str(stamp.trim());
        report.push('\n');
    }
    for (_, line) in said.lines().filter_map(|line| line.split_once(MARK)) {
        report.push_str(line);
        report.push('\n');
    }
    std::fs::write(told.into.join(format!("boot-{round}.tsv")), report)
        .expect("the boot's results");
    std::fs::remove_dir_all(&here).expect("the boot's directory removed");
}

#[test]
#[ignore = "a measurement: run it with --ignored when the image's packing is in question, with ATOMOS_SLOT_READS_INTO and ATOMOS_SLOT_READS_SEED set (measurement 0196)"]
fn the_system_read_from_its_slot_costs_what_its_packing_makes_it() {
    let told = Told::read();
    // One boot at a time.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    std::fs::create_dir_all(&told.into).expect("the results' directory");
    let at = workspace();
    if !told.seed.exists() {
        // The seed: the machine's steps, built once, with no block of a
        // measured packing.
        told.reference.built(&at, &told.test());
        reflinked(&at.join("cache"), &told.seed);
        // Its system beside it, which the programs to start are chosen from.
        let system = match told.reference {
            Reference::Desktop => output(&at, "img"),
            _ => output(&at, "root.raw"),
        };
        reflinked(&system, &told.seed.with_extension("system"));
        return;
    }
    let mut pristine = None;
    for round in 1..=told.builds {
        let build = at.join(format!("build-{round}"));
        let disk = build_once(&told, &build, round);
        if let Some(earlier) = pristine.replace((build, disk)) {
            std::fs::remove_dir_all(&earlier.0).expect("an earlier build removed");
        }
    }
    let (build, disk) = pristine.expect("at least one build");
    for round in 1..=told.boots {
        boot_once(&told, &build, &disk, round);
    }
}

/// Verifies: REQ-ARG-17. Technique: partition -- no program told, and two
/// with their arguments after a comma, one an option's word. Oracle:
/// specification (the words the measurement writes; atomos-testd's own
/// tests read the golden by its tree).
#[test]
fn the_measurement_starts_the_daemon_as_held_for_its_tree() {
    let mut starts = Vec::new();
    for programs in ["", "/usr/bin/true /usr/bin/env,--help"] {
        let told = Told {
            reference: Reference::Gateway,
            into: PathBuf::from("/into"),
            seed: PathBuf::from("/seed"),
            programs: programs.to_owned(),
            builds: 1,
            boots: 1,
            reads: 2048,
        };
        let mut operands = vec![
            "read-cost".to_owned(),
            "/usr".to_owned(),
            "2048".to_owned(),
            SEED.to_string(),
            "/dev/console".to_owned(),
        ];
        operands.extend(programs.split_whitespace().map(str::to_owned));
        let own = crate::acceptance::testd_held::testd_words(&told.command());
        assert_eq!(own, operands, "{programs}");
        starts.push(own);
    }
    crate::acceptance::testd_held::held_by_testd("read-cost", &starts);
}
