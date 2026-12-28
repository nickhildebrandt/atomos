// SPDX-License-Identifier: Apache-2.0

//! The vm target end to end (Q-070, Q-071, decision 0141): a configuration
//! built, its disk written by the installer as the one raw image every
//! hypervisor imports, in each sector size, and a hypervisor starting the
//! machine from it.

use std::path::Path;

use atomos_config::schema::time::{
    SYNCHRONISED_TARGET, SYNCHRONISED_WAITER_UNIT, SYNCHRONISER_UNIT,
};
use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{self, Machine, bench, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported,
    reported_at, tail,
};
use crate::acceptance::building::{
    build_from, created_on_its_member, enrolled_firmware, its_raw_disk, signing_keys, started_from,
};
use crate::acceptance::vm::{
    ANSWERED_ON_ITS_DISK, CACHE_UUID, VM_CONFIGURATION, broken_again, empty_disk, filesystem,
    in_its_project, smartd_watches_both, the_watchdog_is_kept, written_raw_and_booted,
};

/// What a virtual machine's image with no server to ask claims untrue on
/// a bench: its clock synchronised, where the bench gives it no
/// hypervisor's clock and nothing else can set it. Its waiter, told so by
/// the time service, ends at once, so that `time-sync.target` and the
/// calendar timers behind it hold (decision 0207); and the waiter of the
/// target of the clock synchronised, which waits for no wait to run out,
/// never ends well, so the target is never reached (the brief raiseunsaid).
const UNSET_ON_A_BENCH: [(&str, &str); 2] = [
    (
        "time:synchronised",
        "a bench has no hypervisor's clock, and the image no server to ask",
    ),
    (
        "time:synchronised_target",
        "nothing sets the clock on a bench, so the waiter that reaches the target never ends well",
    ),
];

/// What the waiter of the target of the clock synchronised says once as
/// the time service's socket goes away (`atomos_time::waiting`).
const AWAY: &str = "the time service at /run/atomos-time/de.ts13.atomos.Time is away, and is \
                    waited for";

/// And once as it is back.
const BACK: &str = "the time service at /run/atomos-time/de.ts13.atomos.Time is back";

/// A person's home a mount holds, as its claims name it: the owner, the
/// group and the mode its maker gave it (D-20261226-1659).
const HOME_CLAIMS: [&str; 3] = [
    "storage:owner/home/ada",
    "storage:group/home/ada",
    "storage:mode/home/ada",
];

/// What a virtual machine's image claims on a bench that no breaker can
/// take away there: that it reads its hypervisor's clock where that is KVM,
/// which holds wherever it is not.
const UNBREAKABLE_ON_A_BENCH: [(&str, &str); 1] = [(
    "time:hypervisor_clock",
    "a bench has no hypervisor's clock for its breaker to take away",
)];

/// Verifies: REQ-PERM-276. Technique: state-transition. Oracle: observation.
#[test]
fn a_virtual_machine_boots_from_the_disk_the_installer_wrote() {
    // The vm target end to end (Q-070, Q-071, decision 0141): the
    // configuration is built, the installer writes its disk from the build
    // into one raw file, and a hypervisor with nothing but that file on a
    // virtio disk starts it -- firmware, partition table, ESP, UKI, kernel,
    // systemd -- and the machine answers its own claims, including its
    // console.
    let at = workspace();
    let configuration = the_runner_with_its_mounts(&at);
    let (home, ada) = a_home_made_by_its_maker(&at);
    let cache = filesystem(
        &at,
        "cache.img",
        &["/usr/sbin/mkfs.ext4", "-q", "-U", CACHE_UUID],
    );
    let scratch = at.join("scratch.root");
    std::fs::create_dir_all(scratch.join("builds")).expect("a subvolume's directory");
    let scratch = filesystem(
        &at,
        "scratch.img",
        &[
            "/usr/sbin/mkfs.btrfs",
            "-q",
            "-L",
            "scratch",
            "-r",
            &scratch.display().to_string(),
            "-u",
            "rw:builds",
        ],
    );
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());
    let file = its_raw_disk(&at);

    let (sata, nvme) = (empty_disk(&at, "sata.img"), empty_disk(&at, "nvme.img"));
    let beside = [
        qemu::beside(&cache, Bus::Virtio, 0),
        qemu::beside(&scratch, Bus::Virtio, 1),
        qemu::beside(&sata, Bus::Sata, 2),
        qemu::beside(&nvme, Bus::Nvme, 3),
        qemu::beside(&home, Bus::Virtio, 4),
    ];
    // On a bench, which systemd takes for hardware: what runs on real
    // hardware alone runs, and is asked (V5). A virtual machine's image
    // with no server to ask, there it has no hypervisor's clock: nothing
    // can set its clock, which the bench's honest fact is (UNSET_ON_A_BENCH).
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            identity: bench(&at),
            credentials: qemu::failing(&UNSET_ON_A_BENCH.map(|(claim, _)| claim))
                .into_iter()
                .collect(),
            disks: [vec![booted_from(&started_from(&at))], beside.to_vec()].concat(),
            // Its daemon's line, which its answers come back on.
            ports: vec![qemu::asked(&at)],
            ..described(&at)
        },
    );
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let said = plain(&machine.until(&["Reached target multi-user.target"], Timeout::Boot));

    it_handed_over(&said);
    smartd_watches_both(&said);
    the_watchdog_is_kept(&said);
    assert!(
        said.contains("vda: vda1 vda2"),
        "the kernel did not find the ESP and the pool's partition:\n{}",
        tail(&said)
    );
    // Asked, and answered: not only claims that did not fail -- the home
    // among them, as its maker made it.
    for claim in ANSWERED_ON_ITS_DISK.into_iter().chain(HOME_CLAIMS) {
        assert!(
            reported(&answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&answered)
        );
    }
    // The pool created on the partition the installer marked as its member,
    // at this first start (Q-370), and nothing failed to start: every mount was
    // made, the pool's and both filesystems somebody else made.
    created_on_its_member(&said, "data", &file, "/dev/vda");
    nothing_failed_to_start(&said);
    every_claim_it_makes_about_itself(&answered, &UNSET_ON_A_BENCH, 30);
    // The waiter of the target of the clock synchronised, which waits for
    // ever on a bench, on the same start: through its time service away
    // and back, stopped, started again and stopped by the machine's own
    // power-off -- the target reached by none of it.
    waits_through_its_time_service_away(&mut machine);
    stopped_reaches_nothing(&mut machine);
    killed_at_the_power_off(&mut machine);

    // The home's top given to root while the machine is off: said at the
    // next start, and left as it is found.
    a_home_given_away_is_said_and_left(&at, &beside, (&home, ada));

    // Booted once more, made to break what it claims (Q-230): the
    // filesystems somebody else made, the kiosk on its console.
    broken_again(
        &file,
        machine::Machine {
            memory: machine::mebibytes(2048),
            identity: bench(&at),
            disks: beside.to_vec(),
            ..described(&at)
        },
        &at,
        (&UNSET_ON_A_BENCH, &UNBREAKABLE_ON_A_BENCH),
    );
}

/// Verifies: decision 0207 (amended 2026-12-26), *The target of the clock
/// synchronised*: a socket away ends nothing -- the waiter says once that
/// the time service is away and once that it is back, and starts nothing
/// meanwhile. Technique: fault injection (`time:kept`'s breaker, which
/// stops the time service with its socket, told to the daemon on its line,
/// and its mend). Oracle: observation (the console, where the journal is
/// forwarded at info and louder).
///
/// The waiter of `machine` -- a bench, where it waits for ever -- with its
/// time service's socket and service stopped says [`AWAY`] once, and no
/// start of `atomos-time.service` is said until the mend: the line comes
/// only once the waiter's question was refused again after its directory
/// was watched, so every start its questions could have made precedes it.
/// Once mended, it says [`BACK`] once, and away still once.
fn waits_through_its_time_service_away(machine: &mut Machine) {
    let from = machine.said().len();
    let broke = machine.told("break time:kept", kept_broken, Timeout::Scenario);
    assert!(!broke.contains('\t'), "time:kept was not broken:\n{broke}");
    let _ = machine.waiting_for(AWAY, Timeout::Answer, |said| {
        said.get(from..)
            .is_some_and(|later| plain(later).contains(AWAY))
    });
    let unmended = machine.said();
    let away = plain(unmended.get(from..).unwrap_or_default());
    assert_eq!(
        away.matches(AWAY).count(),
        1,
        "away other than once:\n{away}"
    );
    for started in ["Starting", "Started"] {
        let line = format!("{started} {SYNCHRONISER_UNIT}");
        assert!(
            !away.contains(&line),
            "the time service was started while its socket was stopped:\n{away}"
        );
    }
    let mending = unmended.len();
    let mended = machine.told("mend time:kept", kept_mended, Timeout::Scenario);
    assert!(
        !mended.contains('\t'),
        "time:kept was not mended:\n{mended}"
    );
    let said = machine.waiting_for(BACK, Timeout::Answer, |said| {
        said.get(mending..)
            .is_some_and(|later| plain(later).contains(BACK))
    });
    let through = plain(said.get(from..).unwrap_or_default());
    for (line, what) in [(AWAY, "away"), (BACK, "back")] {
        assert_eq!(
            through.matches(line).count(),
            1,
            "{what} other than once:\n{}",
            tail(&through)
        );
    }
}

/// Verifies: decision 0207 (amended 2026-12-26), *The target of the clock
/// synchronised*: a waiter stopped before the clock is synchronised is
/// killed (`KillSignal=SIGKILL`), which is no success, and reaches
/// nothing. Technique: fault injection (`time:synchronised_target`'s
/// breaker, which stops the waiter and then the target, told to the daemon
/// on its line). Oracle: observation (systemd's lines on the console, and
/// the claim asked again).
///
/// The waiter of `machine`, still waiting, stopped: systemd says its main
/// process killed by `SIGKILL` and the unit failed with the result
/// `signal`, and the claim asked again finds the target inactive -- no
/// "Reached target" for it, which [`killed_at_the_power_off`] reads in the
/// whole start. Then started again by the claim's mend, so that it waits
/// as the machine powers off; the mend's own wait for the target, which no
/// clock on a bench reaches, runs out and is not judged.
fn stopped_reaches_nothing(machine: &mut Machine) {
    let from = machine.said().len();
    let broke = machine.told(
        "break time:synchronised_target",
        target_broken,
        Timeout::Scenario,
    );
    assert!(
        !broke.contains('\t'),
        "the waiter was not stopped:\n{broke}"
    );
    let stopped = killed();
    let _ = machine.waiting_for(&stopped.join(", "), Timeout::Answer, |said| {
        said.get(from..).is_some_and(|later| {
            let later = plain(later);
            stopped.iter().all(|line| later.contains(line.as_str()))
        })
    });
    let asked = machine.told(
        "ask time:synchronised_target",
        target_asked,
        Timeout::Answer,
    );
    let inactive = format!("ActiveState of {SYNCHRONISED_TARGET} is inactive");
    assert!(
        asked.starts_with("TESTD failed time:synchronised_target ") && asked.contains(&inactive),
        "the target is not inactive after its waiter was stopped:\n{asked}"
    );
    let mending = machine.said().len();
    let _ = machine.told(
        "mend time:synchronised_target",
        target_mended,
        Timeout::Scenario,
    );
    let started = format!("Started {SYNCHRONISED_WAITER_UNIT}");
    let _ = machine.waiting_for(&started, Timeout::Answer, |said| {
        said.get(mending..)
            .is_some_and(|later| plain(later).contains(&started))
    });
}

/// Verifies: decision 0207 (amended 2026-12-26), *The target of the clock
/// synchronised*: a machine's shutdown is no success of the waiter and
/// starts no target. Technique: scenario (the power button). Oracle:
/// observation (the console as the machine shuts down, where the journal
/// is forwarded to the end: the machine has no login to read its journal
/// by, before the power-off or after).
///
/// `machine` powered off while its waiter still waits: as it shuts down,
/// systemd says the waiter's main process killed by `SIGKILL` and the unit
/// failed with the result `signal`; and in the whole start -- its boot,
/// the waiter stopped and started again ([`stopped_reaches_nothing`]), and
/// its shutdown -- systemd never says it reached the target of the clock
/// synchronised.
fn killed_at_the_power_off(machine: &mut Machine) {
    let from = machine.said().len();
    let said = machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));
    let down = plain(said.get(from..).unwrap_or_default());
    for line in killed() {
        assert!(
            down.contains(&line),
            "{line:?} not said as the machine shut down:\n{}",
            tail(&down)
        );
    }
    let reached = format!("Reached target {SYNCHRONISED_TARGET}");
    let whole = plain(&said);
    assert!(
        !whole.contains(&reached),
        "the target of the clock synchronised was reached on a bench:\n{}",
        whole
            .lines()
            .filter(|line| line.contains(SYNCHRONISED_TARGET))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// What systemd says of the waiter of the target of the clock synchronised
/// killed at a stop: its main process by `SIGKILL`, and the unit failed
/// with the result `signal` -- no success, which alone starts the target.
fn killed() -> [String; 2] {
    [
        format!("{SYNCHRONISED_WAITER_UNIT}: Main process exited, code=killed, status=9/KILL"),
        format!("{SYNCHRONISED_WAITER_UNIT}: Failed with result 'signal'"),
    ]
}

/// The daemon's line in `said` that begins with `beginning` -- its whole
/// line, `beginning` with the outcome a break plants after a space
/// (M3.226), or with why after a tab -- once it has ended.
fn daemon_s_line<'a>(said: &'a str, beginning: &str) -> Option<&'a str> {
    said.split_inclusive('\n').find(|line| {
        line.ends_with('\n')
            && (line.trim_end() == beginning
                || line
                    .strip_prefix(beginning)
                    .is_some_and(|why| why.starts_with(['\t', ' '])))
    })
}

/// The daemon's word that it broke `time:kept`, in `said`.
fn kept_broken(said: &str) -> Option<&str> {
    daemon_s_line(said, "TESTD broke time:kept")
}

/// The daemon's word that it mended `time:kept`, in `said`.
fn kept_mended(said: &str) -> Option<&str> {
    daemon_s_line(said, "TESTD mended time:kept")
}

/// The daemon's word that it broke `time:synchronised_target`, in `said`.
fn target_broken(said: &str) -> Option<&str> {
    daemon_s_line(said, "TESTD broke time:synchronised_target")
}

/// The daemon's word that it mended `time:synchronised_target`, in `said`.
fn target_mended(said: &str) -> Option<&str> {
    daemon_s_line(said, "TESTD mended time:synchronised_target")
}

/// The daemon's answer to `time:synchronised_target` asked once, in
/// `said`: its first line that names the claim and is no word of a break
/// or a mend.
fn target_asked(said: &str) -> Option<&str> {
    said.split_inclusive('\n').find(|line| {
        let mut words = line.split_whitespace();
        line.ends_with('\n')
            && words.next() == Some("TESTD")
            && !matches!(words.next(), Some("broke" | "mended"))
            && words.next() == Some("time:synchronised_target")
    })
}

/// The runner as it ships, and three filesystems somebody else made for
/// it, mounted by what they are (Q-114): one by its UUID, a subvolume of a
/// btrfs one by its label, and a person's home by its label. And a kiosk
/// on its console, in text, with no display server (Q-113). Its file, in
/// its project in `at`.
fn the_runner_with_its_mounts(at: &Path) -> std::path::PathBuf {
    let configuration = at.join("runner.atomos.yaml");
    in_its_project(at, VM_CONFIGURATION);
    std::fs::write(
        &configuration,
        format!(
            "{}\nmounts:\n  - path: /srv/cache\n    uuid: {CACHE_UUID}\n  \
             - path: /var/lib/builds\n    label: scratch\n    subvolume: builds\n  \
             - path: /home/ada\n    label: home\n\
             packages: [procps]\nusers:\n  - name: kiosk\n    service: true\n  - name: ada\n    \
             shell: /bin/bash\n    service: false\nkiosk:\n  \
             user: kiosk\n  command: [/usr/bin/top, -b, -d, '5']\n  display: text\n",
            std::fs::read_to_string(VM_CONFIGURATION).expect("the example")
        ),
    )
    .expect("a writable configuration");
    configuration
}

/// A person's home in `at`, made as the storage module's page says its maker
/// makes it, once and while it is empty: an ext4 labelled `home` whose top
/// `mke2fs` gives to the person, by the id their name leads to (Q-125) --
/// the one person in their range -- and closed. The mode is given by its
/// inode here, where the test has no root to mount it with and `chmod` it.
/// The file, and the person's id.
fn a_home_made_by_its_maker(at: &Path) -> (std::path::PathBuf, u32) {
    let ada = atomos_config::accounts::derived("ada", atomos_config::accounts::PEOPLE);
    let home = filesystem(
        at,
        "home.img",
        &[
            "/usr/sbin/mkfs.ext4",
            "-q",
            "-L",
            "home",
            "-E",
            &format!("root_owner={ada}:{ada}"),
        ],
    );
    assert_eq!(
        top_of(&home),
        (ada, ada, 0o755),
        "mke2fs gave the top to the person"
    );
    top_given(&home, (ada, ada, 0o700));
    (home, ada)
}

/// The machine in `at`, its disks `beside`, started again with its home --
/// the ext4 in `home`, made for the person of id `ada` -- given to root and
/// opened while it was off, as a filesystem made again by hand would be:
/// each claim of the home fails, saying the path, what it found and what
/// was wanted, every other claim holds, and the top is still root's after
/// the start -- nothing gives it back (D-20261223-0423-2, D-20261226-1659).
/// Then put back as its maker made it, for its breakers.
fn a_home_given_away_is_said_and_left(
    at: &Path,
    beside: &[machine::Disk],
    (home, ada): (&Path, u32),
) {
    top_given(home, (0, 0, 0o755));
    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), at),
        at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            identity: bench(at),
            credentials: qemu::failing(
                &UNSET_ON_A_BENCH
                    .map(|(claim, _)| claim)
                    .into_iter()
                    .chain(HOME_CLAIMS)
                    .collect::<Vec<_>>(),
            )
            .into_iter()
            .collect(),
            disks: [vec![booted_from(&started_from(at))], beside.to_vec()].concat(),
            // Its daemon's line, which its answers come back on.
            ports: vec![qemu::asked(at)],
            ..described(at)
        },
    );
    let said = reported_at(&machine, 0, Timeout::Boot);
    let reported = reported(&said);
    for (claim, why) in HOME_CLAIMS.into_iter().zip([
        "/home/ada is owned by \"root\", not \"ada\"",
        "/home/ada is in group \"root\", not \"ada\"",
        "/home/ada is 755, not 700",
    ]) {
        assert!(
            reported.iter().any(|line| line
                .strip_prefix(&format!("TESTD failed {claim} "))
                .is_some_and(|rest| rest.contains(&format!("\t{why}")))),
            "{claim} did not say {why:?}:\n{}",
            tail(&said)
        );
    }
    let departed = HOME_CLAIMS.map(|claim| (claim, "its home's top given to root by the test"));
    every_claim_it_makes_about_itself(
        &said,
        &[UNSET_ON_A_BENCH.as_slice(), &departed].concat(),
        30,
    );
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        top_of(home),
        (0, 0, 0o755),
        "the home's top was given back after a start"
    );
    top_given(home, (ada, ada, 0o700));
}

/// What `debugfs` answers to `request` of the ext4 in `file`, writing to it
/// where `writes` -- the test has no root to mount it with. The tool says a
/// request it refused and still ends 0, so each change is read back.
fn debugfs(file: &Path, request: &str, writes: bool) -> String {
    let mut command = atomos_testkit::run::command("/usr/sbin/debugfs");
    if writes {
        command.arg("-w");
    }
    let ran = command
        .args(["-R", request])
        .arg(file)
        .output()
        .expect("debugfs runs");
    assert!(
        ran.status.success(),
        "debugfs {request}: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// The top of the ext4 in `file`, as its inode says it: its owner's id,
/// its group's and its permission bits.
fn top_of(file: &Path) -> (u32, u32, u32) {
    let stat = debugfs(file, "stat <2>", false);
    let words: Vec<&str> = stat.split_whitespace().collect();
    let after = |label: &str| {
        words
            .iter()
            .position(|word| *word == label)
            .and_then(|at| words.get(at + 1))
            .unwrap_or_else(|| panic!("debugfs said no {label}:\n{stat}"))
    };
    let number = |label: &str, radix: u32| {
        u32::from_str_radix(after(label), radix)
            .unwrap_or_else(|why| panic!("debugfs's {label}: {why}\n{stat}"))
    };
    (
        number("User:", 10),
        number("Group:", 10),
        number("Mode:", 8),
    )
}

/// The top of the ext4 in `file` given to `uid` and `gid` with the
/// permission bits `mode`, by its inode, and read back.
fn top_given(file: &Path, (uid, gid, mode): (u32, u32, u32)) {
    for request in [
        format!("set_inode_field <2> uid {uid}"),
        format!("set_inode_field <2> gid {gid}"),
        format!("set_inode_field <2> mode 0{:o}", 0o040_000 | mode),
    ] {
        debugfs(file, &request, true);
    }
    assert_eq!(top_of(file), (uid, gid, mode), "the home's top as given");
}

#[test]
fn a_virtual_machine_s_raw_disk_the_installer_wrote_boots() {
    // Decision 0141 as amended (Q-427), M8.28, M11.12: the one image every
    // hypervisor takes, written by `atomos installer write` from the build
    // as a sparse raw disk, in the 512-byte sectors a hypervisor presents a
    // disk in unless told otherwise, with the descriptor VMware reads it
    // through beside it; read through that descriptor by QEMU, and a machine
    // started from it.
    written_raw_and_booted(&workspace(), atomos_image::sector::Size::Bytes512);
}

#[test]
fn a_virtual_machine_s_raw_disk_of_4096_byte_sectors_boots() {
    // Decisions 0133 and 0141: the same, laid out in 4096-byte sectors
    // (`--sector-size 4096`) for a hypervisor told to present the disk in
    // them, and presented so.
    written_raw_and_booted(&workspace(), atomos_image::sector::Size::Bytes4096);
}
