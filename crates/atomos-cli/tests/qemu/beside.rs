// SPDX-License-Identifier: Apache-2.0

//! A project's machines tested beside each other (M0.146): each booted
//! with the other beside it on the network they share, their tests planned
//! at once where the machine carries both, and a person's Ctrl-C stopping
//! every machine a project's test started. And the office's file server,
//! its gateway beside it keeping the clients of its network apart, reached
//! from there on a service that answers and closes unread (Q-492,
//! M5.295).

use atomos_testkit::qemu::{self, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    atomos_test_command, atomos_test_told, columns, every_report, held_through_a_degraded_link,
    held_when_first_told, reported_alike,
};
use crate::acceptance::building::flagship_in;
use crate::acceptance::projects::{
    NEIGHBOURS, with_a_test_of_its_own, with_its_vault, with_its_vault_one_named_again,
};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::common::administrator::{Acknowledged, acknowledging};
use crate::common::fixtures::{ON_A_POOL, kept_on_a_pool};

/// The prober's card on a project's wire, as the test world's plan draws
/// it -- the first hardware address of the prober's kind
/// (`atomos-cli`'s `testing::plan`) -- which its DHCP client takes its
/// lease with.
const PROBER_ON_THE_WIRE: &str = "52:54:00:a1:00:00";

#[test]
fn ctrl_c_stops_every_machine_a_project_s_test_started() {
    // Ctrl-C stops all (M0.146, REQ-TEST-853): the project's two tests
    // under way at once, each with its machines booted, a person's Ctrl-C
    // -- SIGINT to the command's process group, as a terminal sends it --
    // ends the command and every machine it started, its QEMU and its
    // TPM's emulator, the prober's among them: none is left running,
    // whichever group it was started in. Each is waited for as the kernel
    // says it ends (its pidfd), within a start's while.
    use std::io::{BufRead as _, Write as _};

    use atomos_syscall_process::process::{Pid, Signal, kill_process_group};

    // The router, the project's plane, and the desk and the prober beside
    // it, in either's test, both tests at once.
    let _machines = qemu::declared(crate::both_tests_of_a_router_and_its_neighbour());
    let at = workspace();
    let project = with_its_vault(
        NEIGHBOURS,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("neighbours"),
    );
    let mut atomos = atomos_test_command(
        &project,
        &at,
        &["--yes", "--leave-out", "breaking", "--leave-out", "routes"],
    )
    .stdin(std::process::Stdio::piped())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::piped())
    .spawn()
    .expect("atomos test started");
    // Its vault's passphrase, as a person types it.
    atomos
        .stdin
        .take()
        .expect("its input")
        .write_all(format!("{PASSPHRASE}\n").as_bytes())
        .expect("typed");
    let said = atomos.stderr.take().expect("what it says");
    let (lines, heard) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(said).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    // A test's prober started: its machines booting, and its QEMU running.
    let until = std::time::Instant::now() + Timeout::Scenario.duration();
    let booted = atomos_testkit::said_lines::first_matching(
        &heard,
        |line| line.contains("Start the prober on "),
        until,
    );
    let started = atomos_testkit::processes::descendants(atomos.id());
    let machines = started
        .iter()
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|name| name.starts_with("qemu-system"))
        })
        .count();
    // Ctrl-C, sent whatever was seen, so that nothing of the command
    // outlives the test: what has not ended within a start's while is
    // killed by the wait, its group with it.
    let group = Pid::from_child(atomos.id()).expect("its process ID");
    let sent = kill_process_group(group, Signal::INT);
    let ran_on: Vec<_> = started
        .iter()
        .filter(|process| {
            atomos_testkit::processes::ended_within(**process, Timeout::Start.duration())
                != Ok(true)
        })
        .collect();
    let ended = atomos_testkit::run::ended(&atomos, Timeout::Start);
    let status = atomos.wait().expect("reaped");
    drop(heard);
    reader.join().expect("what it said, read");
    assert!(booted.is_some(), "no machine started");
    assert!(machines > 0, "no QEMU among what it started: {started:?}");
    assert_eq!(sent, Ok(()), "Ctrl-C sent");
    assert!(
        ran_on.is_empty(),
        "{ran_on:?}, of what it started, ran on after Ctrl-C"
    );
    assert!(
        ended.expect("waited for"),
        "atomos test ran on after Ctrl-C"
    );
    assert!(!status.success(), "{status:?}");
}

#[test]
fn atomos_test_boots_a_project_s_machines_beside_each_other() {
    // Each machine of the project built once, and each tested with the other
    // booted beside it, a switch on the network they share: the router serves
    // the desk and the prober, and the desk -- tested with the router beside
    // it -- takes its address from the router, where the prober takes its
    // own, and is found by the prober by its name, which the router's
    // resolver answers. Every claim holds on both, the prober's from the
    // network among them, and every disturbance passes.
    //
    // Among them the degraded link (M3.175): each machine's segment delayed
    // by ITU-T Y.1541 class 0's bounds and then lossy at 3GPP QCI 1's, every
    // claim of both machines and the project's own tests asked while the
    // link is degraded and again once it is clear. The project gains one
    // test of its own, a connection to the router's resolver within 100 ms:
    // it holds on a clear link, and the delay alone takes 150 to 250 ms
    // there and back, so it cannot hold meanwhile and is said so, never
    // failed.
    //
    // The desk is named as long as a machine may be, a DNS label's 63
    // bytes, and the cache lies deeper than a socket's address holds: every
    // socket of the run -- the desk's beside the router among them, in the
    // run's `beside` -- has a path no address holds, which `atomos test`
    // once refused as "path must be shorter than SUN_LEN" (2026-12-17).
    // The router, the project's plane, and the desk and the prober beside
    // it, in either's test, both tests at once where the host carries them.
    let _machines = qemu::declared(crate::both_tests_of_a_router_and_its_neighbour());
    let at = workspace();
    // The router's clock is served over NTS from the instance's CA (Q-263).
    let desk = "desk-whose-name-is-as-long-as-a-label-of-the-dns-may-ever-be-xx";
    assert_eq!(desk.len(), 63);
    let project = with_its_vault_one_named_again(
        NEIGHBOURS,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("neighbours"),
        ("desk", desk),
    );
    with_a_test_of_its_own(
        &project,
        "  - name: resolver-answers-soon\n    on: router\n    latency: tcp/53\n    within: \
         100ms\n    from: lan\n",
    );
    // The router on a pool (decision 0094): its disturbing round resets and
    // reboots it while the prober and the desk hold the leases they took of
    // it, which a router in memory forgets and hands the next client that
    // asks (archreview-r25 R25-2). Two tests of the project's own read
    // Kea's file on the router in every round, and so after its reset and
    // its reboot: each holder's card is still in it -- the prober's card on
    // the wire, the first the plan draws ([`PROBER_ON_THE_WIRE`]), and the
    // desk's, its socket's.
    for (whose, card) in [
        ("prober", PROBER_ON_THE_WIRE),
        ("desk", "52:54:00:00:32:01"),
    ] {
        with_a_test_of_its_own(
            &project,
            &format!(
                "  - name: the-router-keeps-the-{whose}-s-lease\n    on: router\n    file: \
                 /var/lib/kea/kea-leases4-lan.csv\n    contains: \"{card}\"\n"
            ),
        );
    }
    let router = project.join("router.atomos.yaml");
    let shipped = std::fs::read_to_string(&router).expect("the router's file");
    std::fs::write(&router, kept_on_a_pool(&shipped)).expect("the router on a pool");
    acknowledging(&project, "router.atomos.yaml", ON_A_POOL);
    let deep = at.join("a-cache-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    assert!(deep.join("cache").as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    // Every report of the run asked for (decision 0277 §6): one record of
    // both machines.
    let reports = at.join("reports");
    std::fs::create_dir_all(&reports).expect("a directory for the reports");
    let asked = every_report(&reports);
    // A hostile lease on a network that is no way out is the aside test's.
    let mut arguments = vec![
        "--yes",
        "--leave-out",
        "breaking",
        "--leave-out",
        "disk",
        "--leave-out",
        "routes",
    ];
    arguments.extend(asked.iter().map(String::as_str));
    let (said, passed) = atomos_test_told(&project, &deep, &arguments, &[PASSPHRASE]);
    planned_before_the_first_boot(&said, desk);
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    assert_eq!(said.matches("Disturbing passed").count(), 2, "{said}");
    reported_alike(
        &reports,
        &["router", desk],
        ("tests:no-telnet-on-lan", "atomos.project.yaml"),
    );
    // Where the release tier breaks, a daemon restarted for claim after
    // claim -- Kea for each network, the time service for each of its
    // claims -- is never refused by systemd's start limit, which
    // `systemctl` says as a start "attempted too often" (stage 3 at
    // 758cedc9): testd has systemd forget every unit's starts before each
    // break and each mend.
    assert!(!said.contains("attempted too often"), "{said}");
    // The root both trust, made by the first of the two builds into the
    // project's vault and said in its summary; found by the second (M3.5).
    assert_eq!(said.matches("Made by this build").count(), 1, "{said}");
    assert!(
        said.contains("the project's CA root, made now: in"),
        "{said}"
    );
    for (claim, times) in [
        // Asked of each from the network, by the prober across the switch.
        ("ssh:closed/lan", 2),
        ("firewall:answers/lan", 2),
        // The router's DHCP, which served the desk.
        ("networks:served/lan", 1),
        // And its name, which the router answers with that address, asked
        // on the desk of the router alone.
        ("networks:named/lan", 1),
        // The project's own test of the router, asked from the network.
        ("tests:no-telnet-on-lan", 1),
        // The router's resolver under atomos's own unit, as systemd reads
        // it, and nothing of Debian's units, their helper or the System V
        // script on the machine built from Debian's archive (Q-091).
        ("hardening:own_unit/unbound.service", 1),
        // And Debian's control program of it not there: atomos's own
        // client tells it, its reload included (decision 0313).
        ("hardening:not_shipped/unbound_control", 1),
        // The router's leases, each as its holder's, kept on its pool: a
        // claim of the router alone, asked in every round of it; and the
        // prober's and the desk's in Kea's file there.
        ("state:outlived/var/lib/kea", 1),
        ("tests:the-router-keeps-the-prober-s-lease", 1),
        ("tests:the-router-keeps-the-desk-s-lease", 1),
        // The ingress program on `lan` of both (D-20261230-2010-6): the
        // router's, which serves it, and the desk's, whose DHCP client
        // listens on it untagged -- the live program on each dropping an
        // offer and a discovery tagged for a VLAN neither carries, as a
        // host on a VLAN the switch trunked to the port would send them,
        // and letting the offer through untagged; the desk's lease the
        // router's all the same (above). The desk's case taken out of the
        // rule, it keeps no program and tells neither claim.
        ("ingress:attached/lan", 2),
        ("ingress:uncarried/lan", 2),
    ] {
        assert_eq!(
            held_when_first_told(&said, claim),
            times,
            "{claim}:\n{said}"
        );
    }
    // Each machine's segment delayed, then lossy, every claim held
    // meanwhile and again, the router's quick test said apart.
    held_through_a_degraded_link(&said, "a connection made within 100 ms");
    // Each machine reset and rebooted, and every claim of it held again
    // after each ("Disturbing passed" twice, above): of the router, the
    // prober's and the desk's cards still in Kea's file, and
    // `state:outlived/var/lib/kea` -- every lease it held before the reset
    // and the reboot still the same card's after, its address held by no
    // other. So Kea offered neither address to another client, and no
    // client of the prober's was handed one to decline (archreview-r25
    // R25-2).
    let summed = columns(&said);
    for done in ["its reset button pressed", "rebooted"] {
        assert_eq!(summed.matches(done).count(), 2, "{done}:\n{said}");
    }
    // And it held on the clear link, first and after.
    assert!(
        said.contains("\u{2713} tests:resolver-answers-soon ["),
        "{said}"
    );
}

/// That `why`, the end of a plan's "2 at once could need ...", names more
/// than this machine had: memory beyond what was free (`20.0 GiB, and 18.0
/// GiB is free`) or processors beyond those idle (`8 processors, and 7 of
/// the 64 are idle`) -- each as said, rounded to its tenth, never less.
fn more_than_there_is(why: &str) {
    if let Some((need, idle)) = why.split_once(" processors, and ") {
        let need: u64 = need.parse().unwrap_or_else(|_| panic!("{why}"));
        let (idle, _) = idle
            .split_once(" of the ")
            .unwrap_or_else(|| panic!("{why}"));
        let idle: u64 = idle.parse().unwrap_or_else(|_| panic!("{why}"));
        assert!(need > idle, "{why}");
        return;
    }
    let (need, free) = why
        .strip_suffix(" is free")
        .and_then(|why| why.split_once(", and "))
        .unwrap_or_else(|| panic!("neither memory nor processors: {why}"));
    let tenths = |said: &str| {
        let (number, unit) = said.split_once(' ').unwrap_or_else(|| panic!("{why}"));
        let (whole, tenth) = number.split_once('.').unwrap_or((number, "0"));
        let tenths: u128 = format!("{whole}{tenth}")
            .parse()
            .unwrap_or_else(|_| panic!("{why}"));
        let power = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
            .iter()
            .position(|known| *known == unit)
            .unwrap_or_else(|| panic!("{why}"));
        tenths * 1024_u128.pow(u32::try_from(power).expect("a few"))
    };
    assert!(tenths(need) >= tenths(free), "{why}");
}

/// The two machines' tests planned before the first boot (M0.146), the
/// router's -- the longer -- first: beside each other where this machine
/// carries both, as a build machine does; one after the other only where
/// the memory free or the processors idle could not carry two, which
/// the plan says with what two could need, more than there is.
fn planned_before_the_first_boot(said: &str, desk: &str) {
    let planned = said
        .lines()
        .position(|line| line.starts_with("note: The machines' tests run "))
        .unwrap_or_else(|| panic!("the plan, said:\n{said}"));
    let first_boot = said
        .lines()
        .position(|line| line.contains("Start the prober on "))
        .unwrap_or_else(|| panic!("a boot, said:\n{said}"));
    assert!(planned < first_boot, "the plan said after a boot:\n{said}");
    let plan = said
        .lines()
        .nth(planned)
        .and_then(|line| line.strip_prefix("note: The machines' tests run "))
        .unwrap_or_default();
    if let Some(why) = plan.strip_prefix(&format!(
        "all at once, the longest first: router and {desk} -- "
    )) {
        assert!(why.starts_with("they need "), "{plan}");
    } else {
        let why = plan
            .strip_prefix(&format!(
                "one at a time, the longest first: router, then {desk} -- 2 at once could need "
            ))
            .unwrap_or_else(|| panic!("neither at once nor bounded: {plan}"));
        more_than_there_is(why);
    }
}

/// A service of the office's file server that answers on tcp/9123 and
/// closes, never reading what a client sent -- what the file server is,
/// as a daytime service answers the time (RFC 867) -- reached from the
/// office's network: the habit of realuse-r20's developer's program, against
/// which `networks:reached_apart` held once and failed once in two runs.
const ANSWERS_AND_CLOSES: &str = "\nservices:\n  - name: answers\n    package: socat\n    \
     command: [/usr/bin/socat, -U, \"TCP-LISTEN:9123,fork,reuseaddr\", \
     \"OPEN:/usr/lib/os-release,rdonly\"]\n    speaks: [tcp/9123]\n    \
     reachable_from: [private]\n";

/// What [`ANSWERS_AND_CLOSES`] raises on the file server, and why its test
/// builds it anyway.
const ANSWERS_UNTESTED: &[Acknowledged] = &[Acknowledged {
    warning: "application-without-tests",
    because: "a stand-in for a developer's service, whose answer nothing asks; the test asks \
              whether the office's clients reach it",
}];

/// The claim the prober asks of it.
const REACHED_APART: &str = "networks:reached_apart/private/tcp/9123";

/// The office's machines' settings in the test world: each its name and
/// its cards on the test world's slots, one a network, untagged.
const OFFICE_SETTINGS: [(&str, &str); 2] = [
    (
        "gw01",
        "hostname: gw01\nnetworks:\n  - network: private\n    socket: pci-0000:00:0a.0\n    \
         tagged: false\n  - network: admin\n    socket: pci-0000:00:0b.0\n    tagged: false\n  \
         - network: external\n    socket: pci-0000:00:0c.0\n    tagged: false\n",
    ),
    (
        "files",
        "hostname: files\nnetworks:\n  - network: private\n    socket: pci-0000:00:0a.0\n    \
         tagged: false\n",
    ),
];

#[test]
fn the_office_s_file_server_is_reached_apart_on_a_service_that_answers_and_closes_unread() {
    // Verifies: M5.295 (realuse-r20-3). Technique: scenario, asked in two
    // runs of the same project. Oracle: Q-492 -- a client of the office's
    // network, which its gateway keeps apart, reaches what the file server
    // opens there, and the verdict is the path's, not the program's: the
    // line the client sends rides its handshake, and the file server's
    // kernel acknowledges it before the service can take the connection and
    // close it unread, so the claim holds in both runs.
    // The gateway, the project's plane, and the file server and the prober
    // beside it, in either's test, both tests at once; the runs one after
    // the other.
    let _machines = qemu::declared(crate::both_tests_of_a_router_and_its_neighbour());
    let at = workspace();
    let gateway = flagship_in(&at);
    let office = gateway.parent().expect("the project's directory");
    let files = office.join("files.atomos.yaml");
    let written = std::fs::read_to_string(&files).expect("the file server's file");
    std::fs::write(&files, format!("{written}{ANSWERS_AND_CLOSES}"))
        .expect("the file server, with its service");
    acknowledging(office, "files.atomos.yaml", ANSWERS_UNTESTED);
    let mut arguments = vec![
        "--yes".to_owned(),
        "--leave-out".to_owned(),
        "breaking".to_owned(),
        "--leave-out".to_owned(),
        "disturbing".to_owned(),
    ];
    for (machine, settings) in OFFICE_SETTINGS {
        let path = at.join(format!("{machine}.settings.yaml"));
        std::fs::write(&path, settings).expect("the machine's settings");
        arguments.extend(["--settings".to_owned(), path.display().to_string()]);
    }
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    for run in ["first", "second"] {
        let (said, _) = atomos_test_told(&files, &at, &arguments, &[PASSPHRASE]);
        assert_eq!(
            held_when_first_told(&said, REACHED_APART),
            1,
            "the {run} run:\n{said}"
        );
    }
}
