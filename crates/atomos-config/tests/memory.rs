// SPDX-License-Identifier: Apache-2.0

//! What a machine's logins may hold of its memory (Q-229; measurements 0052
//! and 0193): the shares a configuration leads to, and what has to hold of
//! them on a machine of any size, as systemd and the kernel round them.

mod common;

use atomos_config::expectations::{
    Breaker, Check, Expectation, HUGE_PAGES_ASKED, HUGE_PAGES_IN_FORCE, HUGE_PAGES_SETTING, Level,
    MEMORY_COMMAND_LINE, Origin, derive,
};
use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
use atomos_config::memory::{Described, Shares, listed, protected, survivors, weight_of};
use atomos_config::seat::SeatSession;
use proptest::prelude::*;

use common::claims::{claim, claims};
use common::projects::{alone, on};
use common::weighed::{Unit, decided};

/// The person of a desktop session, and the session.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                       users: [ada]\n";

/// A kiosk's account, and the kiosk showing a page in Chromium -- its
/// account written after the page, so that the block's place and the
/// account's are two.
const KIOSK_PAGE: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  url: \
                          https://intranet.example.com/lobby\n  user: kiosk\n";

/// A kiosk's account, and the kiosk showing one program in the compositor.
const KIOSK_PROGRAM: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                             command: [/usr/bin/foot]\n  display: graphical\n";

/// A kiosk's account, and the kiosk showing one program on the console, in
/// text.
const KIOSK_TEXT: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                          command: [/usr/bin/top]\n  display: text\n";

/// Every seat session a configuration can have, by what it is, the block's
/// place, the account the session runs its programs as and where the block
/// names it -- a line and a column each: the profiles of the one fact the
/// shares follow from.
const SEAT_SESSIONS: [(&str, &str, Place, &str, Place); 4] = [
    ("a desktop session", DESKTOP, (6, 3), "ada", (6, 11)),
    ("a kiosk's page", KIOSK_PAGE, (5, 3), "kiosk", (6, 9)),
    (
        "a kiosk's program on its screen",
        KIOSK_PROGRAM,
        (5, 3),
        "kiosk",
        (5, 9),
    ),
    (
        "a kiosk's program on its console",
        KIOSK_TEXT,
        (5, 3),
        "kiosk",
        (5, 9),
    ),
];

/// A place in a configuration's file: its line and its column.
type Place = (u64, u64);

/// Both sets of shares, by what they are for.
const BOTH: [(&str, Shares); Shares::ALL.len()] = [
    ("without a seat session", Shares::WITHOUT_SEAT_SESSION),
    ("with a seat session", Shares::WITH_SEAT_SESSION),
];

/// A page, which systemd rounds a share of the memory down to and the
/// kernel sizes a tmpfs in.
const PAGE: u64 = 4096;

/// `share` percent of `total` bytes as systemd writes it into a control
/// group's file: rounded down to a page (`physical_memory_scale`).
fn as_systemd_writes(total: u64, share: u8) -> u64 {
    total * u64::from(share) / 100 / PAGE * PAGE
}

#[test]
fn a_seat_session_decides_the_shares_and_nothing_else_does() {
    // Q-465: the shares follow from what the configuration holds -- one
    // fact, a session at its seat, whichever block says it -- and from no
    // label of what the machine is (partition: every kind of seat session,
    // and none).
    for (what, source, (line, column), account, _) in SEAT_SESSIONS {
        let config = alone(source)
            .unwrap_or_else(|error| panic!("{what} is accepted:\n{}", atomos_error::said(&error)));
        assert_eq!(Shares::of(&config), Shares::WITH_SEAT_SESSION, "{what}");
        let seat = SeatSession::of(&config).unwrap_or_else(|| panic!("{what}: no seat session"));
        assert_eq!(seat.line(), line, "{what}");
        // What follows from it is said from the block's place, as every
        // derived claim is ([`Origin::placed`]).
        let origin = seat.origin();
        assert_eq!(
            (
                origin.field(),
                origin.line(),
                origin.place().map(|at| at.column),
                origin.in_project()
            ),
            (seat.block(), Some(line), Some(column), false),
            "{what}"
        );
        let accounts: Vec<&str> = seat
            .accounts()
            .iter()
            .map(|account| account.value.as_str())
            .collect();
        assert_eq!(accounts, [account], "{what}");
    }
    for without in [
        "",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n",
        "users:\n  - name: kiosk\n    service: true\n",
    ] {
        let config = alone(without).expect("it parses");
        assert!(SeatSession::of(&config).is_none(), "{without:?}");
        assert_eq!(
            Shares::of(&config),
            Shares::WITHOUT_SEAT_SESSION,
            "{without:?}"
        );
    }
}

/// A machine with a desktop session that also provides a service gets the
/// desktop session's shares, with the services' floor and guarantee they
/// carry (D-20261223-0828: the rules of both, never a choice between them).
#[test]
fn a_desktop_session_beside_a_service_keeps_the_desktop_session_s_shares() {
    let both = alone(&format!(
        "{DESKTOP}services:\n  - name: echo\n    package: socat\n    command: [/usr/bin/socat, \"TCP-LISTEN:8080\", \"EXEC:/usr/bin/cat\"]\n"
    ))
    .expect("a desktop session beside a service parses");
    let shares = Shares::of(&both);
    assert_eq!(shares, Shares::WITH_SEAT_SESSION);
    // The services' side of it, measurement 0193: a quarter left to the
    // kernel and the services, of which they are guaranteed what they run
    // in; the logins three fifths, and three twentieths more in swap.
    assert_eq!((shares.floor(), shares.services_guaranteed), (25, 8));
    assert_eq!((shares.logins, shares.logins_swapped), (60, 15));
}

#[test]
fn without_a_seat_session_the_logins_hold_what_measurement_0052_found_safe() {
    // A quarter together and a fifth each, none in swap, and nothing kept
    // for anybody: the services' three quarters are theirs by the bound.
    let shares = Shares::WITHOUT_SEAT_SESSION;
    assert_eq!(
        (
            shares.directory,
            shares.login,
            shares.account,
            shares.logins
        ),
        (10, 20, 25, 25)
    );
    assert_eq!(shares.logins_swapped, 0);
    assert_eq!(
        (shares.logins_protected, shares.services_guaranteed),
        (0, 0)
    );
    assert_eq!(shares.floor(), 75);
}

#[test]
fn with_a_seat_session_the_logins_hold_all_but_the_services_floor() {
    // Measurement 0193: three fifths in memory, three twentieths more in
    // swap, a quarter for the kernel and the services -- of which they are
    // guaranteed what they run in -- and each login a fifth as before.
    let shares = Shares::WITH_SEAT_SESSION;
    assert_eq!(
        (
            shares.directory,
            shares.login,
            shares.account,
            shares.logins
        ),
        (10, 20, 25, 60)
    );
    assert_eq!(shares.logins_swapped, 15);
    assert_eq!(
        (shares.logins_protected, shares.services_guaranteed),
        (30, 8)
    );
    assert_eq!(shares.floor(), 25);
}

#[test]
fn every_share_is_one_a_bound_can_be_and_all_there_are_are_named() {
    assert_eq!(BOTH.map(|(_, shares)| shares), Shares::ALL);
    for (what, shares) in BOTH {
        for share in [
            shares.directory,
            shares.login,
            shares.account,
            shares.logins,
        ] {
            assert!((1..=100).contains(&share), "{what}: {share}");
        }
        // A login below its account, so that the kernel kills among the
        // login's processes and not its account's manager (measurement
        // 0052); an account no more than every login together.
        assert!(shares.login < shares.account, "{what}");
        assert!(shares.account <= shares.logins, "{what}");
        // What the logins hold in memory and in swap is no more than the
        // memory, so that the floor is one; and what is kept of it no more
        // than they may hold.
        assert!(
            u16::from(shares.logins) + u16::from(shares.logins_swapped) <= 100,
            "{what}"
        );
        assert!(shares.logins_protected <= shares.logins, "{what}");
        assert!(shares.services_guaranteed < shares.floor(), "{what}");
    }
}

#[test]
fn the_shares_print_each_by_its_name_as_a_build_s_step_carries_them() {
    assert_eq!(
        Shares::WITH_SEAT_SESSION.to_string(),
        "directory 10%, login 20%, account 25%, logins 60%, swapped 15%, protected 30%, \
         guaranteed 8%"
    );
    assert_eq!(
        Shares::WITHOUT_SEAT_SESSION.to_string(),
        "directory 10%, login 20%, account 25%, logins 25%, swapped 0%, protected 0%, \
         guaranteed 0%"
    );
    // And read back from it, each set as itself, and text none prints as
    // as none.
    for shares in Shares::ALL {
        assert_eq!(Shares::said(&shares.to_string()), Some(shares));
    }
    assert_eq!(Shares::said("directory 10%"), None);
}

/// The check a claim runs, as one string.
fn script(claims: &[atomos_config::expectations::Expectation], id: &str) -> String {
    format!("{:?}", claim(claims, id).check)
}

#[test]
fn a_seat_session_s_machine_is_asked_its_shares_and_what_is_kept_said_from_the_session() {
    // One memory model for every seat session (partition: each kind), each
    // claim the same but for the block it is said to follow from.
    for (what, source, (line, column), _, _) in SEAT_SESSIONS {
        let asked = claims(source);
        // Three fifths, three twentieths of it in swap, three tenths kept,
        // the services 8 %: each a share of MemTotal or the percent below,
        // and what is kept only where the kernel lays it on every unit in
        // the slice.
        for (id, share) in [
            (
                "memory:logins/bounded",
                "-ge 59 ] && [ \\\"$share\\\" -le 60 ]",
            ),
            (
                "memory:logins/swap",
                "-ge 14 ] && [ \\\"$share\\\" -le 15 ]",
            ),
            (
                "memory:logins/protected",
                "-ge 29 ] && [ \\\"$share\\\" -le 30 ]",
            ),
            (
                "memory:services/guaranteed",
                "-ge 7 ] && [ \\\"$share\\\" -le 8 ]",
            ),
            (
                "memory:logins/each",
                "-ge 19 ] && [ \\\"$share\\\" -le 20 ]",
            ),
            (
                "memory:logins/account",
                "-ge 24 ] && [ \\\"$share\\\" -le 25 ]",
            ),
        ] {
            let check = script(&asked, id);
            assert!(check.contains(share), "{what}, {id}: {check}");
        }
        for id in ["memory:logins/protected", "memory:services/guaranteed"] {
            assert!(
                script(&asked, id).contains("memory_recursiveprot"),
                "{what}, {id}"
            );
        }
        // Followed from the seat session's block, and said so; a login's
        // own bound is every machine's.
        let block = SeatSession::of(&alone(source).expect("accepted"))
            .expect("a seat session")
            .block();
        for id in [
            "memory:logins/bounded",
            "memory:logins/swap",
            "memory:logins/protected",
            "memory:services/guaranteed",
            "memory:services/survivors",
        ] {
            let origin = &claim(&asked, id).origin;
            assert_eq!(
                (
                    origin.field(),
                    origin.line(),
                    origin.place().map(|at| at.column)
                ),
                (block, Some(line), Some(column)),
                "{what}, {id}"
            );
        }
        for id in ["memory:logins/each", "memory:logins/account"] {
            assert_eq!(claim(&asked, id).origin.line(), None, "{what}, {id}");
        }
        // Each mended to what the machine was built with.
        for (id, mends) in [
            ("memory:logins/bounded", "user.slice MemoryMax=60%"),
            ("memory:logins/swap", "user.slice MemorySwapMax=15%"),
            ("memory:logins/protected", "user.slice MemoryLow=30%"),
            ("memory:services/guaranteed", "system.slice MemoryMin=8%"),
            (
                "memory:logins/account",
                "user-$(id -u nobody).slice MemoryMax=25%",
            ),
            (
                "memory:services/survivors",
                "systemd-logind.service MemoryMin=4M",
            ),
        ] {
            let breaker = format!("{:?}", claim(&asked, id).breaker);
            assert!(breaker.contains(mends), "{what}, {id}: {breaker}");
        }
    }
}

#[test]
fn the_seat_session_s_account_is_asked_what_every_login_together_holds() {
    // The desktop session's person and the kiosk's account alike (partition:
    // each kind of seat session), each said from where its block names it.
    for (what, source, _, account, (line, column)) in SEAT_SESSIONS {
        let asked = claims(source);
        let config = alone(source).expect("accepted");
        let field = SeatSession::of(&config)
            .expect("a seat session")
            .accounts_field();
        let uid = atomos_config::accounts::id_of(&config.users, account).expect("its id");
        let id = format!("memory:seat/{account}");
        let held = claim(&asked, &id);
        // Said from the account's place in the block, not the block's own:
        // in the kiosk's page, on a line of its own after the page's.
        assert_eq!(
            (
                held.origin.field(),
                held.origin.line(),
                held.origin.place().map(|at| at.column)
            ),
            (field, Some(line), Some(column)),
            "{what}"
        );
        // The account's slice, by the id the plan gives it: three fifths,
        // three twentieths in swap, three tenths kept, laid on every unit
        // in it.
        let check = script(&asked, &id);
        for said in [
            format!("systemctl show --value -p MemoryMax user-{uid}.slice"),
            "-ge 59 ] && [ \\\"$share\\\" -le 60 ]".to_owned(),
            "-ge 14 ] && [ \\\"$share\\\" -le 15 ]".to_owned(),
            "-ge 29 ] && [ \\\"$share\\\" -le 30 ]".to_owned(),
            "memory_recursiveprot".to_owned(),
        ] {
            assert!(check.contains(&said), "{what}, {said}: {check}");
        }
        // Broken to what any other account holds, mended to what every
        // login together does.
        let breaker = format!("{:?}", held.breaker);
        for said in [
            format!("user-{uid}.slice MemoryMax=25%"),
            format!("user-{uid}.slice MemoryMax=60%"),
        ] {
            assert!(breaker.contains(&said), "{what}, {said}: {breaker}");
        }
        // And no other account is.
        let seat: Vec<&str> = asked
            .iter()
            .filter_map(|claim| claim.id.strip_prefix("memory:seat/"))
            .collect();
        assert_eq!(seat, [account], "{what}");
    }
}

/// The machine's memory in bytes, as the kernel says it.
fn memory_total() -> u64 {
    atomos_syscall_process::meminfo::read(
        &std::fs::read("/proc/meminfo").expect("the kernel's account"),
    )
    .expect("the kernel's own lines")
    .total()
    .expect("MemTotal")
}

/// What the person's claim answers on a machine whose systemd says the
/// slice holds `said` -- `MemoryMax`, `MemorySwapMax`, `MemoryLow` as
/// shares of this machine's memory, as systemd writes them, to the page --
/// whose control groups are mounted `recursive` or not, and whose kernel
/// has the slice, with `kernel`'s values, only while they are signed in.
/// Run as `atomos-testd` runs it, `sh` with `systemctl` a stand-in and the
/// two kernel paths in a directory of the test's own.
fn person_s_claim_holds(said: [u8; 3], recursive: bool, kernel: Option<[u8; 3]>) -> bool {
    let asked = claims(DESKTOP);
    let config = alone(DESKTOP).expect("a desktop session parses");
    let uid = atomos_config::accounts::id_of(&config.users, "ada").expect("ada's id");
    let atomos_config::expectations::Check::CommandSucceeds { argv } =
        &claim(&asked, "memory:seat/ada").check
    else {
        panic!("the person's claim is a command");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-person-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let total = memory_total();
    let bytes = |share: u8| (as_systemd_writes(total, share)).to_string();
    let names = ["MemoryMax", "MemorySwapMax", "MemoryLow"];
    std::fs::create_dir_all(at.join("said")).expect("made");
    for (name, share) in names.iter().zip(said) {
        std::fs::write(at.join("said").join(name), bytes(share)).expect("written");
    }
    atomos_testkit::executable::write(
        at.join("systemctl"),
        format!(
            "#!/bin/sh\n[ \"$1 $2 $3 $5\" = \"show --value -p user-{uid}.slice\" ] || exit 9\ncat \"{}/said/$4\"\n",
            at.display()
        ),
        0o755,
    );
    std::fs::write(
        at.join("mountinfo"),
        if recursive {
            "35 24 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n"
        } else {
            "35 24 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate\n"
        },
    )
    .expect("written");
    if let Some(values) = kernel {
        let slice = at.join(format!("cgroup/user.slice/user-{uid}.slice"));
        std::fs::create_dir_all(&slice).expect("made");
        for (file, share) in ["memory.max", "memory.swap.max", "memory.low"]
            .iter()
            .zip(values)
        {
            std::fs::write(slice.join(file), format!("{}\n", bytes(share))).expect("written");
        }
    }
    let script = argv[2]
        .replace("/sys/fs/cgroup", &at.join("cgroup").display().to_string())
        .replace("/proc/self", &at.display().to_string());
    atomos_testkit::run::command(&argv[0])
        .args([&argv[1], &script])
        .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
        .status()
        .expect("sh runs")
        .success()
}

#[test]
fn the_person_s_claim_holds_whether_or_not_they_are_signed_in() {
    // QA, 2026-12-22: a machine with a desktop session nobody has signed in to
    // yet has no control group for the person's slice; what it is to hold is
    // systemd's, read from its drop-ins either way.
    let hers = [60, 15, 30];
    assert!(person_s_claim_holds(hers, true, None), "nobody signed in");
    assert!(person_s_claim_holds(hers, true, Some(hers)), "signed in");
    // Broken as its breaker breaks it -- an account's quarter -- signed in
    // or not; the kernel holding other than systemd says; and what is kept
    // not reaching the units in the slice.
    assert!(
        !person_s_claim_holds([25, 15, 30], true, None),
        "a quarter, nobody signed in"
    );
    assert!(
        !person_s_claim_holds([25, 15, 30], true, Some([25, 15, 30])),
        "a quarter"
    );
    assert!(
        !person_s_claim_holds(hers, true, Some([25, 15, 30])),
        "the kernel's another"
    );
    assert!(
        !person_s_claim_holds(hers, true, Some([60, 15, 0])),
        "nothing kept by the kernel"
    );
    assert!(!person_s_claim_holds([60, 0, 30], true, None), "no swap");
    assert!(!person_s_claim_holds(hers, false, None), "not recursive");
}

#[test]
fn every_service_that_must_survive_is_asked_what_is_kept_for_it_by_the_kernel() {
    let asked = claims(DESKTOP);
    let check = script(&asked, "memory:services/survivors");
    // Each unit running, by the bytes the kernel keeps for it.
    for survivor in survivors(Subsystem::NetworkManager) {
        let asked_for = format!("'{}'", survivor.unit);
        assert!(check.contains(&asked_for), "{asked_for}: {check}");
        let bytes = format!("= {} ]", u64::from(survivor.mebibytes) << 20);
        assert!(check.contains(&bytes), "{bytes}: {check}");
    }
    assert_eq!(
        claim(&asked, "memory:services/survivors").origin.line(),
        Some(6)
    );
}

#[test]
fn what_is_kept_for_each_survivor_is_a_measured_working_set_with_room_to_spare() {
    // Measurement 0193, run 5: what each held at most, `memory.peak` in MiB,
    // rounded up to a power of two with at least a quarter to spare.
    // The time service's two processes are not measured yet: each is held
    // to what chrony, which did both, held (4.0 MiB), until a run measures
    // them. The atomos Network Manager, the network under the preview
    // (decision 0338), measured in the preview router's QEMU run on
    // 2026-12-24 by the same rule: its unit's `memory.peak`, 3,272,704
    // bytes.
    for (subsystem, network) in [
        (Subsystem::NetworkManager, 11.1),
        (Subsystem::AtomosNetworkManager, 3.1),
    ] {
        let peaks = [2.6, 11.2, network, 4.0, 4.0];
        let kept = survivors(subsystem);
        assert_eq!(peaks.len(), kept.len());
        for (survivor, peak) in kept.iter().zip(peaks) {
            let kept = f64::from(survivor.mebibytes);
            assert!(survivor.mebibytes.is_power_of_two(), "{survivor:?}");
            assert!(
                kept >= peak * 1.25,
                "{survivor:?} keeps less than {peak} MiB and a quarter"
            );
            assert!(
                kept / 2.0 < peak * 1.25,
                "{survivor:?} keeps twice what it needs"
            );
        }
        // Together, a part of the services' guarantee on the smallest
        // machine a desktop runs on, 2 GiB.
        let together: u32 = kept.iter().map(|survivor| survivor.mebibytes).sum();
        assert!(
            u64::from(together) * 100
                < 2048 * u64::from(Shares::WITH_SEAT_SESSION.services_guaranteed),
            "{together} MiB"
        );
    }
}

#[test]
fn the_network_that_must_survive_is_the_service_that_owns_the_links() {
    // Requirement: the review's finding 1 on decision 0338 -- a preview
    // image keeps the atomos Network Manager, which owns its links, and
    // asks the kernel what is kept for it, never for NetworkManager, which
    // it does not carry. Technique: partition by the subsystem, one
    // machine with a desktop session. Oracle: measurement 0193's
    // survivors, the network by the decision's one function.
    let mut config = alone(DESKTOP).expect("a desktop session parses");
    for (subsystem, unit) in [
        (Subsystem::NetworkManager, "NetworkManager.service"),
        (Subsystem::AtomosNetworkManager, NETWORK_MANAGER_UNIT),
    ] {
        config.subsystem = subsystem;
        let networks: Vec<&str> = survivors(subsystem)
            .iter()
            .filter(|survivor| survivor.what == "The network")
            .map(|survivor| survivor.unit)
            .collect();
        assert_eq!(networks, [unit]);
        let check = script(
            &atomos_config::expectations::derive(&config),
            "memory:services/survivors",
        );
        assert!(check.contains(&format!("'{unit}'")), "{unit}: {check}");
    }
}

#[test]
fn without_a_seat_session_nothing_is_kept_and_nothing_swapped() {
    let asked = claims("");
    let ids: Vec<&str> = asked.iter().map(|claim| claim.id.as_str()).collect();
    assert!(
        !ids.iter().any(|id| id.starts_with("memory:seat/")),
        "{ids:?}"
    );
    assert!(
        script(&asked, "memory:logins/account").contains("-ge 24 ] && [ \\\"$share\\\" -le 25 ]")
    );
    for absent in [
        "memory:logins/protected",
        "memory:services/guaranteed",
        "memory:services/survivors",
    ] {
        assert!(!ids.contains(&absent), "{absent} in {ids:?}");
    }
    assert!(
        script(&asked, "memory:logins/bounded").contains("-ge 24 ] && [ \\\"$share\\\" -le 25 ]")
    );
    assert!(script(&asked, "memory:logins/swap").contains("memory.swap.max)\\\" = 0 ]"));
    let breaker = format!("{:?}", claim(&asked, "memory:logins/swap").breaker);
    assert!(breaker.contains("MemorySwapMax=0\""), "{breaker}");
    assert_eq!(claim(&asked, "memory:logins/bounded").origin.line(), None);
}

/// Verifies: REQ-MODULE-257, decision 0443 (5). Technique: partition -- a machine of no
/// declaration, a desktop session, a kiosk, and every machine the
/// acceptance tests boot: routers, servers, a cluster's members. Oracle:
/// specification, the kernel's `Documentation/admin-guide/mm/transhuge.rst`:
/// `enabled` lists the three modes and brackets the one in force.
#[test]
fn every_image_claims_its_kernel_backs_only_advised_memory_with_huge_pages() {
    let setting = "/sys/kernel/mm/transparent_hugepage/enabled";
    let expected = Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo always > {setting}"),
            mends: format!("echo madvise > {setting}"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id: "memory:huge_pages_asked".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("memory"),
        check: Check::FileContains {
            path: setting.to_owned(),
            needle: "[madvise]".to_owned(),
        },
    };
    let mut machines = vec![
        ("no declaration".to_owned(), claims("")),
        ("a desktop session".to_owned(), claims(DESKTOP)),
        ("a kiosk's page".to_owned(), claims(KIOSK_PAGE)),
    ];
    machines.extend(
        common::configurations()
            .into_iter()
            .map(|(path, config)| (path, derive(&config))),
    );
    assert!(
        common::configurations()
            .iter()
            .any(|(_, config)| config.cluster.is_some()),
        "no member of a cluster among the acceptance tests' machines"
    );
    for (machine, claims) in machines {
        assert_eq!(
            claim(&claims, "memory:huge_pages_asked"),
            &expected,
            "{machine}"
        );
    }
}

/// Verifies: REQ-MODULE-257, decision 0443 (1). Technique: relation --
/// the word every image boots with, the mode the claim reads and the mode
/// its mend writes back are one. Oracle: relation, held to the kernel's
/// `mm/huge_memory.c` (`setup_transparent_hugepage`), which takes
/// `transparent_hugepage=` with the words `enabled` shows.
#[test]
fn the_word_every_image_boots_with_is_the_mode_its_claim_reads_and_its_mend_writes() {
    assert!(MEMORY_COMMAND_LINE.contains(&HUGE_PAGES_ASKED));
    let (name, mode) = HUGE_PAGES_ASKED.split_once('=').expect("a parameter");
    assert_eq!(name, "transparent_hugepage");
    assert_eq!(HUGE_PAGES_IN_FORCE, format!("[{mode}]"));
    let asked = claims("");
    let Breaker::Commands { mends, .. } = &claim(&asked, "memory:huge_pages_asked").breaker else {
        panic!("broken by commands of the module's");
    };
    assert_eq!(*mends, format!("echo {mode} > {HUGE_PAGES_SETTING}"));
}

/// A project of one network.
const LAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
                   192.168.10.0/24\n";

/// A machine that runs every service the protected list has a row for: its
/// vault opened at boot, SSH, the network, a pool -- and, once
/// [`everything`] has it pushed to, the update's writer.
const EVERYTHING: &str = "users:\n  - name: ada\n    service: false\nvault:\n  unlock: \
                          passphrase\nnetworks:\n  - network: lan\n    role: provider\nssh:\n  \
                          reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        \
                          - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@ws\n\
                          pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: \
                          srv\n        path: /srv\n";

/// [`EVERYTHING`], pushed to from its network as a project's administrator
/// publishes its versions.
fn everything() -> atomos_config::schema::Config {
    let mut config = on(LAN, EVERYTHING)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    config.updates =
        atomos_config::project::image("gw.atomos.yaml", "updates: { reachable_from: [lan] }\n")
            .expect("it reads")
            .updates;
    assert!(config.receives_pushes());
    config
}

/// The units of the protected list on `config`, in its order.
fn units(config: &atomos_config::schema::Config) -> Vec<String> {
    protected(config)
        .into_iter()
        .map(|protected| protected.unit)
        .collect()
}

/// Verifies: speed-r8's D-R8-1 (a); decision 0354, item 2. Technique:
/// equivalence classes of the machine -- one that runs none of what a
/// configuration brings, one that runs all of it. Oracle: the protected
/// list of `docs/boot/exhaustion-attacks.md`, written out here.
#[test]
fn the_protected_list_holds_by_purpose_what_the_machine_runs() {
    // Every machine: logind, the journal, the bus -- each described by its
    // package, weighed by a drop-in.
    let bare = protected(&alone("").expect("an empty file is a machine"));
    assert_eq!(
        bare.iter().map(|row| row.unit.as_str()).collect::<Vec<_>>(),
        [
            "systemd-logind.service",
            "systemd-journald.service",
            "dbus.service"
        ]
    );
    assert!(
        bare.iter()
            .all(|row| row.described == Described::ByItsPackage),
        "{bare:?}"
    );
    // A machine of everything: the vault, sshd's host key, the network,
    // storage and the update's writer besides, each slot's.
    assert_eq!(
        units(&everything()),
        [
            "atomos-keyring.service",
            "atomos-ssh-host-key-agent.service",
            "systemd-logind.service",
            "systemd-journald.service",
            "dbus.service",
            "NetworkManager.service",
            "zfs-zed.service",
            "atomos-update-push-a@.service",
            "atomos-update-push-b@.service",
        ]
    );
    // The same machine not pushed to has no writer.
    let unpushed = units(&on(LAN, EVERYTHING).expect("accepted"));
    assert_eq!(unpushed.len(), 7, "{unpushed:?}");
    assert!(
        !unpushed.iter().any(|unit| unit.contains('@')),
        "{unpushed:?}"
    );
    // Its links owned by the atomos Network Manager (decision 0338): the
    // network's row is that service's, whose unit atomos writes, in
    // NetworkManager's place -- the network `survivors` keeps.
    let mut previewed = everything();
    previewed.subsystem = Subsystem::AtomosNetworkManager;
    let rows = protected(&previewed);
    let network: Vec<_> = rows
        .iter()
        .filter(|row| row.what == "The network")
        .collect();
    assert_eq!(network.len(), 1, "{rows:?}");
    assert_eq!(network[0].unit, NETWORK_MANAGER_UNIT);
    assert_eq!(network[0].described, Described::ByAtomos);
    assert_eq!(weight_of(NETWORK_MANAGER_UNIT), Some(-1000));
    for subsystem in [Subsystem::NetworkManager, Subsystem::AtomosNetworkManager] {
        let mut machine = everything();
        machine.subsystem = subsystem;
        let kept: Vec<&str> = survivors(subsystem)
            .iter()
            .map(|survivor| survivor.unit)
            .collect();
        let listed: Vec<String> = units(&machine);
        let network = subsystem.unit();
        assert!(kept.contains(&network), "{subsystem:?}");
        assert!(
            listed.iter().any(|unit| unit == network),
            "{subsystem:?}: {listed:?}"
        );
    }
}

/// Verifies: decision 0354, item 2; the coordinator's ruling of 2026-12-31
/// on a bound of its own. Technique: decision table over the units the
/// list names -- bounded by their unit or not -- and those it leaves out by
/// reason. Oracle: the table's weights and its "left out" rows.
#[test]
fn only_a_listed_unit_is_weighed_out_of_the_killer_s_reach() {
    for row in protected(&everything()) {
        // The host key's agent, bounded at 64 MiB by its unit, at -999 so
        // that its bound still ends it; every other row out of reach.
        let weight = if row.unit == "atomos-ssh-host-key-agent.service" {
            -999
        } else {
            -1000
        };
        assert_eq!(weight_of(&row.unit), Some(weight), "{row:?}");
        assert_eq!(row.bounded, weight == -999, "{row:?}");
        assert_eq!(listed(&row.unit), Some(row.clone()));
        assert_eq!(row.template(), row.unit.contains('@'), "{row:?}");
        assert_eq!(
            row.described == Described::ByAtomos,
            row.unit.starts_with("atomos-"),
            "{row:?}"
        );
    }
    // sshd keeps its connections at any process's weight; the receiver
    // parses what the network sends; a unit without a process has nothing
    // to weigh; udevd and PID 1 are out of reach by their package already.
    for left_out in [
        "ssh.service",
        "atomos-update-receive@.service",
        "atomos-vault-opened.service",
        "systemd-udevd.service",
        "init.scope",
    ] {
        assert_eq!(weight_of(left_out), None, "{left_out}");
        assert_eq!(listed(left_out), None, "{left_out}");
    }
}

/// Verifies: speed-r8's D-R8-1 (a). Technique: the one table both the
/// modules and the claims read, walked whole. Oracle: every row a machine
/// runs is claimed, and nothing else is claimed protected.
#[test]
fn every_protected_unit_is_claimed_out_of_the_killer_s_reach() {
    for config in [alone("").expect("a machine"), everything()] {
        let asked = derive(&config);
        let claimed: Vec<&str> = asked
            .iter()
            .filter_map(|claim| claim.id.strip_prefix("memory:protected/"))
            .collect();
        assert_eq!(claimed, units(&config));
        for unit in &claimed {
            let protected = claim(&asked, &format!("memory:protected/{unit}"));
            assert_eq!(protected.level, Level::Three, "{unit}");
            // A running unit's main process weighed as any process's; a
            // template's weight said as any unit's.
            let Breaker::Commands { breaks, .. } = &protected.breaker else {
                panic!("{unit}: {:?}", protected.breaker);
            };
            let broken = if unit.contains('@') {
                "OOMScoreAdjust=0\n"
            } else {
                "echo 0 > /proc/$(systemctl show -P MainPID "
            };
            assert!(breaks.contains(broken), "{unit}: {breaks}");
        }
    }
}

/// What the claim that `unit` is protected decides on a machine of
/// `everything`, where systemd says its weight is `said` and its processes
/// are `processes`, `laid` the files besides.
fn protected_holds(
    unit: &str,
    said: &str,
    processes: &[(u32, i16)],
    laid: &[(&str, &str)],
) -> (bool, String) {
    let asked = derive(&everything());
    let asked_of = unit.replacen("@.service", "@claim.service", 1);
    decided(
        &claim(&asked, &format!("memory:protected/{unit}")).check,
        &[Unit {
            name: &asked_of,
            said: &[("OOMScoreAdjust", said)],
            processes,
        }],
        laid,
    )
}

/// Verifies: speed-r8's D-R8-1 (a). Technique: decision table over what
/// systemd says, whether the main process runs and what each process
/// weighs. Oracle: every process of the unit weighs -1000, its main one
/// among them, and the unit says so.
#[test]
fn a_protected_unit_holds_where_its_unit_and_each_of_its_processes_weigh_minus_1000() {
    let logind = "systemd-logind.service";
    let (held, said) = protected_holds(logind, "-1000", &[(310, -1000)], &[]);
    assert!(held, "{said}");
    assert!(
        said.contains("its 1 processes weigh -1000, its main process 310"),
        "{said}"
    );
    // Its breaker: the main process weighed as any process's.
    let (held, said) = protected_holds(logind, "-1000", &[(310, 0)], &[]);
    assert!(
        !held && said.contains("process 310 (stand-in) of systemd-logind.service weighs 0"),
        "{said}"
    );
    // A child that does not inherit -- a helper started at another weight.
    let (held, said) = protected_holds(logind, "-1000", &[(310, -1000), (311, 500)], &[]);
    assert!(!held && said.contains("process 311"), "{said}");
    // The unit saying another weight, or not running.
    let (held, said) = protected_holds(logind, "0", &[(310, -1000)], &[]);
    assert!(
        !held && said.contains("says OOMScoreAdjust=0, not -1000"),
        "{said}"
    );
    let (held, said) = protected_holds(logind, "-1000", &[], &[]);
    assert!(!held && said.contains("has no main process"), "{said}");
    // The host key's agent, bounded by its unit, is held to -999: at
    // -1000 its own bound would have nothing to end.
    let agent = "atomos-ssh-host-key-agent.service";
    let (held, said) = protected_holds(agent, "-999", &[(320, -999)], &[]);
    assert!(held, "{said}");
    let (held, said) = protected_holds(agent, "-1000", &[(320, -1000)], &[]);
    assert!(
        !held && said.contains("says OOMScoreAdjust=-1000, not -999"),
        "{said}"
    );
}

/// Verifies: decision 0354, item 2 (the bus, an addition by purpose).
/// Technique: equivalence classes of the bus's services. Oracle: a
/// service the bus would start itself, out of reach with it, fails.
#[test]
fn the_bus_holds_only_where_every_service_of_it_is_started_by_systemd() {
    let bus = "dbus.service";
    let service = "/usr/share/dbus-1/system-services/org.example.Thing.service";
    let (held, said) = protected_holds(
        bus,
        "-1000",
        &[(400, -1000)],
        &[(
            service,
            "[D-BUS Service]\nName=org.example.Thing\nExec=/usr/bin/thing\nSystemdService=thing.service\n",
        )],
    );
    assert!(held, "{said}");
    let (held, said) = protected_holds(
        bus,
        "-1000",
        &[(400, -1000)],
        &[(
            service,
            "[D-BUS Service]\nName=org.example.Thing\nExec=/usr/bin/thing\n",
        )],
    );
    assert!(
        !held && said.contains("names no unit of systemd's"),
        "{said}"
    );
    // But systemd's own name, which PID 1 holds and whose file runs
    // /bin/false where the bus is asked to start it (Debian's systemd).
    let (held, said) = protected_holds(
        bus,
        "-1000",
        &[(400, -1000)],
        &[(
            "/usr/share/dbus-1/system-services/org.freedesktop.systemd1.service",
            "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
        )],
    );
    assert!(held, "{said}");
}

/// Verifies: decision 0354, item 2 (the update's writer). Technique:
/// equivalence classes of what the template's instance says. Oracle: the
/// instance systemd makes of the template weighs -1000.
#[test]
fn the_writer_is_asked_of_an_instance_systemd_makes_of_its_template() {
    let writer = "atomos-update-push-a@.service";
    let (held, said) = protected_holds(writer, "-1000", &[], &[]);
    assert!(held, "{said}");
    let (held, said) = protected_holds(writer, "0", &[], &[]);
    assert!(
        !held && said.contains("atomos-update-push-a@claim.service says OOMScoreAdjust=0"),
        "{said}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// On a machine of any size, as systemd and the kernel round each share
    /// to a page: one directory filled is refused before its login is
    /// killed; all three filled meet the login's own bound, never only the
    /// one every login shares; and a login's bound is below its account's,
    /// and that no more than what every login together holds, so that the
    /// kernel kills among the login's processes alone (measurement 0052).
    #[test]
    fn a_login_meets_its_own_bound_before_the_one_every_login_shares(
        pages in (128u64 * 1024 / 4)..(1024u64 * 1024 * 1024 / 4),
    ) {
        let total = pages * PAGE;
        for (what, shares) in BOTH {
            let directory = as_systemd_writes(total, shares.directory);
            let login = as_systemd_writes(total, shares.login);
            let account = as_systemd_writes(total, shares.account);
            let logins = as_systemd_writes(total, shares.logins);
            prop_assert!(directory < login, "{}: {} !< {}", what, directory, login);
            prop_assert!(3 * directory > login, "{}: {} !> {}", what, 3 * directory, login);
            prop_assert!(login < account, "{}: {} !< {}", what, login, account);
            prop_assert!(account <= logins, "{}: {} !<= {}", what, account, logins);
            prop_assert!(login < logins, "{}: {} !< {}", what, login, logins);
        }
    }

    /// On a machine of any size, as systemd rounds each share to a page:
    /// what every login together holds, in memory and in swap -- in the
    /// worst case, of what does not compress, swap in memory costs all it
    /// holds -- leaves more than the services are guaranteed.
    #[test]
    fn the_logins_leave_the_services_their_guarantee_whatever_they_write(
        pages in (128u64 * 1024 / 4)..(1024u64 * 1024 * 1024 / 4),
    ) {
        let total = pages * PAGE;
        for (what, shares) in BOTH {
            let held = as_systemd_writes(total, shares.logins)
                + as_systemd_writes(total, shares.logins_swapped);
            prop_assert!(
                as_systemd_writes(total, shares.services_guaranteed) < total - held,
                "{}: the services' guarantee is not left them", what
            );
        }
    }
}

/// What the bus's claim decides where its hoarder, run as `nobody`, says
/// `hoarded` and ends with `status`: held, and what it printed.
fn bus_bounded_holds(hoarded: &str, status: u8) -> (bool, String) {
    let claims = derive(&everything());
    let check = &claim(&claims, "memory:bus_bounded").check;
    let status = status.to_string();
    decided(
        check,
        &[],
        &[("/hoarded", hoarded), ("/hoarded-status", &status)],
    )
}

/// Verifies: decision 0354, amended 2026-12-30 (the bus's limits).
/// Technique: decision table and boundary values -- what the bus kept of
/// eight queues' worth (none, one, two queues, a message more, all of it),
/// the connections it admitted (the limit, one more) and the hoarder
/// failing. Oracle: the bus keeps a connection that reads nothing at most
/// two queues, serves others meanwhile, and admits 96 connections of an
/// account; its breaker sets the limits aside.
#[test]
fn the_bus_holds_where_it_keeps_a_hoarder_two_queues_and_admits_96_connections() {
    let hoarded = |received: u32, admitted: u32| {
        format!("received {received} of 8388608\nadmitted {admitted} of 96\n")
    };
    for (received, admitted, holds) in [
        (1_179_648, 96, true),
        (2_097_152, 3, true),
        (65_536, 96, true),
        (0, 96, false),
        (2_162_688, 96, false),
        (8_388_608, 96, false),
        (1_179_648, 97, false),
    ] {
        let (held, said) = bus_bounded_holds(&hoarded(received, admitted), 0);
        assert_eq!(held, holds, "{received} {admitted}: {said}");
    }
    let (held, said) = bus_bounded_holds(&hoarded(8_388_608, 96), 0);
    assert!(
        !held && said.contains("the bus kept 8388608 bytes of 8388608 for a connection that read none: more than 2097152"),
        "{said}"
    );
    let (held, said) = bus_bounded_holds(&hoarded(1_179_648, 97), 0);
    assert!(
        !held && said.contains("the bus admitted 97 connections of one account: more than 96"),
        "{said}"
    );
    // The hoarder failed: the bus served no other connection, or could
    // not be reached.
    let (held, said) = bus_bounded_holds("", 1);
    assert!(!held, "{said}");
    let claims = derive(&everything());
    let bus = claim(&claims, "memory:bus_bounded");
    assert_eq!(bus.level, Level::Three);
    let Breaker::Commands { breaks, mends, .. } = &bus.breaker else {
        panic!("{:?}", bus.breaker);
    };
    assert_eq!(
        breaks,
        "mv /etc/dbus-1/system.d/atomos-limits.conf /run/atomos-limits.conf && systemctl reload dbus.service"
    );
    assert_eq!(
        mends,
        "mv /run/atomos-limits.conf /etc/dbus-1/system.d/atomos-limits.conf && systemctl reload dbus.service"
    );
    assert!(
        script(&claims, "memory:bus_bounded")
            .contains("setpriv --reuid=65534 --regid=65534 --clear-groups /"),
        "{}",
        script(&claims, "memory:bus_bounded")
    );
}

/// Verifies: decision 0354, amended 2026-12-30 (a listed unit's children;
/// oomprotected's review, item 6). Technique: equivalence classes of what
/// zed's child weighs -- -1000, 0, and no child run. Oracle: the table's
/// "Its children" of `zfs-zed.service`: the scripts it runs for the pools'
/// events, out of reach as well; broken by zed's main process weighed 0.
#[test]
fn a_script_zed_runs_for_a_pool_s_event_is_out_of_the_killer_s_reach_too() {
    let claims = derive(&everything());
    let zed = claim(&claims, "memory:protected_child/zfs-zed.service");
    assert_eq!(zed.level, Level::Three);
    let Breaker::Commands { breaks, mends, .. } = &zed.breaker else {
        panic!("{:?}", zed.breaker);
    };
    assert_eq!(
        breaks,
        "echo 0 > /proc/$(systemctl show -P MainPID zfs-zed.service)/oom_score_adj"
    );
    assert_eq!(
        mends,
        "echo -1000 > /proc/$(systemctl show -P MainPID zfs-zed.service)/oom_score_adj"
    );
    // zed's main process, a program of the test's own that a `SIGHUP`
    // ends where zed reads its zedlets again.
    let zed_running = |weighs: &[(&str, &str)]| {
        let started = atomos_testkit::run::Kept::started("sleep", ["600"]).expect("sleep starts");
        let processes = [(started.id(), -1000)];
        let units = [Unit {
            name: "zfs-zed.service",
            said: &[],
            processes: &processes,
        }];
        decided(&zed.check, &units, weighs)
    };
    let (held, said) = zed_running(&[("/zedlet-weighs", "-1000\n")]);
    assert!(
        held && said.contains("a zedlet zed ran for an event of data weighed -1000"),
        "{said}"
    );
    let (held, said) = zed_running(&[("/zedlet-weighs", "0\n")]);
    assert!(
        !held && said.contains("a zedlet zed ran for an event of data weighed '0', not -1000"),
        "{said}"
    );
    let (held, said) = zed_running(&[]);
    assert!(!held && said.contains("weighed '', not -1000"), "{said}");
    // zed not running: no zedlet is laid.
    let (held, said) = decided(&zed.check, &[], &[("/zedlet-weighs", "-1000\n")]);
    assert!(
        !held && said.contains("zfs-zed.service has no main process to lay a zedlet for"),
        "{said}"
    );
    // A machine without a pool runs no zed, and has no such claim.
    let without = derive(&alone(DESKTOP).expect("it parses"));
    assert!(
        !without
            .iter()
            .any(|claim| claim.id.starts_with("memory:protected_child/")),
        "{without:?}"
    );
}
