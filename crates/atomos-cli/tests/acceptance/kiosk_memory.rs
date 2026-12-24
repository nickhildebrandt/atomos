// SPDX-License-Identifier: Apache-2.0

//! A kiosk's page and the machine's memory (Q-229, measurement 0193 as
//! amended 2026-12-24): a kiosk is a seat session, and what it shows is the
//! machine's work, held to what the logins together may hold -- three fifths
//! in memory and three twentieths more in swap -- where measurement 0052's
//! quarter is every other machine's.
//!
//! The kiosk's browser runs in its account's slice under `user.slice`, read
//! from the kernel. A page that holds more than a quarter of the memory --
//! what no login of a machine without a seat session may -- holds it, is
//! killed for none of it, and answers a key. And a page that goes on
//! holding without end meets the seat session's bound, inside `user.slice`:
//! the kernel kills among the browser's processes alone, the compositor, the
//! services and every one of them that must survive untouched.
//!
//! Everything the kernel says of the memory around each step is printed
//! under [`READ`] lines, as the desktop's test prints it
//! ([`super::desktop_memory`]), so that a run is read back, not only judged.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_testkit::qemu::plain;
use atomos_testkit::served::Served;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop_memory::{
    READ, cgroup_number, event, events_between, kills_since, lines_said, readout,
};
use super::kiosk_session::{OneProgram, a_kiosk_of, reachable};
use crate::common::fixtures::ROOT_OVER_SSH;

/// The page, with `HOLD_MIB` for what `h` holds.
const PAGE: &str = include_str!("../fixtures/kiosk/kiosk-memory.html");

/// The page's colour once its script runs.
const READY: [u8; 3] = [0x20, 0x30, 0x80];

/// Its colour once it holds what `h` asked for.
const HOLDING: [u8; 3] = [0xc0, 0x60, 0x20];

/// Its colour once `r` was pressed: it answers.
const ANSWERED: [u8; 3] = [0x20, 0xa0, 0x40];

/// Its colour where the browser refused a piece of what it was to hold:
/// a page that holds nothing more, which no bound of the machine's made.
const REFUSED: [u8; 3] = [0xff, 0x00, 0xff];

/// What `h` holds, in mebibytes: five sixteenths of the test machine's
/// 4 GiB, more than a quarter of what the kernel says it has, and with the
/// browser's own processes, the compositor's -- 191 to 227 MiB in
/// measurement 0193 -- and root's logins beside it well below the three
/// fifths every login together may hold.
const HOLD_MIB: u64 = 1280;

/// The kiosk's account, as the configuration names it.
const ACCOUNT: &str = "kiosk";

/// The browser's unit.
const PROGRAM_UNIT: &str = "atomos-kiosk-program.service";

/// The compositor's unit.
const UNIT: &str = "atomos-kiosk.service";

/// The services that must survive, whose main process is read before and
/// after: the ones every kiosk runs.
const SURVIVORS: [&str; 5] = [
    "systemd-logind.service",
    "systemd-journald.service",
    "NetworkManager.service",
    "atomos-time.service",
    "atomos-time-steer.service",
];

/// The machine's file: the kiosk showing `page` in Chromium, on a US
/// keyboard, with root reachable over SSH by a key its build makes, to read
/// the memory as it goes.
fn a_heavy_page_s_configuration(page: &str) -> String {
    format!(
        "description: A kiosk whose page holds much of the memory\n\
         keyboard: us\n\
         locale: en_US.UTF-8\n\
         packages:\n  - chromium\n\
         networks:\n  - network: office\n\
         users:\n  - name: {ACCOUNT}\n    service: true\n\
         kiosk:\n  user: {ACCOUNT}\n  url: {page}\n\
         target: installation\n\
         journal: {{ keep: 90d }}\n\
         sleep: allowed\n\
         {ROOT_OVER_SSH}"
    )
}

/// The kiosk of the page, booted, and the server it fetches the page from,
/// kept while the value lives.
pub(crate) struct PageKiosk {
    /// The kiosk.
    pub(crate) kiosk: OneProgram,
    /// The page's server, serving while the kiosk runs.
    _served: Served,
}

/// The kiosk showing the page, in `at`: built, started from its disk with a
/// screen, reached over SSH, and the page on its screen.
pub(crate) fn a_kiosk_of_a_heavy_page(at: &Path) -> PageKiosk {
    let directory = at.join("served");
    std::fs::create_dir_all(&directory).expect("a directory to serve");
    std::fs::write(
        directory.join("kiosk-memory.html"),
        PAGE.replace("HOLD_MIB", &HOLD_MIB.to_string()),
    )
    .expect("the page");
    let served = Served::start(&directory);
    let kiosk = a_kiosk_of(
        at,
        &a_heavy_page_s_configuration(&served.url("kiosk-memory.html")),
    );
    reachable(&kiosk);
    painted(
        &kiosk,
        READY,
        "the page, its script run",
        Timeout::Boot.duration(),
    );
    assert!(
        served.fetched("kiosk-memory.html") >= 1,
        "the page was fetched"
    );
    PageKiosk {
        kiosk,
        _served: served,
    }
}

/// Waits until most of the screen is `colour`, within `patience`, and
/// answers how long it took; fails naming what it showed instead, and at
/// once where the page says the browser refused it memory.
fn painted(kiosk: &OneProgram, colour: [u8; 3], what: &str, patience: Duration) -> Duration {
    let asked = Instant::now();
    loop {
        let picture = kiosk.machine.screen();
        if let Ok(picture) = &picture
            && picture.share_of(colour, 2) > 0.9
        {
            return asked.elapsed();
        }
        refused_nothing(kiosk);
        if asked.elapsed() > patience {
            let showing = picture.map_or_else(
                |error| atomos_error::said(&error),
                |picture| format!("mostly {:?}", picture.commonest()),
            );
            panic!(
                "{what} is not on the screen after {patience:?}: it shows {showing}\n{}",
                tail(&plain(&kiosk.machine.said()))
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// `keys` pressed on the kiosk's keyboard.
fn pressed(kiosk: &OneProgram, keys: &[&str]) {
    kiosk
        .machine
        .press(keys)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The id of the kiosk's account, as the image gave it.
fn uid(kiosk: &OneProgram) -> String {
    kiosk.as_root(&format!("id -u {ACCOUNT}"))
}

/// The browser's control group, as the readout names it: its unit in its
/// account's slice.
fn program_group(uid: &str) -> String {
    format!("user.slice/user-{uid}.slice/{PROGRAM_UNIT}")
}

/// The main process of each of `units`, as systemd says it, a line each.
fn main_processes(kiosk: &OneProgram, units: &[&str]) -> Vec<String> {
    let said = kiosk.as_root(&format!(
        "systemctl show --value -p MainPID {}",
        units.join(" ")
    ));
    let pids: Vec<String> = said
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(pids.len(), units.len(), "{units:?}: {said}");
    assert!(
        pids.iter().all(|pid| pid != "0"),
        "a unit is not running: {units:?} {pids:?}"
    );
    pids
}

/// The machine's memory, in bytes, as the kernel says it.
fn memory_total(kiosk: &OneProgram) -> u64 {
    let kilobytes = kiosk.as_root("awk '/^MemTotal:/ { print $2 }' /proc/meminfo");
    kilobytes
        .parse::<u64>()
        .unwrap_or_else(|_| panic!("MemTotal: {kilobytes}"))
        * 1024
}

/// Every process of the kiosk's account -- the browser and every process
/// it started -- runs in the browser's own unit in the account's slice,
/// under the logins' bound (D-20261223-0720-3): read from the kernel, each
/// process of the account's found by its owner in `/proc` and its group
/// read.
pub(crate) fn the_page_runs_in_its_account_s_slice(page: &PageKiosk) {
    let kiosk = &page.kiosk;
    let uid = uid(kiosk);
    let groups = kiosk.as_root(&format!(
        "for process in /proc/[0-9]*; do [ \"$(stat -c %u \"$process\" 2>/dev/null)\" = {uid} ] \
         && cat \"$process/cgroup\" 2>/dev/null; done | sort | uniq -c"
    ));
    println!("{READ} the kiosk's account's processes, by group: {groups}");
    let counted: Vec<(u32, &str)> = groups
        .lines()
        .filter_map(|line| {
            let (count, group) = line.trim().split_once(' ')?;
            Some((count.parse().ok()?, group))
        })
        .collect();
    let expected = format!("0::/{}", program_group(&uid));
    assert!(
        matches!(counted[..], [(count, group)] if count > 1 && group == expected),
        "the kiosk's account's processes are not all in the browser's unit in its account's \
         slice, {expected}: {groups}"
    );
}

/// A page that holds more than a quarter of the memory -- what the logins of
/// a machine without a seat session may hold together -- holds it in the
/// browser's group, is killed for none of it, and answers a key, how soon
/// said for the record.
pub(crate) fn the_page_holds_more_than_a_quarter_and_answers(page: &PageKiosk) {
    let kiosk = &page.kiosk;
    let uid = uid(kiosk);
    let total = memory_total(kiosk);
    let before = readout(kiosk.port, &kiosk.root, "the page ready");
    let said_before = lines_said(&kiosk.machine);
    pressed(kiosk, &["h"]);
    let took = painted(
        kiosk,
        HOLDING,
        "the page holding what it was asked to",
        Timeout::Scenario.duration(),
    );
    println!("the page held {HOLD_MIB} MiB in {took:?}");
    // It answers: the key's colour on the screen, waited for as anything a
    // test waits for; how long it took is said for the record, the wall
    // clock being a measurement and never a gate (§5d).
    pressed(kiosk, &["r"]);
    let answered = painted(
        kiosk,
        ANSWERED,
        "the page's answer",
        Timeout::Start.duration(),
    );
    println!("the page answered a key in {answered:?}, holding {HOLD_MIB} MiB");
    let after = readout(kiosk.port, &kiosk.root, "the page holding");
    // More than a quarter, in the browser's own group.
    let held = cgroup_number(&after, &program_group(&uid), "current");
    assert!(
        held * 4 > total,
        "the browser holds {held} bytes, no more than a quarter of {total}"
    );
    // And nothing killed for it: neither on the console nor by any group.
    let kills: Vec<String> = plain(&kiosk.machine.said())
        .lines()
        .skip(said_before)
        .filter(|line| line.contains("oom-kill:"))
        .map(str::to_owned)
        .collect();
    assert!(
        kills.is_empty(),
        "the kernel killed for memory:\n{}",
        kills.join("\n")
    );
    for group in ["user.slice", "system.slice"] {
        let (was, is) = events_between(&before, &after, group, "oom_kill");
        assert_eq!(is, was, "{group} killed: oom_kill {was}, then {is}");
    }
    assert_eq!(
        event(&after, &program_group(&uid), "oom_kill"),
        0,
        "the browser was killed for memory"
    );
}

/// A page that goes on holding without end meets the seat session's bound,
/// inside `user.slice` -- `user.slice`'s or the account's, which holds as
/// much, whichever the last page met: the kernel kills the browser whole and
/// nothing else, until the kiosk shows its page again -- no second kill among
/// the other accounts' while the browser's memory is still being given back;
/// the compositor and every service that must survive are the processes they
/// were, and no service is killed.
pub(crate) fn a_page_that_grows_without_end_meets_the_seat_session_s_bound(page: &PageKiosk) {
    let kiosk = &page.kiosk;
    let uid = uid(kiosk);
    let kept: Vec<&str> = std::iter::once(UNIT).chain(SURVIVORS).collect();
    let processes = main_processes(kiosk, &kept);
    let before = readout(kiosk.port, &kiosk.root, "before the page grows");
    let said_before = lines_said(&kiosk.machine);
    pressed(kiosk, &["g"]);
    // Until the kernel killed, which it does once the page holds what the
    // seat session may: it holds without end -- unless the browser refused
    // a piece first, which is no bound of the machine's.
    let until = Instant::now() + Timeout::Scenario.duration();
    while !plain(&kiosk.machine.said())
        .lines()
        .skip(said_before)
        .any(|line| line.contains("oom-kill:"))
    {
        refused_nothing(kiosk);
        assert!(
            Instant::now() < until,
            "nothing was killed of a page that holds without end:\n{}",
            tail(&plain(&kiosk.machine.said()))
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    // And the kiosk shows its page again, by the unit's own restart; what
    // was killed is read only then, a kill while the memory is given back
    // among it.
    painted(
        kiosk,
        READY,
        "the page again, its browser started anew",
        Timeout::Boot.duration(),
    );
    let kills = kills_since(&kiosk.machine, said_before);
    let after = readout(kiosk.port, &kiosk.root, "after the page was killed");
    let group = program_group(&uid);
    assert!(
        !kills.is_empty()
            && kills.iter().all(|kill| {
                kill.contains("constraint=CONSTRAINT_MEMCG")
                    && (kill.contains("oom_memcg=/user.slice,")
                        || kill.contains(&format!("oom_memcg=/user.slice/user-{uid}.slice,")))
                    && kill.contains(&format!("task_memcg=/{group},"))
            }),
        "the kernel killed other than the browser, at the seat session's bound:\n{}\n{}",
        kills.join("\n"),
        tail(&plain(&kiosk.machine.said()))
    );
    let (was, is) = events_between(&before, &after, "system.slice", "oom_kill");
    assert_eq!(is, was, "a service was killed: oom_kill {was}, then {is}");
    assert_eq!(
        main_processes(kiosk, &kept),
        processes,
        "the compositor or a service that must survive lost its process to the page"
    );
    // What every login held at most, the browser's own group being killed
    // whole and started again (`OOMPolicy=kill`, the unit's restart).
    println!(
        "{READ} user.slice held at most {} bytes",
        cgroup_number(&after, "user.slice", "peak")
    );
    let program = main_processes(kiosk, &[PROGRAM_UNIT]);
    println!("the browser runs again as {program:?}");
}

/// Fails at once where the page says the browser refused a piece of what it
/// was to hold: a page that holds nothing more, whose kill no bound of the
/// machine's would make.
fn refused_nothing(kiosk: &OneProgram) {
    if let Ok(picture) = kiosk.machine.screen() {
        assert!(
            picture.share_of(REFUSED, 2) <= 0.9,
            "the browser refused the page a piece of memory before any bound of the machine's"
        );
    }
}
