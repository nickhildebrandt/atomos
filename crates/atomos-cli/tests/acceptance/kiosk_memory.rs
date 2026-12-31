// SPDX-License-Identifier: Apache-2.0

//! A kiosk's page and the machine's memory (Q-229, measurement 0193 as
//! amended 2026-12-24): a kiosk is a seat session, and what it shows runs as
//! logins do, held to what the logins together may hold -- three fifths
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
//!
//! The page says when each of its colours is on the screen: it fetches the
//! colour's name from the server it came from once the browser tells it the
//! frame that first shows it was presented. The test waits for that request,
//! told by the server as it answers it, and then for the colour on the
//! screen: the browser's word comes with the presentation of the frame before
//! the one that carries the colour, a second earlier where a frame of the
//! test machine's processor-drawn screen takes one (measured 2026-12-25: each
//! feedback the compositor answered belonged to the commit its flipped frame
//! drew, and the colour came with the next flip).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::time::{Duration, Instant};

use atomos_config::schema::kiosk::STATE;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Workspace, plain};
use atomos_testkit_servers::served::Served;

use super::booted::tail;
use super::desktop_memory::{
    READ, cgroup_number, event, events_between, kills_since, lines_said, readout,
};
use super::kept::SSHD;
use super::kiosk::on_the_screen;
use super::kiosk_session::{OneProgram, a_kiosk_of, reachable};
use super::kiosk_world::{self, OfTheTest};
use super::login::logged_in_as;
use crate::common::fixtures::ROOT_OVER_SSH;

/// The page, with `HOLD_MIB` for what `h` holds.
const PAGE: &str = include_str!("../fixtures/kiosk/kiosk-memory.html");

/// A state of the page: the colour it fills the screen with, and the name
/// of the file it fetches once that colour is on the screen.
#[derive(Clone, Copy)]
pub(crate) struct Shown {
    colour: [u8; 3],
    name: &'static str,
}

/// The page once its script runs.
const READY: Shown = Shown {
    colour: [0x20, 0x30, 0x80],
    name: "ready",
};

/// The page once it holds what `h` asked for.
const HOLDING: Shown = Shown {
    colour: [0xc0, 0x60, 0x20],
    name: "holding",
};

/// The page once `r` was pressed: it answers.
pub(crate) const ANSWERED: Shown = Shown {
    colour: [0x20, 0xa0, 0x40],
    name: "answered",
};

/// The page where the browser refused a piece of what it was to hold: a
/// page that holds nothing more, which no bound of the machine's made.
const REFUSED: Shown = Shown {
    colour: [0xff, 0x00, 0xff],
    name: "refused",
};

/// The name the page fetches once it shows that it grows, which the test
/// waits for in the kernel's kill instead.
const GROWING: &str = "growing";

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
         sleep: allowed\n\
         {ROOT_OVER_SSH}"
    )
}

/// The kiosk of the page, booted, and the server it fetches the page from,
/// kept while the value lives.
pub(crate) struct PageKiosk {
    /// The kiosk.
    pub(crate) kiosk: OneProgram,
    /// The page's server, serving while the kiosk runs: the page's word of
    /// each colour on the screen comes to it.
    pub(crate) served: Served,
}

/// Where a wait for the page's word begins: the server's fetches so far,
/// and the moment, taken before what the page is to answer.
pub(crate) struct Since {
    fetches: usize,
    at: Instant,
}

impl Since {
    /// Now, on `served`.
    pub(crate) fn now(served: &Served) -> Self {
        Self {
            fetches: served.fetches(),
            at: Instant::now(),
        }
    }
}

/// The kiosk showing the page, in `workspace` ([`a_kiosk_of`]), the page
/// served from a directory of its own there: built, started from its disk
/// with a screen, reached over SSH, and the page on its screen.
pub(crate) fn a_kiosk_of_a_heavy_page(workspace: &Workspace) -> PageKiosk {
    let directory = workspace.directory("served");
    std::fs::write(
        directory.join("kiosk-memory.html"),
        PAGE.replace("HOLD_MIB", &HOLD_MIB.to_string()),
    )
    .expect("the page");
    // An empty file for each state the page says it shows.
    for name in [READY, HOLDING, ANSWERED, REFUSED]
        .map(|shown| shown.name)
        .into_iter()
        .chain([GROWING])
    {
        std::fs::write(directory.join(name), b"").expect("a state's file");
    }
    let served = Served::start(&directory);
    let since = Since::now(&served);
    let kiosk = a_kiosk_of(
        workspace,
        &a_heavy_page_s_configuration(&served.url("kiosk-memory.html")),
    )
    .session();
    reachable(&kiosk);
    let page = PageKiosk { kiosk, served };
    painted(
        &page,
        &since,
        READY,
        "the page, its script run",
        Timeout::Boot.duration(),
    );
    assert!(
        page.served.fetched("kiosk-memory.html") >= 1,
        "the page was fetched"
    );
    page
}

/// Waits for the page's word, since `since`, that it shows `shown` on the
/// screen -- the frame before the one that shows it presented -- within
/// `patience`; then waits for its colour on the screen, as the kiosk's own
/// test waits for its page ([`on_the_screen`]), and answers how long the
/// word took from `since`. Fails where the page said nothing within the
/// patience, where the screen does not come to be mostly its colour, and at
/// once where the page says the browser refused it memory.
pub(crate) fn painted(
    page: &PageKiosk,
    since: &Since,
    shown: Shown,
    what: &str,
    patience: Duration,
) -> Duration {
    let said = page
        .served
        .next_of(since.fetches, &[shown.name, REFUSED.name], patience);
    let took = since.at.elapsed();
    let kiosk = &page.kiosk;
    assert_ne!(
        said.as_deref(),
        Some(REFUSED.name),
        "the browser refused the page a piece of memory before any bound of the machine's"
    );
    if said.is_none() {
        let showing = kiosk.machine.screen().map_or_else(
            |error| atomos_error::said(&error),
            |picture| format!("mostly {:?}", picture.commonest()),
        );
        panic!(
            "{what} is not on the screen after {took:?}: the page said nothing of it, and the \
             screen shows {showing}\n{}\n{}",
            the_browser_as_it_is(kiosk),
            tail(&plain(&kiosk.machine.said()))
        );
    }
    on_the_screen(&kiosk.machine, shown.colour, what, "");
    took
}

/// What the kiosk's browser is made of where its page said nothing, read
/// before the machine stops, as its red needs them: each process of the
/// browser's unit with its kind, Chromium's `--type=` and service (the
/// browser itself has none); the unit's memory and task events, which say
/// whether a bound of the machine's ended a part; and the files of the
/// browser's crash database, which a part that crashed writes and a part
/// that was killed does not (a red of 2026-12-27 on line K had none of
/// them). Read whatever fails: what could not be read says so.
fn the_browser_as_it_is(kiosk: &OneProgram) -> String {
    // The account's id asked by the same script, so that one login reads it all.
    let group = format!(
        "/sys/fs/cgroup/{}",
        program_group(&format!("$(id -u {ACCOUNT})"))
    );
    let (_, said) = logged_in_as(
        "root",
        kiosk.port,
        &kiosk.root,
        &format!(
            "{{ for process in $(cat {group}/cgroup.procs); do \
             printf '%s %s\\n' \"$process\" \"$(tr '\\0' ' ' < /proc/$process/cmdline \
             | grep -oE -- '--(type|utility-sub-type)=[^ ]+' | tr '\\n' ' ')\"; done; }} \
             2>/dev/null; \
             echo memory.events: $(cat {group}/memory.events); \
             echo pids.events: $(cat {group}/pids.events); \
             echo crash database:; find '/var/lib/{STATE}/.config/chromium/Crash Reports' -type f"
        ),
    );
    format!("{READ} the kiosk's browser as it is:\n{said}")
}

/// `keys` pressed on the kiosk's keyboard.
pub(crate) fn pressed(kiosk: &OneProgram, keys: &[&str]) {
    kiosk
        .machine
        .press(keys)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// The id of the kiosk's account, as the image gave it.
pub(crate) fn kiosk_uid(kiosk: &OneProgram) -> String {
    kiosk.as_root(&format!("id -u {ACCOUNT}"))
}

/// The browser's control group, as the readout names it: its unit in its
/// account's slice.
pub(crate) fn program_group(uid: &str) -> String {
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
    let uid = kiosk_uid(kiosk);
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
    let uid = kiosk_uid(kiosk);
    let total = memory_total(kiosk);
    let before = readout(kiosk.port, &kiosk.root, "the page ready");
    let said_before = lines_said(&kiosk.machine);
    let since = Since::now(&page.served);
    pressed(kiosk, &["h"]);
    let took = painted(
        page,
        &since,
        HOLDING,
        "the page holding what it was asked to",
        Timeout::Scenario.duration(),
    );
    println!("the page held {HOLD_MIB} MiB in {took:?}");
    // It answers: the key's colour on the screen, waited for as anything a
    // test waits for; how long it took is said for the record, the wall
    // clock being a measurement and never a gate (§5d).
    let since = Since::now(&page.served);
    pressed(kiosk, &["r"]);
    let answered = painted(
        page,
        &since,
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
    let uid = kiosk_uid(kiosk);
    let kept: Vec<&str> = std::iter::once(UNIT).chain(SURVIVORS).collect();
    let processes = main_processes(kiosk, &kept);
    let before = readout(kiosk.port, &kiosk.root, "before the page grows");
    let said_before = lines_said(&kiosk.machine);
    // Taken before the key: the page's word that it shows itself again,
    // its browser started anew, comes after the kill.
    let since = Since::now(&page.served);
    pressed(kiosk, &["g"]);
    // Until the kernel killed, which it does once the page holds what the
    // seat session may: it holds without end -- unless the browser refused
    // a piece first, which is no bound of the machine's.
    let killed = |said: &str| {
        plain(said)
            .lines()
            .skip(said_before)
            .any(|line| line.contains("oom-kill:"))
    };
    let said = kiosk.machine.waiting_for(
        "an oom-kill of the page",
        Timeout::Scenario.duration(),
        |said| killed(said),
    );
    refused_nothing(page);
    assert!(
        killed(&said),
        "nothing was killed of a page that holds without end:\n{}",
        tail(&plain(&said))
    );
    // And the kiosk shows its page again, by the unit's own restart; what
    // was killed is read only then, a kill while the memory is given back
    // among it.
    painted(
        page,
        &since,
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

/// Fails where the page has said the browser refused a piece of what it
/// was to hold: a page that holds nothing more, whose kill no bound of the
/// machine's would make.
fn refused_nothing(page: &PageKiosk) {
    assert_eq!(
        page.served.fetched(REFUSED.name),
        0,
        "the browser refused the page a piece of memory before any bound of the machine's"
    );
}

/// That the kiosk sent on its intranet the test's own alone -- to the page's
/// server and from root's SSH ([`kiosk_world::sent_to_the_host_alone`]) --
/// whatever was asked of it before.
pub(crate) fn it_sent_to_its_page_and_the_host_alone(page: &PageKiosk) {
    kiosk_world::sent_to_the_host_alone(
        &page.kiosk.at,
        OfTheTest {
            served: &[page.served.port()],
            forwarded: &[SSHD],
        },
    );
}
