// SPDX-License-Identifier: Apache-2.0

//! The service's loop against the tests' own kernel, announcements, systemd
//! and udev: ready once the kernel holds the plan, and told so once; alive
//! at every half of the watchdog's time, with no look at the kernel for it;
//! a pass that did not converge made again after a second, then after
//! twice as long, a minute at most; a card not there waited for while udev
//! may name it, then said by whether a served network is on it; each state
//! said once, when it starts; an unreadable answer counted; and a plan that
//! cannot be read, or announcements that cannot be waited for, the end of
//! the service.

mod common;

use std::io;
use std::time::Duration;

use atomos_network_manager::intended::intended;
use atomos_network_manager::netlink::Error;
use atomos_network_manager::program::{
    Announcements, CARD_GRACE, Coldplug, Places, Surroundings, UDEV_BOUND, Udev, run, serve,
};

use common::{CARDS, Fake, Told, gateway, leased};

/// Announcements as a test makes them: how long each wait was allowed,
/// whether the waits fail, and whether none ever comes -- each wait ends
/// with its time.
#[derive(Default)]
struct Heard {
    longest: Vec<Option<Duration>>,
    failing: bool,
    quiet: bool,
}

impl Announcements for Heard {
    fn wait(&mut self, longest: Option<Duration>) -> Result<bool, Error> {
        self.longest.push(longest);
        if self.failing {
            return Err(Error::Socket(io::Error::from_raw_os_error(9)));
        }
        Ok(!self.quiet)
    }
}

/// udev as a test makes it: whether coldplug is over at each question, the
/// last answer for every later one.
struct Named(Vec<bool>);

impl Coldplug for Named {
    fn over(&mut self) -> bool {
        if self.0.len() > 1 {
            self.0.remove(0)
        } else {
            self.0[0]
        }
    }
}

/// `rounds` of the loop on `fake`, udev as `named` says, and what was said.
fn ran_named(
    fake: &mut Fake,
    (heard, told, named): (&mut Heard, &mut Told, &mut Named),
    rounds: u64,
) -> (u8, String) {
    let mut journal = Vec::new();
    let mut around = Surroundings {
        kernel: fake,
        announcements: heard,
        supervisor: told,
        coldplug: named,
    };
    assert_eq!(format!("{around:?}"), "Surroundings { .. }");
    let code = run(
        &intended(&gateway(), &leased()),
        &mut around,
        &mut journal,
        Some(rounds),
    );
    (code, String::from_utf8(journal).expect("words"))
}

/// `rounds` of the loop on `fake`, coldplug over, and what was said.
fn ran(fake: &mut Fake, heard: &mut Heard, told: &mut Told, rounds: u64) -> (u8, String) {
    ran_named(fake, (heard, told, &mut Named(vec![true])), rounds)
}

#[test]
fn the_service_is_ready_once_and_alive_at_every_half_of_its_watchdog() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut heard = Heard::default();
    let mut told = Told::watched(Duration::from_secs(10));
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 3);
    assert_eq!(code, 0);
    assert_eq!(
        told.states,
        [
            "READY=1\nSTATUS=the kernel holds the network plan",
            "WATCHDOG=1",
            "WATCHDOG=1",
        ]
    );
    // Converged, the loop waits for an announcement or the watchdog alone.
    assert_eq!(heard.longest, [Some(Duration::from_secs(5)); 2]);
    assert!(
        journal.starts_with("<6>atomos-network-manager: making the bond lan\n"),
        "{journal}"
    );
}

/// The tests' kernel, refusing the gateway's rule: a pass never converges.
fn refusing() -> Fake {
    let mut fake = Fake::with_cards(&CARDS);
    fake.refusing
        .insert("adding the rule of priority 1001".to_owned());
    fake
}

#[test]
fn a_pass_that_does_not_converge_is_made_again_ever_later() {
    let mut fake = refusing();
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (code, _) = ran(&mut fake, &mut heard, &mut told, 9);
    assert_eq!(code, 0);
    assert_eq!(
        heard.longest,
        [1, 2, 4, 8, 16, 32, 60, 60].map(|seconds| Some(Duration::from_secs(seconds)))
    );
    // Never whole: never ready, and the state said once.
    assert_eq!(
        told.states,
        ["STATUS=1 writes refused, 0 conflicts, 0 waiting"]
    );
    // Taken at last: whole, ready, and waiting for an announcement alone.
    fake.refusing.clear();
    let (_, _) = ran(&mut fake, &mut heard, &mut told, 2);
    assert_eq!(
        told.states[1],
        "READY=1\nSTATUS=the kernel holds the network plan"
    );
    assert_eq!(
        heard.longest[8], None,
        "converged, it waits for an announcement"
    );
}

#[test]
fn a_card_not_there_is_said_and_keeps_nothing_else_from_being_ready() {
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 3);
    assert_eq!(code, 0);
    assert_eq!(
        told.states,
        ["READY=1\nSTATUS=the kernel holds the network plan but for 1 things not there"]
    );
    // The lab, a network the machine serves, is on it: the hardware's
    // fault, said at `crit` (Q-517).
    assert_eq!(
        journal
            .matches(
                "<2>atomos-network-manager: the card lab_port is not there, and a network the \
                 machine serves is on it: the hardware brought no card of that name\n"
            )
            .count(),
        1,
        "{journal}"
    );
}

#[test]
fn a_card_no_served_network_is_on_is_said_at_notice() {
    let mut fake = Fake::with_cards(&["lan_a", "lan_b", "lab_port"]);
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (_, journal) = ran(&mut fake, &mut heard, &mut told, 2);
    assert!(
        journal.contains("<5>atomos-network-manager: not there: the card uplink\n"),
        "{journal}"
    );
    assert!(!journal.contains("<2>"), "{journal}");
}

#[test]
fn a_card_not_there_is_waited_for_while_udev_may_name_it() {
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut heard = Heard::default();
    let mut told = Told::default();
    let mut named = Named(vec![false, false, true]);
    let (_, journal) = ran_named(&mut fake, (&mut heard, &mut told, &mut named), 4);
    // Not ready while udev may still name the card, looked for every
    // second; ready once coldplug is over.
    assert_eq!(
        told.states,
        [
            "STATUS=waiting for udev to name 1 cards",
            "READY=1\nSTATUS=the kernel holds the network plan but for 1 things not there",
        ]
    );
    assert_eq!(
        heard.longest[..2],
        [Some(Duration::from_secs(1)), Some(Duration::from_secs(1))]
    );
    let waiting = journal
        .find("<6>atomos-network-manager: waiting for udev to name the card lab_port\n")
        .unwrap_or_else(|| panic!("{journal}"));
    let critical = journal
        .find("<2>atomos-network-manager: the card lab_port is not there")
        .unwrap_or_else(|| panic!("{journal}"));
    assert!(waiting < critical);
    assert_eq!(journal.matches("waiting for udev").count(), 1, "said once");
}

#[test]
fn udev_s_coldplug_is_over_a_grace_after_its_queue_empties_or_at_its_bound() {
    assert!(CARD_GRACE < UDEV_BOUND);
    let directory = tempfile::tempdir().expect("a directory");
    let queue = directory.path().join("queue");
    std::fs::write(&queue, "").expect("udev's queue");
    let mut udev = Udev::new(&queue, Duration::ZERO, UDEV_BOUND);
    assert!(!udev.over(), "events queued");
    std::fs::remove_file(&queue).expect("the queue emptied");
    assert!(udev.over(), "emptied, and no grace");
    let mut udev = Udev::new(&queue, UDEV_BOUND, UDEV_BOUND);
    assert!(!udev.over(), "within the grace");
    std::fs::write(&queue, "").expect("udev's queue");
    let mut udev = Udev::new(&queue, UDEV_BOUND, Duration::ZERO);
    assert!(udev.over(), "at its bound, the queue full or not");
}

#[test]
fn the_watchdog_s_time_passing_makes_no_pass() {
    let mut once = Fake::with_cards(&CARDS);
    ran(&mut once, &mut Heard::default(), &mut Told::default(), 1);
    let mut fake = Fake::with_cards(&CARDS);
    let mut heard = Heard {
        quiet: true,
        ..Heard::default()
    };
    let mut told = Told::watched(Duration::from_secs(10));
    ran(&mut fake, &mut heard, &mut told, 4);
    assert_eq!(
        told.states,
        [
            "READY=1\nSTATUS=the kernel holds the network plan",
            "WATCHDOG=1",
            "WATCHDOG=1",
            "WATCHDOG=1",
        ]
    );
    assert_eq!(fake.looks, once.looks, "converged, only systemd is told");
    // An announcement is looked at again.
    let mut heard = Heard::default();
    let mut told = Told::watched(Duration::from_secs(10));
    let mut again = Fake::with_cards(&CARDS);
    ran(&mut again, &mut heard, &mut told, 2);
    assert!(again.looks > once.looks);
}

#[test]
fn an_unreadable_answer_refuses_the_look_and_is_counted() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.undecodable = true;
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 2);
    assert_eq!(code, 0);
    for count in 1..=2 {
        assert!(
            journal.contains(&format!(
                "<3>atomos-network-manager: the kernel could not be read (unreadable answers \
                 since the start: {count}): the kernel's answer cannot be read as route netlink \
                 messages: an attribute of no known kind\n"
            )),
            "{journal}"
        );
    }
    assert!(told.states.iter().all(|state| !state.contains("READY")));
}

#[test]
fn a_watched_service_that_does_not_converge_waits_the_shorter_time() {
    let mut fake = refusing();
    let mut heard = Heard::default();
    let mut told = Told::watched(Duration::from_secs(6));
    ran(&mut fake, &mut heard, &mut told, 4);
    assert_eq!(
        heard.longest,
        [1, 2, 3].map(|seconds| Some(Duration::from_secs(seconds)))
    );
}

#[test]
fn a_refusal_and_a_conflict_are_said_once_each() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.add(
        "iot",
        atomos_network_manager::kernel::KernelKind::Dummy,
        None,
    );
    fake.refusing
        .insert("adding the rule of priority 1001".to_owned());
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (_, journal) = ran(&mut fake, &mut heard, &mut told, 3);
    assert_eq!(
        journal
            .matches(
                "<3>atomos-network-manager: the kernel refused adding the rule of priority \
                 1001: Input/output error (os error 5)\n"
            )
            .count(),
        1,
        "{journal}"
    );
    assert_eq!(
        journal
            .matches("<4>atomos-network-manager: the link iot is declared")
            .count(),
        1,
        "{journal}"
    );
    assert_eq!(
        told.states,
        ["STATUS=1 writes refused, 1 conflicts, 1 waiting"]
    );
}

#[test]
fn an_unreadable_kernel_is_said_and_looked_at_again() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.unreadable = true;
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 2);
    assert_eq!(code, 0);
    assert_eq!(
        journal,
        "<3>atomos-network-manager: the kernel could not be read: the route netlink socket \
         failed: Input/output error (os error 5)\n"
            .repeat(2)
    );
    assert_eq!(heard.longest, [Some(Duration::from_secs(1))]);
}

#[test]
fn announcements_that_cannot_be_waited_for_end_the_service() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut heard = Heard {
        failing: true,
        ..Heard::default()
    };
    let mut told = Told::default();
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 5);
    assert_eq!(code, 1);
    assert!(
        journal.ends_with(
            "<3>atomos-network-manager: the kernel's announcements cannot be waited for, and \
             the network is no longer kept: the route netlink socket failed: Bad file \
             descriptor (os error 9)\n"
        ),
        "{journal}"
    );
}

#[test]
fn a_plan_that_cannot_be_read_ends_the_service() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("network-plan.json");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        udev_queue: &directory.path().join("queue"),
    };
    let mut journal = Vec::new();
    assert_eq!(
        serve(places, &mut Told::default(), &mut journal, Some(1)),
        1
    );
    assert_eq!(
        String::from_utf8(journal).expect("words"),
        format!(
            "<3>atomos-network-manager: the network plan {} cannot be read: No such file or \
             directory (os error 2)\n",
            path.display()
        )
    );
    std::fs::write(&path, "{}\n").expect("a plan");
    let mut journal = Vec::new();
    assert_eq!(
        serve(places, &mut Told::default(), &mut journal, Some(1)),
        1
    );
    let journal = String::from_utf8(journal).expect("words");
    assert!(
        journal.starts_with(
            "<3>atomos-network-manager: the network plan is not one: it is no JSON of a plan's \
             form: missing field `machine`"
        ),
        "{journal}"
    );
}
