// SPDX-License-Identifier: Apache-2.0

//! The service whole (decision 0202), on a machine's sysfs in a test's
//! directory and its socket: the row of the profile kept written before it
//! is ready, a person's choice written, kept and sent to the subscribers,
//! a hold that lasts as long as its call, a choice that ends every hold,
//! the low battery's hold placed at 20 % on battery and ended on mains
//! (P-5, Q-631), every caller but root and the person in front of the
//! machine refused a change -- the same person's session from afar, a job
//! of cron's and a connection whose process ended among them --, and the
//! empty battery's power-off (roadmap M22.73) -- held, said before, asked
//! of a systemd manager the test plays on a system bus of its own, called
//! off by power connected or a reading that is not empty, asked again where
//! refused, and where the bus is silent said at once at the highest
//! priority and asked again until it answers (decision 0327). The kernel's
//! announcements come on a stream the test holds, and its end ends the
//! service; and the socket is the test's, bound and handed as systemd's
//! socket unit hands it (roadmap M12.50). systemd's word to stop, a
//! signal, is the case of a program of its own (tests/stop.rs).

mod common;

use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_journal::notify::Told;
use atomos_json::{Map, Value, json};
use atomos_power::interface::{LONGEST, NOT_HELD, NOT_OFFERED};
use atomos_power::program::{Error, Kernel, Pace, Places, SOCKET, SUPPLIES, serve};
use atomos_power::server::{PER_USER, reserving};
use atomos_syscall::net::netlink::uevent::Announcement;
use atomos_testkit::peers::Written;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::{Call, Reply};
use tempfile::TempDir;

use common::manager::{Answer, Called, JOB, Manager, NEXT, REFUSAL, Silent};

/// A service started on a test's directories.
struct Service {
    /// The machine's directory: its sysfs, logind's records and the
    /// control groups, its kept profile.
    root: TempDir,
    /// The socket's directory.
    run: atomos_testkit::shallow::Directory,
    announce: UnixStream,
    /// systemd, as the service tells it.
    told: Told,
    running: JoinHandle<(u8, String)>,
}

/// The kernel's announcements, as the test sends them on `heard`.
fn kernel(heard: OwnedFd) -> Kernel {
    Kernel::over(heard, atomos_testkit::uevent::played)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A stream pair: the test's end, and the service's.
fn pair() -> (UnixStream, OwnedFd) {
    let (ours, theirs) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (ours, OwnedFd::from(theirs))
}

/// The socket systemd's socket unit listens on, bound in `run` by the
/// name the machine's has, as the unit hands it.
fn listening(run: &Path) -> OwnedFd {
    let name = Path::new(SOCKET)
        .file_name()
        .unwrap_or_else(|| panic!("{SOCKET} names no file"));
    OwnedFd::from(
        UnixListener::bind(run.join(name))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// The places of a service on `root`, systemd's manager at `manager`.
fn places(root: &Path, manager: String) -> Places {
    Places {
        sysfs: root.join("sys"),
        peers: roots(root),
        remembered: root.join("state/profile"),
        manager,
    }
}

/// logind's records and the control groups of the machine at `root`.
fn roots(root: &Path) -> atomos_peer::Roots {
    let written = written(root);
    atomos_peer::Roots {
        groups: written.groups,
        users: written.users,
        sessions: written.sessions,
    }
}

/// Where the machine at `root` keeps logind's records and the control
/// groups, made where they are not there.
fn written(root: &Path) -> Written {
    atomos_testkit::peers::written(&root.join("peers"), (0, 0), &[], None)
}

/// logind's record of the person's desktop session `c1` on the first seat,
/// opened at the machine, in `state`.
fn desktop(state: &str) -> String {
    seated("seat0", state)
}

/// logind's record of a desktop session on `seat`, opened at the machine,
/// in `state`.
fn seated(seat: &str, state: &str) -> String {
    format!("CLASS=user\nSERVICE=atomos-desktop\nLEADER=7\nSTATE={state}\nSEAT={seat}\nREMOTE=0\n")
}

/// The test's process, the service's every caller, put in the group
/// `group` alone; every group it was in before emptied.
fn moved(root: &Path, group: &str) {
    let written = written(root);
    let pid = std::process::id();
    for scope in ["c1", "c4"] {
        let path = format!("/user.slice/user-{}.slice/session-{scope}.scope", uid(root));
        if written.groups.join(path.trim_start_matches('/')).exists() {
            atomos_testkit::peers::listed(&written, &path, &[]);
        }
    }
    atomos_testkit::peers::listed(&written, group, &[pid]);
}

/// The user the test runs as.
fn uid(root: &Path) -> u32 {
    std::fs::metadata(root)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .uid()
}

/// A pace that looks at the supplies each `look` while a battery charges or
/// discharges, writes a setting that did not take again only after a
/// test's wait for an answer, and trusts every rate at once.
fn slow(look: Duration) -> Pace {
    Pace {
        look,
        retry: Timeout::Answer.duration(),
        patience: Timeout::Answer.duration(),
        hold: Timeout::Answer.duration(),
        again: Timeout::Answer.duration(),
        answer: Timeout::Answer.duration(),
        distrust: Duration::ZERO,
    }
}

/// The service started on the machine `make` lays out, the test's process
/// in the session in front, its supplies looked at again each `look` while
/// a battery charges or discharges; returned once it says it is ready.
fn started(make: impl FnOnce(&Path), look: Duration) -> Service {
    paced(make, slow(look))
}

/// The service started on the machine `make` lays out at `pace`, the
/// test's process in the session in front, and no systemd manager
/// listening; returned once it says it is ready.
fn paced(make: impl FnOnce(&Path), pace: Pace) -> Service {
    served(make, pace, nowhere())
}

/// An address where no system bus listens.
fn nowhere() -> String {
    "unix:path=/nonexistent/dbus/system_bus_socket".to_owned()
}

/// The service started on the machine `make` lays out at `pace`, the
/// test's process in the session in front, systemd's manager at
/// `manager`; returned once it says it is ready.
fn served(make: impl FnOnce(&Path), pace: Pace, manager: String) -> Service {
    supervised(make, pace, manager, None)
}

/// The service started as by [`served`], systemd's watchdog waiting
/// `watchdog` where it watches.
fn supervised(
    make: impl FnOnce(&Path),
    pace: Pace,
    manager: String,
    watchdog: Option<Duration>,
) -> Service {
    let root = common::directory();
    // The socket is bound by its path, which an address holds only 107
    // bytes of: a shallow directory, wherever the checkout lies (§5d rule
    // 31).
    let run = atomos_testkit::shallow::directory("power")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    make(&root.path().join("sys"));
    // The person in front: the test's process in their desktop session,
    // on the first seat, in the foreground.
    let user = uid(root.path());
    let peers = written(root.path());
    std::fs::write(
        peers.users.join(user.to_string()),
        "STATE=active\nDISPLAY=c1\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::peers::session(
        &peers,
        "c1",
        user,
        &desktop("active"),
        &[std::process::id()],
    );
    std::fs::create_dir_all(root.path().join("state"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let places = places(root.path(), manager);
    let socket = listening(run.path());
    let (announce, heard) = pair();
    let told = watchdog.map_or_else(Told::default, Told::watched);
    let mut telling = told.clone();
    let running = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let kernel = kernel(heard);
        let code = serve(
            &places,
            Ok(socket),
            &mut telling,
            Ok(kernel),
            &mut journal,
            pace,
            &[],
        );
        (code, String::from_utf8_lossy(&journal).into_owned())
    });
    let first = told
        .awaited_where("a first state", Timeout::Start.duration(), |states| {
            !states.is_empty()
        })
        .unwrap_or_else(|error| panic!("the service said nothing: {}", atomos_error::said(&error)));
    assert_eq!(first[0], "READY=1");
    Service {
        root,
        run,
        announce,
        told,
        running,
    }
}

impl Service {
    /// A client of the service.
    fn client(&self) -> Client {
        Client::connect(
            &self.run.path().join("de.ts13.atomos.Power"),
            LONGEST * 16,
            Timeout::Answer.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The machine's sysfs.
    fn sysfs(&self) -> PathBuf {
        self.root.path().join("sys")
    }

    /// The kernel's announcement that a supply changed.
    fn announce(&mut self) {
        self.announce
            .write_all(
                b"change@/devices/LNXSYSTM:00/ACPI0003:00/power_supply/AC\0ACTION=change\0\
                  DEVPATH=/devices/LNXSYSTM:00/ACPI0003:00/power_supply/AC\0\
                  SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=AC\0SEQNUM=4211\0",
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// The service ended, as the kernel's announcements end: its status and
    /// what it said, systemd told it stops.
    fn stopped(self) -> (u8, String) {
        drop(self.announce);
        let said = self
            .running
            .join()
            .unwrap_or_else(|_| panic!("the service's thread panicked"));
        assert_eq!(self.told.states(), ["READY=1", "STOPPING=1"]);
        said
    }
}

/// `method` of `de.ts13.atomos.Power` called with `parameters`, with `more`.
fn call(method: &str, parameters: &Value, more: bool) -> Call {
    let Value::Object(parameters) = parameters.clone() else {
        unreachable!("every test hands an object")
    };
    let mut call = Call::new(&format!("de.ts13.atomos.Power.{method}"), parameters);
    call.more = more;
    call
}

/// The next reply `client` receives.
fn received(client: &mut Client) -> Reply {
    client
        .receive(Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reply
}

/// The reply to `call`.
fn asked(client: &mut Client, call: &Call) -> Reply {
    client
        .call(call, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reply
}

/// The state a reply carries.
fn state(reply: &Reply) -> &Value {
    assert_eq!(reply.error, None, "{reply:?}");
    &reply.parameters["state"]
}

/// The energy-performance preference of the laptop's first policy.
fn preference(sysfs: &Path) -> String {
    common::read(
        sysfs,
        "devices/system/cpu/cpufreq/policy0/energy_performance_preference",
    )
}

#[test]
fn a_person_s_choice_is_written_kept_and_sent_to_every_subscriber() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    assert_eq!(preference(&service.sysfs()), "balance_performance");
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert!(first.continues);
    assert_eq!(
        state(&first),
        &json!({
            "defaults": true,
            "profile": "balanced",
            "chosen": "balanced",
            "profiles": ["power-saver", "balanced", "performance"],
            "holds": [],
            "lowBattery": false,
            "poweringOff": false,
            "degraded": [],
            "mains": true,
            "outside": true,
            "battery": {"percent": 64, "charging": true, "held": false},
            "unmet": [],
        })
    );
    let mut person = service.client();
    let chosen = asked(
        &mut person,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    assert_eq!(chosen, Reply::new(Map::new()));
    assert_eq!(preference(&service.sysfs()), "performance");
    assert_eq!(
        common::read(&service.sysfs(), "firmware/acpi/platform_profile"),
        "performance"
    );
    assert_eq!(
        common::read(service.root.path(), "state/profile"),
        "performance"
    );
    let changed = received(&mut subscriber);
    assert!(changed.continues);
    assert_eq!(state(&changed)["profile"], "performance");
    assert_eq!(state(&changed)["chosen"], "performance");
    // The same profile chosen again changes nothing that is sent.
    asked(
        &mut person,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    let read = asked(&mut person, &call("GetState", &json!({}), false));
    assert!(!read.continues);
    assert_eq!(state(&read)["profile"], "performance");
    let (code, journal) = service.stopped();
    assert_eq!(code, 1);
    // The test's sysfs is a directory of plain files, whose platform
    // profile epoll refuses to wait for, as no kernel's attribute: said once.
    assert!(
        journal.starts_with(
            "<6>atomos-power: 4 frequency policies (intel_pstate), 4 processors with a bias, a \
             platform profile of low-power, balanced, performance; it offers power-saver, \
             balanced, performance\n<4>atomos-power: the firmware's platform profile cannot be \
             waited for, and is read at each wakeup alone: the kernel refused the event loop's \
             epoll_ctl: Operation not permitted (os error 1)\n<6>atomos-power: performance is in \
             force, on mains, the battery at 64 %, charging: 13 of 13 settings read back as \
             written\n"
        ),
        "{journal}"
    );
    assert!(
        journal.ends_with("<3>atomos-power: the kernel's announcements ended\n"),
        "{journal}"
    );
}

#[test]
fn the_profile_kept_is_written_at_the_start() {
    let service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::write(
                sysfs.parent().unwrap_or(sysfs),
                "state/profile",
                "power-saver\n",
            );
        },
        Timeout::Answer.duration(),
    );
    assert_eq!(preference(&service.sysfs()), "power");
    let mut client = service.client();
    assert_eq!(
        state(&asked(&mut client, &call("GetState", &json!({}), false)))["chosen"],
        "power-saver"
    );
    let (code, _) = service.stopped();
    assert_eq!(code, 1);
}

#[test]
fn a_hold_lasts_as_long_as_its_call_and_power_saver_wins() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut subscriber = service.client();
    asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    let mut game = service.client();
    let held = asked(
        &mut game,
        &call(
            "HoldProfile",
            &json!({"profile": "performance", "application": "org.example.Game", "reason": "a game runs"}),
            true,
        ),
    );
    assert!(held.continues);
    assert_eq!(preference(&service.sysfs()), "performance");
    // The holder's user is not told: anyone may read the state.
    assert_eq!(
        state(&received(&mut subscriber))["holds"],
        json!([{"profile": "performance", "application": "org.example.Game", "reason": "a game runs"}])
    );
    let mut build = service.client();
    asked(
        &mut build,
        &call(
            "HoldProfile",
            &json!({"profile": "power-saver", "application": "org.example.Build", "reason": "on a train"}),
            true,
        ),
    );
    assert_eq!(state(&received(&mut subscriber))["profile"], "power-saver");
    assert_eq!(preference(&service.sysfs()), "power");
    // The saver's program ends: its hold with it, and performance is held.
    drop(build);
    assert_eq!(state(&received(&mut subscriber))["profile"], "performance");
    drop(game);
    let released = received(&mut subscriber);
    assert_eq!(state(&released)["profile"], "balanced");
    assert_eq!(state(&released)["holds"], json!([]));
    assert_eq!(preference(&service.sysfs()), "balance_performance");
    service.stopped();
}

#[test]
fn a_person_s_choice_ends_every_hold_and_tells_its_holder() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut game = service.client();
    asked(
        &mut game,
        &call(
            "HoldProfile",
            &json!({"profile": "performance", "application": "org.example.Game", "reason": "a game runs"}),
            true,
        ),
    );
    let mut person = service.client();
    asked(
        &mut person,
        &call("SetProfile", &json!({"profile": "power-saver"}), false),
    );
    let ended = received(&mut game);
    assert_eq!(ended, Reply::new(Map::new()));
    assert!(!ended.continues);
    // The connection goes on, and may call again.
    let read = asked(&mut game, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["holds"], json!([]));
    assert_eq!(state(&read)["profile"], "power-saver");
    service.stopped();
}

#[test]
fn the_low_battery_holds_power_saver_until_the_machine_is_on_mains() {
    let mut service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::mains(sysfs, false);
            common::battery(sysfs, "BAT0", "Discharging", 25_000_000);
        },
        Timeout::Answer.duration(),
    );
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&first)["lowBattery"], false);
    assert_eq!(state(&first)["mains"], false);
    // Balanced on battery leans to saving.
    assert_eq!(preference(&service.sysfs()), "balance_power");
    common::battery(&service.sysfs(), "BAT0", "Discharging", 10_000_000);
    service.announce();
    let low = received(&mut subscriber);
    assert_eq!(state(&low)["lowBattery"], true);
    assert_eq!(state(&low)["profile"], "power-saver");
    assert_eq!(state(&low)["chosen"], "balanced");
    assert_eq!(
        state(&low)["battery"],
        json!({"percent": 20, "charging": false, "held": false})
    );
    assert_eq!(preference(&service.sysfs()), "power");
    common::mains(&service.sysfs(), true);
    common::battery(&service.sysfs(), "BAT0", "Charging", 10_000_000);
    service.announce();
    let mains = received(&mut subscriber);
    assert_eq!(state(&mains)["lowBattery"], false);
    assert_eq!(state(&mains)["profile"], "balanced");
    assert_eq!(preference(&service.sysfs()), "balance_performance");
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(
            "<5>atomos-power: on battery, the battery at 20 %: power-saver is held until the \
             machine is on mains\n"
        ),
        "{journal}"
    );
    assert!(
        journal.contains(
            "<6>atomos-power: on mains again: the low battery's hold of power-saver ended\n"
        ),
        "{journal}"
    );
}

#[test]
fn on_battery_the_supplies_are_looked_at_without_an_announcement() {
    let service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::mains(sysfs, false);
            common::battery(sysfs, "BAT0", "Discharging", 25_000_000);
        },
        Duration::from_millis(50),
    );
    let mut subscriber = service.client();
    asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    common::battery(&service.sysfs(), "BAT0", "Discharging", 5_000_000);
    let low = received(&mut subscriber);
    assert_eq!(state(&low)["lowBattery"], true);
    assert_eq!(state(&low)["battery"]["percent"], 10);
    service.stopped();
}

/// Verifies: R21.4 -- the time left said as the gauge's distrust of a
/// start, a plug and an unplug ends, by that end alone: the look is an
/// hour away. Technique: state transitions over the service's own sysfs
/// tree. Oracle: the times worked out by hand -- 23.75 Wh above 2.5 % at
/// 10 W, 2.375 h; 25 Wh to full at 20 W, 1.25 h -- and `UPower`'s
/// distrust, no time before it ends.
#[test]
fn the_time_left_is_said_as_the_gauge_trusts_the_rate_again() {
    let mut service = paced(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::mains(sysfs, false);
            common::flowing(sysfs, "BAT0", "Discharging", 25_000_000, 10_000_000);
        },
        Pace {
            distrust: Duration::from_millis(250),
            ..slow(Duration::from_hours(1))
        },
    );
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    // The start's distrust may have ended before the call came; where it
    // had not, the time follows by itself.
    let mut started = state(&first)["battery"].clone();
    if started.get("toEmpty").is_none() {
        assert_eq!(
            started,
            json!({"percent": 50, "charging": false, "held": false})
        );
        started = state(&received(&mut subscriber))["battery"].clone();
    }
    assert_eq!(
        started,
        json!({"percent": 50, "charging": false, "held": false, "toEmpty": 8_550})
    );
    common::mains(&service.sysfs(), true);
    common::flowing(&service.sysfs(), "BAT0", "Charging", 25_000_000, 20_000_000);
    service.announce();
    let plugged = received(&mut subscriber);
    assert_eq!(
        state(&plugged)["battery"],
        json!({"percent": 50, "charging": true, "held": false})
    );
    let charging = received(&mut subscriber);
    assert_eq!(
        state(&charging)["battery"],
        json!({"percent": 50, "charging": true, "held": false, "toFull": 4_500})
    );
    common::mains(&service.sysfs(), false);
    common::flowing(
        &service.sysfs(),
        "BAT0",
        "Discharging",
        25_000_000,
        10_000_000,
    );
    service.announce();
    let unplugged = received(&mut subscriber);
    assert_eq!(
        state(&unplugged)["battery"],
        json!({"percent": 50, "charging": false, "held": false})
    );
    let discharging = received(&mut subscriber);
    assert_eq!(
        state(&discharging)["battery"],
        json!({"percent": 50, "charging": false, "held": false, "toEmpty": 8_550})
    );
    service.stopped();
}

/// Verifies: R21.4 -- the time to full follows a charge the firmware does
/// not announce. Technique: example, the battery's file changed and no
/// announcement made. Oracle: the time worked out by hand, 15 Wh to full
/// at 20 W, 0.75 h.
#[test]
fn while_a_battery_charges_on_mains_the_supplies_are_looked_at_without_an_announcement() {
    let service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::flowing(sysfs, "BAT0", "Charging", 25_000_000, 20_000_000);
        },
        Duration::from_millis(50),
    );
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&first)["battery"]["toFull"], 4_500);
    common::flowing(&service.sysfs(), "BAT0", "Charging", 35_000_000, 20_000_000);
    let later = received(&mut subscriber);
    assert_eq!(state(&later)["mains"], true);
    assert_eq!(state(&later)["battery"]["toFull"], 2_700);
    service.stopped();
}

#[test]
fn a_caller_not_in_front_of_the_machine_may_read_and_not_change() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let user = uid(service.root.path());
    // The person's session switched away from: another is in front.
    atomos_testkit::peers::session(
        &written(service.root.path()),
        "c1",
        user,
        &desktop("online"),
        &[std::process::id()],
    );
    let mut client = service.client();
    let refused = asked(
        &mut client,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    let held = asked(
        &mut client,
        &call(
            "HoldProfile",
            &json!({"profile": "performance", "application": "a", "reason": "b"}),
            true,
        ),
    );
    if user == 0 {
        // Root may always.
        assert_eq!(refused.error, None);
        assert!(held.continues);
    } else {
        assert_eq!(
            refused.error.as_deref(),
            Some("org.varlink.service.PermissionDenied")
        );
        assert_eq!(
            held.error.as_deref(),
            Some("org.varlink.service.PermissionDenied")
        );
        assert_eq!(preference(&service.sysfs()), "balance_performance");
        assert_eq!(
            state(&asked(&mut client, &call("GetState", &json!({}), false)))["profile"],
            "balanced"
        );
    }
    service.stopped();
}

/// Verifies: REQ-PERM-170. Technique: partition. Oracle: specification.
///
/// Only root and the person in front of the machine change the profile;
/// the same person's session from afar (SSH), a job of cron's and a
/// process of no session may read and not change, while an app of the
/// person's own manager changes it as their display session's (decision
/// 0202 as amended 2026-12-23, polkit's `allow_active`): breakers -- the
/// test's process, the service's caller, moved into each place while the
/// person sits in front --, each with the control of the same call from
/// the session in front, judged by logind's records (systemd 263) and
/// polkit's placement of a subject.
#[test]
fn the_person_s_session_from_afar_and_a_job_of_cron_s_are_refused_a_change() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let root = service.root.path();
    let user = uid(root);
    let ssh = "CLASS=user\nSERVICE=sshd\nLEADER=8\nSTATE=active\nREMOTE=1\n";
    let manager = format!(
        "/user.slice/user-{user}.slice/user@{user}.service/app.slice/app-org.atomos.Settings.service"
    );
    let places = [
        (
            format!("/user.slice/user-{user}.slice/session-c4.scope"),
            false,
        ),
        ("/system.slice/cron.service".to_owned(), false),
        ("/system.slice/atomos-power.service".to_owned(), false),
        (manager, true),
        (
            format!("/user.slice/user-{user}.slice/session-c1.scope"),
            true,
        ),
    ];
    let mut client = service.client();
    let mut chosen = "balanced";
    for (place, admitted) in places {
        atomos_testkit::peers::session(&written(root), "c4", user, ssh, &[]);
        moved(root, &place);
        let wanted = if chosen == "performance" {
            "power-saver"
        } else {
            "performance"
        };
        let reply = asked(
            &mut client,
            &call("SetProfile", &json!({"profile": wanted}), false),
        );
        if admitted || user == 0 {
            assert_eq!(reply, Reply::new(Map::new()), "{place}");
            chosen = wanted;
        } else {
            assert_eq!(
                reply.error.as_deref(),
                Some("org.varlink.service.PermissionDenied"),
                "{place}"
            );
        }
        assert_eq!(
            state(&asked(&mut client, &call("GetState", &json!({}), false)))["profile"],
            chosen,
            "{place}"
        );
        atomos_testkit::peers::listed(&written(root), &place, &[]);
    }
    let (_, journal) = service.stopped();
    if user != 0 {
        // Said with why: from afar, and of the system's.
        let refused = format!(
            "a change of uid {user} was refused: process {} of user {user} is admitted by none \
             of the rules: not user 0; ",
            std::process::id()
        );
        for why in [
            "its session c4 is not in front: active, on no seat, opened from afar",
            "in no session polkitd places it in",
        ] {
            assert!(
                journal.contains(&format!("{refused}{why}")),
                "{why}: {journal}"
            );
        }
    }
}

/// Verifies: REQ-PERM-149, REQ-PERM-170. Technique: partition. Oracle: specification.
///
/// The person in front of any seat changes the profile -- the second seat
/// as the first, while another person sits in front of the first --, and a
/// person behind at either seat, their session switched away from, may
/// read and not change (decision 0202 as amended 2026-12-23 and 2026-12-28:
/// a person at the second seat is as present as one at the first, the
/// coordinator's ruling): the test's process in its desktop session, whose
/// record is moved between the seats and the foreground, judged by
/// logind's records (systemd 263).
#[test]
fn the_person_in_front_of_any_seat_changes_and_one_behind_at_either_does_not() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let root = service.root.path();
    let user = uid(root);
    // Another person in front of the first seat.
    atomos_testkit::peers::session(
        &written(root),
        "c2",
        user.wrapping_add(1),
        &seated("seat0", "active"),
        &[],
    );
    let seats = [
        ("seat1", "active", true),
        ("seat1", "online", false),
        ("seat0", "online", false),
        ("seat0", "active", true),
    ];
    let mut client = service.client();
    let mut chosen = "balanced";
    for (seat, held, admitted) in seats {
        atomos_testkit::peers::session(
            &written(root),
            "c1",
            user,
            &seated(seat, held),
            &[std::process::id()],
        );
        let wanted = if chosen == "performance" {
            "power-saver"
        } else {
            "performance"
        };
        let reply = asked(
            &mut client,
            &call("SetProfile", &json!({"profile": wanted}), false),
        );
        if admitted || user == 0 {
            assert_eq!(reply, Reply::new(Map::new()), "{seat} {held}");
            chosen = wanted;
        } else {
            assert_eq!(
                reply.error.as_deref(),
                Some("org.varlink.service.PermissionDenied"),
                "{seat} {held}"
            );
        }
        assert_eq!(
            state(&asked(&mut client, &call("GetState", &json!({}), false)))["profile"],
            chosen,
            "{seat} {held}"
        );
    }
    let (_, journal) = service.stopped();
    if user != 0 {
        // Said with why: nobody of the person's in front.
        let refused = format!(
            "a change of uid {user} was refused: process {} of user {user} is admitted by none \
             of the rules: not user 0; no session of user {user}'s is in front of a seat",
            std::process::id()
        );
        assert!(journal.contains(&refused), "{journal}");
    }
}

#[test]
fn what_the_hardware_does_not_offer_and_balanced_are_refused() {
    let service = started(
        |sysfs| {
            common::write(sysfs, "firmware/acpi/platform_profile", "balanced\n");
            common::write(
                sysfs,
                "firmware/acpi/platform_profile_choices",
                "quiet balanced\n",
            );
        },
        Timeout::Answer.duration(),
    );
    let mut client = service.client();
    let not_offered = asked(
        &mut client,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    assert_eq!(not_offered.error.as_deref(), Some(NOT_OFFERED));
    assert_eq!(not_offered.parameters["profile"], "performance");
    let not_held = asked(
        &mut client,
        &call(
            "HoldProfile",
            &json!({"profile": "balanced", "application": "a", "reason": "b"}),
            true,
        ),
    );
    assert_eq!(not_held.error.as_deref(), Some(NOT_HELD));
    assert!(!not_held.continues);
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["profiles"], json!(["power-saver", "balanced"]));
    assert_eq!(state(&read)["battery"], Value::Null);
    service.stopped();
}

#[test]
fn a_setting_the_hardware_does_not_take_is_said_and_carried() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let sysfs = service.sysfs();
    // After the knobs were found: a preference that reads back nothing of
    // what it is written, as a firmware that keeps its own, and a platform
    // profile that cannot be written at all.
    let preference = sysfs.join("devices/system/cpu/cpufreq/policy0/energy_performance_preference");
    std::fs::remove_file(&preference)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::os::unix::fs::symlink("/dev/null", &preference)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let platform = sysfs.join("firmware/acpi/platform_profile");
    std::fs::remove_file(&platform)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::create_dir(&platform).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut client = service.client();
    asked(
        &mut client,
        &call("SetProfile", &json!({"profile": "power-saver"}), false),
    );
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(
        state(&read)["unmet"],
        json!([
            {
                "place": "devices/system/cpu/cpufreq/policy0/energy_performance_preference",
                "wanted": "power",
                "read": "",
            },
            {"place": "firmware/acpi/platform_profile", "wanted": "low-power", "read": null},
        ])
    );
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(
            "<6>atomos-power: power-saver is in force, on mains, the battery at 64 %, charging: \
             11 of 13 settings read back as written\n<4>atomos-power: \
             devices/system/cpu/cpufreq/policy0/energy_performance_preference was set to power \
             and reads \n<4>atomos-power: firmware/acpi/platform_profile could not be set to \
             low-power: Is a directory (os error 21)\n"
        ),
        "{journal}"
    );
}

#[test]
fn a_kept_profile_that_cannot_be_read_or_kept_is_said() {
    let service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            let root = sysfs.parent().unwrap_or(sysfs);
            // The kept profile a directory: it can be neither read nor
            // replaced.
            std::fs::create_dir_all(root.join("state/profile/x"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        },
        Timeout::Answer.duration(),
    );
    let mut client = service.client();
    asked(
        &mut client,
        &call("SetProfile", &json!({"profile": "power-saver"}), false),
    );
    let (_, journal) = service.stopped();
    let lines: Vec<&str> = journal.lines().collect();
    assert!(
        lines.iter().any(|line| line
            .starts_with("<4>atomos-power: the profile chosen last could not be read from ")
            && line
                .ends_with("state/profile, and balanced is taken: Is a directory (os error 21)")),
        "{journal}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with(
            "<4>atomos-power: the profile chosen, power-saver, could not be kept at "
        )),
        "{journal}"
    );
}

#[test]
fn a_kept_profile_of_no_name_is_said_and_balanced_taken() {
    let service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::write(sysfs.parent().unwrap_or(sysfs), "state/profile", "turbo\n");
        },
        Timeout::Answer.duration(),
    );
    assert_eq!(preference(&service.sysfs()), "balance_performance");
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(
            "state/profile names no profile, and balanced is taken: \"turbo\" is no power \
             profile: power-saver, balanced or performance\n"
        ),
        "{journal}"
    );
}

#[test]
fn a_supply_that_cannot_be_read_is_said_and_passed_over() {
    let mut service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::write(
                sysfs,
                "class/power_supply/odd/uevent",
                "POWER_SUPPLY_TYPE\n",
            );
        },
        Timeout::Answer.duration(),
    );
    // Read again twice while it stays so, then once read and broken
    // again: said once, and again after.
    // Each call answered after the announcement before it was read.
    let mut client = service.client();
    service.announce();
    asked(&mut client, &call("GetState", &json!({}), false));
    service.announce();
    asked(&mut client, &call("GetState", &json!({}), false));
    common::write(
        &service.sysfs(),
        "class/power_supply/odd/uevent",
        "POWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SCOPE=Device\n",
    );
    service.announce();
    asked(&mut client, &call("GetState", &json!({}), false));
    common::write(
        &service.sysfs(),
        "class/power_supply/odd/uevent",
        "POWER_SUPPLY_TYPE\n",
    );
    service.announce();
    asked(&mut client, &call("GetState", &json!({}), false));
    let (_, journal) = service.stopped();
    let line =
        "<4>atomos-power: the power supply odd could not be understood: line 1 is no KEY=value\n";
    assert_eq!(journal.matches(line).count(), 2, "{journal}");
}

#[test]
fn calls_the_interface_refuses_are_answered_or_said() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut client = service.client();
    let unknown = asked(&mut client, &call("Overclock", &json!({}), false));
    assert_eq!(
        unknown.error.as_deref(),
        Some("org.varlink.service.MethodNotFound")
    );
    let info = asked(
        &mut client,
        &Call::new("org.varlink.service.GetInfo", Map::new()),
    );
    assert_eq!(info.parameters["product"], "atomos-power");
    assert_eq!(info.parameters["vendor"], "atomos");
    assert_eq!(info.parameters["version"], atomos_version::STATED);
    assert_eq!(info.parameters["url"], "https://atomos.ts13.de");
    assert_eq!(
        info.parameters["interfaces"],
        json!(["org.varlink.service", "de.ts13.atomos.Power"])
    );
    // A refused call that wants no reply is said, not answered.
    let mut oneway = call("SetProfile", &json!({"profile": "turbo"}), false);
    oneway.oneway = true;
    client
        .send(&oneway, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A choice that wants no reply is made.
    let mut chosen = call("SetProfile", &json!({"profile": "power-saver"}), false);
    chosen.oneway = true;
    client
        .send(&chosen, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["profile"], "power-saver");
    // A subscription without more is the state once.
    let once = asked(&mut client, &call("Subscribe", &json!({}), false));
    assert!(!once.continues);
    asked(&mut client, &call("GetState", &json!({}), false));
    // A reply where calls are answered ends the connection.
    let mut wrong = UnixStream::connect(service.run.path().join("de.ts13.atomos.Power"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    wrong
        .write_all(b"{\"parameters\":{}}\0")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut wrong = Client::over(wrong, LONGEST);
    assert!(wrong.receive(Timeout::Answer.duration()).is_err());
    let (_, journal) = service.stopped();
    assert!(
        journal.contains("was refused: org.varlink.service.InvalidParameter (profile)\n"),
        "{journal}"
    );
    assert!(
        journal.contains("was ended: it sent a reply where calls are answered\n"),
        "{journal}"
    );
}

#[test]
fn a_user_s_connections_past_its_share_are_ended_at_once() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut held: Vec<Client> = (0..PER_USER.get()).map(|_| service.client()).collect();
    for client in &mut held {
        asked(client, &call("GetState", &json!({}), false));
    }
    let mut past = service.client();
    assert!(
        past.call(
            &call("GetState", &json!({}), false),
            Vec::new(),
            Timeout::Answer.duration()
        )
        .is_err()
    );
    drop(held);
    let user = uid(service.root.path());
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(&format!(
            "<4>[connection-closed-as-it-came] {SOCKET}: a connection was closed as it came, 1 \
             time(s) in a row: the user is counted at the most connections allowed, {PER_USER} (user {user})\n"
        )),
        "{journal}"
    );
}

#[test]
fn a_subscriber_too_far_behind_is_cut_off() {
    let mut service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut slow = service.client();
    asked(&mut slow, &call("Subscribe", &json!({}), true));
    let mut person = service.client();
    // Ten holds, each with a long reason, make every state long.
    let reason = "a long build of many parts, ".repeat(9);
    let holders: Vec<Client> = (0..10)
        .map(|_| {
            let mut holder = service.client();
            asked(
                &mut holder,
                &call(
                    "HoldProfile",
                    &json!({"profile": "performance", "application": "build", "reason": reason}),
                    true,
                ),
            );
            holder
        })
        .collect();
    // Every plug and unplug changes the state; the slow subscriber reads
    // none. The supply, not choices: a choice is kept, made lasting on the
    // disk each time.
    for index in 0..400 {
        let online = index % 2 == 0;
        common::mains(&service.sysfs(), online);
        common::battery(
            &service.sysfs(),
            "BAT0",
            if online { "Charging" } else { "Discharging" },
            32_000_000,
        );
        service.announce();
        asked(&mut person, &call("GetState", &json!({}), false));
    }
    drop(holders);
    let (_, journal) = service.stopped();
    assert!(
        journal.contains("was ended: its subscriber was more than 65536 bytes behind\n"),
        "{journal}"
    );
}

#[test]
fn a_hold_whose_connection_cannot_be_answered_ends() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut subscriber = service.client();
    asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    let mut deaf = UnixStream::connect(service.run.path().join("de.ts13.atomos.Power"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // It reads nothing more: what is sent to it fails.
    deaf.shutdown(std::net::Shutdown::Read)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut bytes = call(
        "HoldProfile",
        &json!({"profile": "performance", "application": "a", "reason": "b"}),
        true,
    )
    .json();
    bytes.push(0);
    deaf.write_all(&bytes)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The hold is placed, and ended once its reply cannot be sent.
    let mut seen = Vec::new();
    loop {
        let reply = received(&mut subscriber);
        seen.push(state(&reply)["profile"].clone());
        if seen.len() >= 2 {
            break;
        }
    }
    assert_eq!(seen, [json!("performance"), json!("balanced")]);
    let (_, journal) = service.stopped();
    assert!(
        journal.contains("was ended: the connection's socket failed: Broken pipe (os error 32)\n"),
        "{journal}"
    );
}

/// What `serve` says and ends with, handed `socket` on a machine without
/// knobs, nothing told systemd.
fn refused(socket: Result<OwnedFd, std::io::Error>) -> (u8, String) {
    let root = common::directory();
    let places = places(root.path(), nowhere());
    let (_announce, heard) = pair();
    let mut told = Told::default();
    let mut journal = Vec::new();
    let code = serve(
        &places,
        socket,
        &mut told,
        Ok(kernel(heard)),
        &mut journal,
        slow(Timeout::Answer.duration()),
        &[],
    );
    assert_eq!(told.states(), Vec::<String>::new());
    let journal = String::from_utf8_lossy(&journal).into_owned();
    // The boot's row comes first, whatever it was handed.
    assert!(journal.contains("it offers no profile"), "{journal}");
    (code, journal)
}

/// Requirement: the service serves the one socket systemd's socket unit
/// hands it as its standard input, a Unix stream socket that listens, and
/// is refused, said, everything else (roadmap M12.50) -- it binds nothing
/// itself. Technique: equivalence classes -- no standard input to take,
/// no socket, a socket that does not listen, one of another type, and
/// (every other test of this file) the socket. Oracle: systemd.exec(5)'s
/// `StandardInput=socket`, socket(7)'s `SO_DOMAIN`, `SO_TYPE` and
/// `SO_ACCEPTCONN`.
#[test]
fn the_service_serves_the_socket_systemd_hands_it_and_nothing_else() {
    let lines = [
        (
            Err(std::io::Error::from_raw_os_error(9)),
            "could not be taken from the standard input: Bad file descriptor (os error 9)",
        ),
        (
            Ok(OwnedFd::from(
                std::io::pipe()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                    .0,
            )),
            "was not handed as the standard input: what it is could not be asked: Socket \
             operation on non-socket (os error 88)",
        ),
        (
            Ok(pair().1),
            "was not handed as the standard input: it is no Unix stream socket that listens",
        ),
        (
            Ok(OwnedFd::from(
                std::os::unix::net::UnixDatagram::unbound()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )),
            "was not handed as the standard input: it is no Unix stream socket that listens",
        ),
    ];
    for (socket, said) in lines {
        let (code, journal) = refused(socket);
        assert_eq!(code, 1, "{journal}");
        assert!(
            journal.ends_with(&format!(
                "<3>atomos-power: systemd's socket {SOCKET} {said}\n"
            )),
            "{journal}"
        );
    }
}

#[test]
fn a_machine_whose_announcements_cannot_be_heard_keeps_its_boot_row() {
    let root = common::directory();
    common::intel_laptop(&root.path().join("sys"));
    common::write(root.path(), "state/profile", "performance\n");
    let places = places(root.path(), nowhere());
    // Its socket in a shallow directory, as an address holds 107 bytes of
    // its path (section 5d rule 31).
    let run = atomos_testkit::shallow::directory("power-unheard")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut told = Told::default();
    let mut journal = Vec::new();
    let code = serve(
        &places,
        Ok(listening(run.path())),
        &mut told,
        Err::<Kernel, _>(Error::Listen(atomos_syscall_process::Errno::ACCESS)),
        &mut journal,
        slow(Timeout::Answer.duration()),
        &[],
    );
    assert_eq!(code, 1);
    assert_eq!(told.states(), Vec::<String>::new());
    assert_eq!(preference(&places.sysfs), "performance");
    let journal = String::from_utf8_lossy(&journal);
    assert!(
        journal.ends_with(
            "<3>atomos-power: the kernel's announcements of power supplies could not be listened \
             to: Permission denied (os error 13)\n"
        ),
        "{journal}"
    );
}

/// Verifies: REQ-SERVING-3. Technique: partition. Oracle: specification.
///
/// The reserve past the socket's total is kept for a caller
/// `MAY_CHANGE` admits -- the person in front of the machine, the test's
/// process in their session -- and for no user but root whose session no
/// record names.
#[test]
fn the_reserve_past_the_total_is_kept_for_the_person_in_front() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let (ours, _theirs) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The rule the service's socket asks, as it asks it: one user's
    // connections are below the total, which the test cannot pass.
    assert!(reserving(roots(service.root.path()))(&ours));
    let nowhere = atomos_peer::Roots {
        groups: PathBuf::from("/nonexistent/cgroup"),
        users: PathBuf::from("/nonexistent/users"),
        sessions: PathBuf::from("/nonexistent/sessions"),
    };
    assert_eq!(reserving(nowhere)(&ours), uid(service.root.path()) == 0);
    service.stopped();
}

#[test]
fn the_kernel_s_announcements_are_listened_to_and_their_failure_said() {
    assert!(Kernel::open().is_ok());
    // What is no socket cannot be read as one: the service ends, said.
    let root = common::directory();
    common::intel_laptop(&root.path().join("sys"));
    let run = atomos_testkit::shallow::directory("power-piped")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let places = places(root.path(), nowhere());
    let (reader, mut writer) =
        std::io::pipe().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    writer
        .write_all(b"x")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut told = Told::default();
    let mut journal = Vec::new();
    let code = serve(
        &places,
        Ok(listening(run.path())),
        &mut told,
        Ok(kernel(OwnedFd::from(reader))),
        &mut journal,
        slow(Timeout::Answer.duration()),
        &[],
    );
    assert_eq!(code, 1);
    assert_eq!(told.states(), ["READY=1", "STOPPING=1"]);
    let journal = String::from_utf8_lossy(&journal);
    assert!(
        journal.ends_with(
            "<3>atomos-power: the kernel's announcements could not be waited for: Socket \
             operation on non-socket (os error 88)\n"
        ),
        "{journal}"
    );
    assert_eq!(
        atomos_error::said(&Error::Listen(atomos_syscall_process::Errno::ACCESS)),
        "the kernel's announcements of power supplies could not be listened to: Permission \
         denied (os error 13)"
    );
    assert_eq!(
        atomos_error::said(&Error::Timer(atomos_syscall_process::Errno::MFILE)),
        "a timer of the boot clock could not be made: Too many open files (os error 24)"
    );
}

#[test]
fn a_machine_without_a_battery_keeps_its_defaults_until_someone_acts() {
    let service = started(common::older_desktop, Timeout::Answer.duration());
    let boost = |sysfs: &Path| common::read(sysfs, "devices/system/cpu/cpufreq/boost");
    let governor =
        |sysfs: &Path| common::read(sysfs, "devices/system/cpu/cpufreq/policy0/scaling_governor");
    let mut client = service.client();
    let first = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&first)["defaults"], true);
    assert_eq!(state(&first)["profile"], "balanced");
    assert_eq!(state(&first)["battery"], Value::Null);
    // Nothing written: the governor and the boost the machine had stand,
    // where balanced would write schedutil and the boost on.
    assert_eq!(governor(&service.sysfs()), "ondemand");
    assert_eq!(boost(&service.sysfs()), "0");
    // A hold acts, and is not kept: once it ends, the machine's own
    // settings are written back, and its defaults stand again.
    let mut holder = service.client();
    let held = asked(
        &mut holder,
        &call(
            "HoldProfile",
            &json!({"profile": "performance", "application": "build", "reason": "a build runs"}),
            true,
        ),
    );
    assert!(held.continues);
    assert_eq!(governor(&service.sysfs()), "performance");
    assert_eq!(boost(&service.sysfs()), "1");
    let mut subscriber = service.client();
    let told = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&told)["defaults"], false);
    assert_eq!(state(&told)["profile"], "performance");
    drop(holder);
    let released = received(&mut subscriber);
    assert_eq!(state(&released)["holds"], json!([]));
    assert_eq!(state(&released)["profile"], "balanced");
    assert_eq!(state(&released)["defaults"], true);
    assert_eq!(state(&released)["unmet"], json!([]));
    assert_eq!(governor(&service.sysfs()), "ondemand");
    assert_eq!(boost(&service.sysfs()), "0");
    assert!(!service.root.path().join("state/profile").exists());
    // A choice is kept.
    asked(
        &mut client,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    assert_eq!(
        common::read(service.root.path(), "state/profile"),
        "performance"
    );
    assert_eq!(governor(&service.sysfs()), "performance");
    let (code, journal) = service.stopped();
    assert_eq!(code, 1);
    assert!(
        journal.contains(
            "<6>atomos-power: on mains, nothing kept or held: the machine's own settings are back: 3 \
             of 3 settings read back as written\n"
        ),
        "{journal}"
    );
}

/// The laptop of [`common::intel_laptop`] with its energy-performance
/// preference at `default`, which no profile's row writes, so that a row
/// written shows and the machine's own setting written back shows too.
fn intel_laptop_at_its_default(sysfs: &Path) {
    common::intel_laptop(sysfs);
    for number in 0..4 {
        common::write(
            sysfs,
            format!("devices/system/cpu/cpufreq/policy{number}/energy_performance_preference"),
            "default\n",
        );
    }
}

// Requirement: Q-631 as D-20261223-0828 states it -- the service writes
// where a profile is kept, a program holds one, or the machine runs on its
// battery now; on mains with nothing kept or held every machine keeps its
// kernel's and firmware's settings, whether it has a battery or not.
// Technique: equivalence partitioning over {kept, held, discharging, on
// mains with a battery, no battery}, one service each. Oracle: the
// preference (the governor and the boost without one) read back from the
// sysfs, and the state's `defaults`.
#[test]
fn the_service_acts_where_a_profile_is_kept_or_held_or_the_battery_discharges() {
    let defaults = |service: &Service| {
        let mut client = service.client();
        state(&asked(&mut client, &call("GetState", &json!({}), false)))["defaults"].clone()
    };
    // Kept: its row written at the start, on mains.
    let kept = started(
        |sysfs| {
            intel_laptop_at_its_default(sysfs);
            common::write(
                sysfs.parent().unwrap_or(sysfs),
                "state/profile",
                "power-saver\n",
            );
        },
        Timeout::Answer.duration(),
    );
    assert_eq!(defaults(&kept), false);
    assert_eq!(preference(&kept.sysfs()), "power");
    kept.stopped();
    // Held: written while the hold lasts, on mains.
    let held = started(intel_laptop_at_its_default, Timeout::Answer.duration());
    let mut holder = held.client();
    asked(
        &mut holder,
        &call(
            "HoldProfile",
            &json!({"profile": "performance", "application": "build", "reason": "a build runs"}),
            true,
        ),
    );
    assert_eq!(defaults(&held), false);
    assert_eq!(preference(&held.sysfs()), "performance");
    drop(holder);
    held.stopped();
    // Discharging: balanced on battery, which leans to saving.
    let discharging = started(
        |sysfs| {
            intel_laptop_at_its_default(sysfs);
            common::mains(sysfs, false);
            common::battery(sysfs, "BAT0", "Discharging", 32_000_000);
        },
        Timeout::Answer.duration(),
    );
    assert_eq!(defaults(&discharging), false);
    assert_eq!(preference(&discharging.sysfs()), "balance_power");
    discharging.stopped();
    // On mains with a battery: nothing written, the battery read.
    let on_mains = started(intel_laptop_at_its_default, Timeout::Answer.duration());
    let mut client = on_mains.client();
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["defaults"], true);
    assert_eq!(state(&read)["mains"], true);
    assert_eq!(
        state(&read)["battery"],
        json!({"percent": 64, "charging": true, "held": false})
    );
    assert_eq!(preference(&on_mains.sysfs()), "default");
    on_mains.stopped();
    // No battery: nothing written, the governor and the boost the machine
    // had standing where balanced would write schedutil and the boost on.
    let without = started(common::older_desktop, Timeout::Answer.duration());
    assert_eq!(defaults(&without), true);
    assert_eq!(
        common::read(
            &without.sysfs(),
            "devices/system/cpu/cpufreq/policy0/scaling_governor"
        ),
        "ondemand"
    );
    assert_eq!(
        common::read(&without.sysfs(), "devices/system/cpu/cpufreq/boost"),
        "0"
    );
    without.stopped();
}

// Requirement: once the machine is on mains again with nothing kept or
// held, the settings the service found at its start are written back, as
// at a hold's end (Q-631). Technique: the transition from the discharging
// class to the class on mains with a battery. Oracle: the preference read
// back from the sysfs, the state's `defaults`, and the journal's line.
#[test]
fn on_mains_again_with_nothing_kept_or_held_the_machine_s_own_settings_are_back() {
    let mut service = started(
        |sysfs| {
            intel_laptop_at_its_default(sysfs);
            common::mains(sysfs, false);
            common::battery(sysfs, "BAT0", "Discharging", 32_000_000);
        },
        Timeout::Answer.duration(),
    );
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&first)["defaults"], false);
    assert_eq!(preference(&service.sysfs()), "balance_power");
    common::mains(&service.sysfs(), true);
    common::battery(&service.sysfs(), "BAT0", "Charging", 32_000_000);
    service.announce();
    let mains = received(&mut subscriber);
    assert_eq!(state(&mains)["mains"], true);
    assert_eq!(state(&mains)["defaults"], true);
    assert_eq!(state(&mains)["unmet"], json!([]));
    assert_eq!(preference(&service.sysfs()), "default");
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(
            "<6>atomos-power: on mains, nothing kept or held: the machine's own settings are back: 13 \
             of 13 settings read back as written\n"
        ),
        "{journal}"
    );
}

#[test]
fn only_a_power_supply_s_announcement_makes_the_supplies_be_read() {
    // And the kernel keeps no other on the service's socket.
    let (sent, heard) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
    heard.set_nonblocking(true).expect("not waiting");
    atomos_syscall::net::netlink::uevent::restrict(&heard, &SUPPLIES).expect("the filter");
    sent.send(
        b"add@/devices/virtual/net/veth0\0ACTION=add\0DEVPATH=/devices/virtual/net/veth0\0\
          SUBSYSTEM=net\0SEQNUM=4212\0",
    )
    .expect("sent");
    let mut buffer = [0_u8; 64];
    assert_eq!(
        heard.recv(&mut buffer).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock)
    );
    let read = |message: &'static [u8]| {
        Announcement::read(message)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
    };
    assert!(SUPPLIES.matches(&read(
        b"change@/devices/platform/ACPI0003:00/power_supply/AC\0ACTION=change\0\
          DEVPATH=/devices/platform/ACPI0003:00/power_supply/AC\0SUBSYSTEM=power_supply\0\
          SEQNUM=4211\0"
    )));
    assert!(!SUPPLIES.matches(&read(
        b"add@/devices/virtual/net/veth0\0ACTION=add\0DEVPATH=/devices/virtual/net/veth0\0\
          SUBSYSTEM=net\0SEQNUM=4212\0"
    )));
    // A subsystem only beginning so, or the path naming one, is no
    // supply's.
    assert!(!SUPPLIES.matches(&read(
        b"change@/class/power_supply\0ACTION=change\0DEVPATH=/class/power_supply\0\
          SUBSYSTEM=power_supply_x\0SEQNUM=4213\0"
    )));
}

#[test]
fn a_machine_started_on_a_low_battery_saves_at_once_and_says_so_once() {
    let mut service = started(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::mains(sysfs, false);
            common::battery(sysfs, "BAT0", "Discharging", 5_000_000);
        },
        Timeout::Answer.duration(),
    );
    assert_eq!(preference(&service.sysfs()), "power");
    // An announcement that changes nothing turns nothing.
    service.announce();
    let mut client = service.client();
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["lowBattery"], true);
    assert_eq!(state(&read)["profile"], "power-saver");
    assert_eq!(state(&read)["chosen"], "balanced");
    let (_, journal) = service.stopped();
    assert_eq!(
        journal
            .matches(
                "<5>atomos-power: on battery, the battery at 10 %: power-saver is held until \
                 the machine is on mains\n"
            )
            .count(),
        1,
        "{journal}"
    );
}

/// The laptop's platform profile, switched as its firmware switches it on
/// a maker's key: written in place, where the service holds it open.
fn switched(sysfs: &Path, choice: &str) {
    std::fs::write(
        sysfs.join("firmware/acpi/platform_profile"),
        format!("{choice}\n"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
fn the_firmware_s_switch_of_its_platform_profile_is_followed_as_a_choice() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let mut holder = service.client();
    let held = asked(
        &mut holder,
        &call(
            "HoldProfile",
            &json!({"profile": "performance", "application": "build", "reason": "a build runs"}),
            true,
        ),
    );
    assert!(held.continues);
    assert_eq!(
        common::read(&service.sysfs(), "firmware/acpi/platform_profile"),
        "performance"
    );
    // The maker's key for quiet: power-saver chosen, the hold ended and
    // its holder told, the rest of the row following.
    switched(&service.sysfs(), "low-power");
    let mut client = service.client();
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["chosen"], "power-saver");
    assert_eq!(state(&read)["profile"], "power-saver");
    assert_eq!(state(&read)["holds"], json!([]));
    let ended = received(&mut holder);
    assert!(!ended.continues && ended.error.is_none(), "{ended:?}");
    asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(preference(&service.sysfs()), "power");
    assert_eq!(
        common::read(service.root.path(), "state/profile"),
        "power-saver"
    );
    // Another saving choice of the firmware's stands for the same profile:
    // nothing changes, and the firmware's choice is left as it is.
    switched(&service.sysfs(), "quiet");
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["chosen"], "power-saver");
    assert_eq!(
        common::read(&service.sysfs(), "firmware/acpi/platform_profile"),
        "quiet"
    );
    // A choice of the maker's own stands for no profile.
    switched(&service.sysfs(), "custom");
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["chosen"], "power-saver");
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(
            "<6>atomos-power: the firmware switched its platform profile to low-power: \
             power-saver is chosen\n"
        ),
        "{journal}"
    );
    assert!(
        journal.contains(
            "<6>atomos-power: the firmware switched its platform profile to custom, which no \
             power profile stands for\n"
        ),
        "{journal}"
    );
    assert!(!journal.contains("to quiet"), "{journal}");
}

#[test]
fn a_firmware_switch_to_a_profile_not_offered_is_said_and_not_followed() {
    let service = started(
        |sysfs| {
            common::write(sysfs, "firmware/acpi/platform_profile", "balanced\n");
            common::write(
                sysfs,
                "firmware/acpi/platform_profile_choices",
                "low-power balanced\n",
            );
        },
        Timeout::Answer.duration(),
    );
    // A call answered first: the service waits, its first round over, when
    // the firmware switches.
    let mut client = service.client();
    asked(&mut client, &call("GetState", &json!({}), false));
    switched(&service.sysfs(), "performance");
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["profiles"], json!(["power-saver", "balanced"]));
    assert_eq!(state(&read)["chosen"], "balanced");
    assert_eq!(state(&read)["defaults"], true);
    let (_, journal) = service.stopped();
    assert!(
        journal.contains(
            "<6>atomos-power: the firmware switched its platform profile to performance, and \
             this machine offers no performance profile\n"
        ),
        "{journal}"
    );
}

#[test]
fn a_setting_not_taken_is_written_again_ever_later_until_it_is() {
    // On battery, where the look at the supplies waits beside the write
    // again.
    let service = paced(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::mains(sysfs, false);
            common::battery(sysfs, "BAT0", "Discharging", 32_000_000);
        },
        Pace {
            look: Timeout::Answer.duration(),
            retry: Duration::from_millis(10),
            patience: Duration::from_millis(20),
            ..slow(Timeout::Answer.duration())
        },
    );
    // The first policy's preference cannot be written for a while.
    let place = service
        .sysfs()
        .join("devices/system/cpu/cpufreq/policy0/energy_performance_preference");
    std::fs::remove_file(&place).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::create_dir(&place).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut subscriber = service.client();
    asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    let mut client = service.client();
    asked(
        &mut client,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    let failed = received(&mut subscriber);
    assert_eq!(
        state(&failed)["unmet"],
        json!([{
            "place": "devices/system/cpu/cpufreq/policy0/energy_performance_preference",
            "wanted": "performance",
            "read": null,
        }])
    );
    // Written again after 10 ms, 20 ms, 20 ms and on, quietly. A try
    // writes the whole row in its order, the platform profile last, the
    // one setting written in its directory: its write, which the one watch
    // of the file system tells, watched only once the first try was told,
    // says that a later try went past
    // the setting not taken.
    let mut looks = 0;
    assert!(
        atomos_testkit::watched::until(
            &service.sysfs().join("firmware/acpi"),
            Timeout::Answer.duration(),
            || {
                looks += 1;
                looks > 1
            }
        ),
        "the setting not taken was never written again"
    );
    std::fs::remove_dir(&place).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(&place, "balance_performance\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let taken = received(&mut subscriber);
    assert_eq!(state(&taken)["unmet"], json!([]));
    assert_eq!(preference(&service.sysfs()), "performance");
    let (_, journal) = service.stopped();
    let said = |text: &str| journal.matches(text).count();
    assert_eq!(
        said("performance is in force, on battery, the battery at 64 %: 12 of 13"),
        1,
        "{journal}"
    );
    assert_eq!(
        said("performance is in force, on battery, the battery at 64 %: 13 of 13"),
        1,
        "{journal}"
    );
}

/// The variable that makes this test binary a run that connects to the
/// service and hands its connection over (`atomos_testkit::peers`).
const HANDING: &str = "ATOMOS_POWER_TEST_HANDING";

/// The run's part: connect as its variable says, hand the connection over,
/// and end.
#[test]
fn a_run_hands_its_connection_over_where_its_variable_says() {
    atomos_testkit::peers::hand_over_where_asked(HANDING);
}

/// Verifies: REQ-PERM-169. Technique: partition. Oracle: observation.
///
/// A connection whose process ended before its call reads the profile and
/// changes nothing: the person in front is judged by the connection's
/// process, which can no longer be read (decision 0202 as amended
/// 2026-12-23), while root's connection changes it whatever process made
/// it. A run that ended before its call was sent, with the control of the
/// test's own connection, judged by the preference the hardware holds.
#[test]
fn a_connection_whose_process_ended_reads_and_changes_nothing() {
    let service = started(common::intel_laptop, Timeout::Answer.duration());
    let at = atomos_testkit::shallow::directory("power-handing")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (stream, _) = atomos_testkit::peers::handed_over(
        (
            "a_run_hands_its_connection_over_where_its_variable_says",
            HANDING,
        ),
        &service.run.path().join("de.ts13.atomos.Power"),
        None,
        at.path(),
    );
    let user = uid(service.root.path());
    let mut handed = Client::over(stream, LONGEST * 16);
    assert_eq!(
        state(&asked(&mut handed, &call("GetState", &json!({}), false)))["profile"],
        "balanced"
    );
    let chosen = asked(
        &mut handed,
        &call("SetProfile", &json!({"profile": "performance"}), false),
    );
    if user == 0 {
        // Root's connection: root may, whatever process made it.
        assert_eq!(chosen, Reply::new(Map::new()));
    } else {
        assert_eq!(
            chosen.error.as_deref(),
            Some("org.varlink.service.PermissionDenied")
        );
        assert_eq!(preference(&service.sysfs()), "balance_performance");
        // The control: the test's own connection, of the person in front.
        let mut client = service.client();
        assert_eq!(
            asked(
                &mut client,
                &call("SetProfile", &json!({"profile": "performance"}), false)
            ),
            Reply::new(Map::new())
        );
        assert_eq!(preference(&service.sysfs()), "performance");
    }
    let (_, journal) = service.stopped();
    if user != 0 {
        // Said, with why: the process is gone, or names no process now.
        assert!(
            journal.contains(&format!(
                "a change of uid {user} was refused: the process that connected"
            )),
            "{journal}"
        );
    }
}

/// A pace whose empty battery is held `hold`, and whose refused power-off
/// is asked again after `again`; the supplies looked at on battery only
/// after a test's wait for an answer, so that only an announcement or the
/// end of the hold reads them.
fn emptying(hold: Duration, again: Duration) -> Pace {
    Pace {
        hold,
        again,
        ..slow(Timeout::Answer.duration())
    }
}

/// The Intel laptop on battery, its battery holding `energy` µWh of 50 Wh:
/// 500,000 is 1 %, 1,500,000 is 3 %.
fn laptop_draining(energy: u64) -> impl FnOnce(&Path) {
    move |sysfs| {
        common::intel_laptop(sysfs);
        common::mains(sysfs, false);
        common::battery(sysfs, "BAT0", "Discharging", energy);
    }
}

/// Where `line` stands in `journal`, which must say it.
fn said_at(journal: &str, line: &str) -> usize {
    journal
        .find(line)
        .unwrap_or_else(|| panic!("not said: {line}\n{journal}"))
}

/// What the service says of the machine on battery, nothing from outside
/// online, as it holds its battery at `percent`, held `hold`.
fn held_line(percent: u8, hold: &str) -> String {
    held_line_of(ON_BATTERY, percent, hold)
}

/// What the service says of the machine on battery as `supply` says it,
/// as it holds its battery at `percent`, held `hold`.
fn held_line_of(supply: &str, percent: u8, hold: &str) -> String {
    format!(
        "<2>atomos-power: {supply} {percent} %: the battery is empty, and the machine is powered \
         off in {hold} unless it comes on mains\n"
    )
}

/// What the service says as it powers a battery at `percent` off, the
/// machine on battery, nothing from outside online.
fn now_line(percent: u8) -> String {
    now_line_of(ON_BATTERY, percent)
}

/// What the service says as it powers a battery at `percent` off, the
/// machine on battery as `supply` says it.
fn now_line_of(supply: &str, percent: u8) -> String {
    format!(
        "<2>atomos-power: {supply} {percent} %, the battery empty: the machine is powered off \
         now\n"
    )
}

/// How the service says the machine on battery, nothing from outside
/// online, up to its battery's percentage.
const ON_BATTERY: &str = "on battery, the battery at";

/// Nobody in front of the machine, and nobody signed in -- a server, a
/// router, a desktop at night: logind keeps no record of the person, nor
/// of their session.
fn nobody_signed_in(service: &Service) {
    let peers = written(service.root.path());
    for record in [
        peers.users.join(uid(service.root.path()).to_string()),
        peers.sessions.join("c1"),
    ] {
        std::fs::remove_file(&record)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}

/// The call the manager is made: `StartUnit` of `poweroff.target`,
/// `replace-irreversibly`, on its object.
fn start_of_poweroff() -> Called {
    Called {
        path: "/org/freedesktop/systemd1".to_owned(),
        interface: "org.freedesktop.systemd1.Manager".to_owned(),
        member: "StartUnit".to_owned(),
        arguments: vec!["poweroff.target".into(), "replace-irreversibly".into()],
    }
}

#[test]
fn an_empty_battery_powers_the_machine_off_with_nobody_signed_in_said_before() {
    let manager = Manager::start(&[Answer::Job]);
    let mut service = served(
        laptop_draining(1_500_000),
        emptying(Duration::from_millis(100), Timeout::Answer.duration()),
        manager.address(),
    );
    nobody_signed_in(&service);
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&first)["poweringOff"], false);
    assert_eq!(state(&first)["battery"]["percent"], 3);
    common::battery(&service.sysfs(), "BAT0", "Discharging", 500_000);
    service.announce();
    let held = received(&mut subscriber);
    assert_eq!(state(&held)["poweringOff"], true);
    assert_eq!(state(&held)["battery"]["percent"], 1);
    // The hold over, systemd's manager asked over the bus -- which routes
    // the call to it by its name alone -- to start poweroff.target, as
    // logind asks it once its own checks are passed.
    assert_eq!(manager.called(), start_of_poweroff());
    let (_, journal) = service.stopped();
    let held = said_at(&journal, &held_line(1, "0.1 s"));
    let now = said_at(&journal, &now_line(1));
    let took = said_at(
        &journal,
        &format!("<6>atomos-power: systemd took the power-off as {JOB}\n"),
    );
    assert!(held < now && now < took, "{journal}");
}

/// Verifies: REQ-POWER-23, REQ-POWER-24 through the whole service -- a
/// charger too weak for the load, online while the battery discharges,
/// gives the battery's row, the low battery's hold at 20 % and the
/// power-off at 2 %, and the state says the charger beside the fact.
/// Technique: scenario over the sysfs tree, the manager played. Oracle:
/// decision 0448 and the service's journal (REQ-POWER-18).
#[test]
fn a_battery_draining_beside_a_weak_charger_is_held_low_and_powered_off() {
    let manager = Manager::start(&[Answer::Job]);
    let mut service = served(
        |sysfs| {
            common::intel_laptop(sysfs);
            common::mains(sysfs, true);
            common::battery(sysfs, "BAT0", "Discharging", 25_000_000);
        },
        emptying(Duration::from_millis(100), Timeout::Answer.duration()),
        manager.address(),
    );
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(
        (&state(&first)["mains"], &state(&first)["outside"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(state(&first)["defaults"], false);
    // Balanced's row on battery, which leans to saving.
    assert_eq!(preference(&service.sysfs()), "balance_power");
    common::battery(&service.sysfs(), "BAT0", "Discharging", 10_000_000);
    service.announce();
    let low = received(&mut subscriber);
    assert_eq!(state(&low)["lowBattery"], true);
    assert_eq!(state(&low)["profile"], "power-saver");
    assert_eq!(state(&low)["outside"], true);
    // At 2 %, the power-off's own threshold.
    common::battery(&service.sysfs(), "BAT0", "Discharging", 1_000_000);
    service.announce();
    let held = received(&mut subscriber);
    assert_eq!(state(&held)["poweringOff"], true);
    assert_eq!(state(&held)["mains"], false);
    assert_eq!(manager.called(), start_of_poweroff());
    let (_, journal) = service.stopped();
    let weak = "on battery though a supply from outside is online, the battery at";
    let low = said_at(
        &journal,
        &format!(
            "<5>atomos-power: {weak} 20 %: power-saver is held until the machine is on mains\n"
        ),
    );
    let held = said_at(&journal, &held_line_of(weak, 2, "0.1 s"));
    let now = said_at(&journal, &now_line_of(weak, 2));
    assert!(low < held && held < now, "{journal}");
}

#[test]
fn power_connected_within_the_hold_calls_it_off() {
    let manager = Manager::start(&[Answer::Job]);
    let mut service = served(
        laptop_draining(500_000),
        emptying(Timeout::Answer.duration(), Timeout::Answer.duration()),
        manager.address(),
    );
    // Empty at the start: held from the start.
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&first)["poweringOff"], true);
    common::mains(&service.sysfs(), true);
    common::battery(&service.sysfs(), "BAT0", "Charging", 500_000);
    service.announce();
    let plugged = received(&mut subscriber);
    assert_eq!(state(&plugged)["poweringOff"], false);
    let (_, journal) = service.stopped();
    let held = said_at(
        &journal,
        &held_line(
            1,
            &format!("{} s", Timeout::Answer.duration().as_secs_f64()),
        ),
    );
    let off = said_at(
        &journal,
        "<5>atomos-power: on mains, the battery at 1 %, charging: the power-off is called off\n",
    );
    assert!(held < off, "{journal}");
}

#[test]
fn power_connected_unannounced_is_read_as_the_hold_ends() {
    let manager = Manager::start(&[Answer::Job]);
    let mut service = served(
        laptop_draining(1_500_000),
        emptying(Duration::from_secs(3), Timeout::Answer.duration()),
        manager.address(),
    );
    let mut subscriber = service.client();
    asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    common::battery(&service.sysfs(), "BAT0", "Discharging", 500_000);
    service.announce();
    assert_eq!(state(&received(&mut subscriber))["poweringOff"], true);
    // A charger the kernel does not announce: read only as the hold ends,
    // the supplies read again before anything is powered off.
    common::mains(&service.sysfs(), true);
    common::battery(&service.sysfs(), "BAT0", "Charging", 500_000);
    let read = received(&mut subscriber);
    assert_eq!(state(&read)["poweringOff"], false);
    assert_eq!(state(&read)["mains"], true);
    let (_, journal) = service.stopped();
    said_at(
        &journal,
        "<5>atomos-power: on mains, the battery at 1 %, charging: the power-off is called off\n",
    );
}

#[test]
fn a_reading_that_flaps_is_called_off_and_held_anew() {
    let mut service = served(
        laptop_draining(1_500_000),
        emptying(Timeout::Answer.duration(), Timeout::Answer.duration()),
        nowhere(),
    );
    let mut subscriber = service.client();
    asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    for (energy, powering_off) in [(500_000, true), (1_500_000, false), (500_000, true)] {
        common::battery(&service.sysfs(), "BAT0", "Discharging", energy);
        service.announce();
        assert_eq!(
            state(&received(&mut subscriber))["poweringOff"],
            powering_off
        );
    }
    let (_, journal) = service.stopped();
    let hold = format!("{} s", Timeout::Answer.duration().as_secs_f64());
    let first = said_at(&journal, &held_line(1, &hold));
    let off = said_at(
        &journal,
        "<5>atomos-power: on battery, the battery at 3 %: the power-off is called off\n",
    );
    let again = journal.rfind(&held_line(1, &hold)).unwrap_or_default();
    assert!(first < off && off < again, "{journal}");
}

#[test]
fn a_refused_power_off_is_asked_again_and_each_refusal_said_once() {
    let manager = Manager::start(&[
        Answer::Refused,
        Answer::Refused,
        Answer::Garbled,
        Answer::Job,
    ]);
    let service = served(
        laptop_draining(500_000),
        emptying(Duration::ZERO, Duration::from_millis(25)),
        manager.address(),
    );
    for _ in 0..4 {
        assert_eq!(manager.called().member, "StartUnit");
    }
    let (_, journal) = service.stopped();
    let refused = said_at(
        &journal,
        &format!(
            "<2>atomos-power: the machine could not be powered off, and is asked again in 0.025 s \
             while the battery stays empty: systemd's manager did not start poweroff.target: \
             the call was refused as {REFUSAL}: refused by the test\n"
        ),
    );
    let garbled = said_at(
        &journal,
        "<2>atomos-power: the machine could not be powered off, and is asked again in 0.025 s \
         while the battery stays empty: systemd's manager answered the start of poweroff.target \
         with no job\n",
    );
    let took = said_at(
        &journal,
        &format!("<6>atomos-power: systemd took the power-off as {JOB}\n"),
    );
    assert!(refused < garbled && garbled < took, "{journal}");
    assert_eq!(
        journal.matches("could not be powered off").count(),
        2,
        "{journal}"
    );
    // Said once, before the first ask: each ask again is said by its answer
    // alone, and the same answer once.
    assert_eq!(journal.matches(&now_line(1)).count(), 1, "{journal}");
    assert_eq!(journal.matches("systemd took").count(), 1, "{journal}");
}

/// The service on the laptop draining at 1 %, held for nought and asked
/// again each 25 ms, its manager answering by `answers`; returned once the
/// manager was called `calls` times.
fn asked_again(answers: &[Answer], calls: usize) -> String {
    let manager = Manager::start(answers);
    let service = served(
        laptop_draining(500_000),
        emptying(Duration::ZERO, Duration::from_millis(25)),
        manager.address(),
    );
    for _ in 0..calls {
        assert_eq!(manager.called().member, "StartUnit");
    }
    let (_, journal) = service.stopped();
    journal
}

#[test]
fn a_job_cancelled_is_asked_again_while_the_battery_stays_empty() {
    // Taken, then cancelled -- `systemctl cancel` -- and the next ask a job
    // of its own; a job under way named again is said once.
    let journal = asked_again(&[Answer::Job, Answer::Job, Answer::Next], 3);
    let took = format!("<6>atomos-power: systemd took the power-off as {JOB}\n");
    let next = format!("<6>atomos-power: systemd took the power-off as {NEXT}\n");
    assert!(
        said_at(&journal, &took) < said_at(&journal, &next),
        "{journal}"
    );
    assert_eq!(journal.matches(&took).count(), 1, "{journal}");
    assert_eq!(journal.matches(&next).count(), 1, "{journal}");
    assert_eq!(journal.matches(&now_line(1)).count(), 1, "{journal}");
}

#[test]
fn a_job_that_failed_is_asked_again_and_what_the_manager_answers_said() {
    // Taken, the job failed -- a unit it stops would not stop -- and the
    // manager refuses the next ask for a while, then takes one again.
    let journal = asked_again(&[Answer::Job, Answer::Refused, Answer::Job], 3);
    let took = format!("<6>atomos-power: systemd took the power-off as {JOB}\n");
    let first = said_at(&journal, &took);
    let refused = said_at(&journal, &format!("as {REFUSAL}: refused by the test\n"));
    let again = journal.rfind(&took).unwrap_or_default();
    assert!(first < refused && refused < again, "{journal}");
    assert_eq!(journal.matches(&took).count(), 2, "{journal}");
}

#[test]
fn power_connected_after_systemd_was_asked_ends_the_warning_and_the_asking() {
    // Held for nought: asked before the service is ready.
    let manager = Manager::start(&[Answer::Job]);
    let mut service = served(
        laptop_draining(500_000),
        emptying(Duration::ZERO, Timeout::Answer.duration()),
        manager.address(),
    );
    assert_eq!(manager.called().member, "StartUnit");
    let mut subscriber = service.client();
    let first = asked(&mut subscriber, &call("Subscribe", &json!({}), true));
    assert_eq!(state(&first)["poweringOff"], true);
    // Plugged in: the warning ends, and nothing more is asked; a power-off
    // systemd has begun is its own, and goes on.
    common::mains(&service.sysfs(), true);
    common::battery(&service.sysfs(), "BAT0", "Charging", 500_000);
    service.announce();
    let plugged = received(&mut subscriber);
    assert_eq!(state(&plugged)["mains"], true);
    assert_eq!(state(&plugged)["poweringOff"], false);
    let (_, journal) = service.stopped();
    let took = said_at(
        &journal,
        &format!("<6>atomos-power: systemd took the power-off as {JOB}\n"),
    );
    let off = said_at(
        &journal,
        "<5>atomos-power: on mains, the battery at 1 %, charging: the power-off is called off and \
         asked no more; one systemd has begun goes on\n",
    );
    assert!(took < off, "{journal}");
}

#[test]
fn systemd_s_watchdog_hears_the_service_each_round_on_mains_too() {
    // On mains, every setting taken, nobody calling: woken by the
    // watchdog's half alone, and alive each time.
    let watchdog = Duration::from_millis(200);
    let service = supervised(
        common::intel_laptop,
        slow(Timeout::Answer.duration()),
        nowhere(),
        Some(watchdog),
    );
    // The `count`th beat, READY=1 told before the first.
    let beat = |count: usize| {
        let told = service
            .told
            .awaited_where("a beat", Timeout::Answer.duration(), |states| {
                states.len() > count
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(told[count], "WATCHDOG=1");
        Instant::now()
    };
    // Told after each half of the watchdog's time, and no sooner: three
    // waits of 100 ms between the first beat and the fourth, against a
    // bound of 200 ms -- the first beat may be heard late by as much as
    // the third wait, and a loop that spins is heard four times at once.
    let first = beat(1);
    beat(2);
    beat(3);
    let fourth = beat(4);
    assert!(
        fourth.duration_since(first) >= watchdog,
        "{:?}",
        fourth.duration_since(first)
    );
    let Service {
        announce,
        told,
        running,
        ..
    } = service;
    drop(announce);
    let (code, journal) = running
        .join()
        .unwrap_or_else(|_| panic!("the service's thread panicked"));
    assert_eq!(code, 1, "{journal}");
    let told = told.states();
    assert_eq!(told.last().map(String::as_str), Some("STOPPING=1"));
    assert!(
        told[1..told.len() - 1]
            .iter()
            .all(|told| told == "WATCHDOG=1")
    );
}

#[test]
fn a_manager_that_cannot_be_reached_is_said_with_its_address() {
    // Held for nought: asked in the first round, before the first wait.
    let service = served(
        laptop_draining(500_000),
        emptying(Duration::ZERO, Timeout::Answer.duration()),
        nowhere(),
    );
    let (code, journal) = service.stopped();
    assert_eq!(code, 1, "{journal}");
    said_at(
        &journal,
        "<2>atomos-power: the machine could not be powered off, and is asked again in ",
    );
    said_at(
        &journal,
        "while the battery stays empty: systemd's manager could not be reached at \
         unix:path=/nonexistent/dbus/system_bus_socket: the bus at \
         unix:path=/nonexistent/dbus/system_bus_socket could not be connected to: No such file \
         or directory (os error 2)\n",
    );
}

/// How long the power-off's call waits for the bus and the manager in the
/// tests of a silent bus.
const SILENT: Duration = Duration::from_millis(150);

/// The service on the laptop draining at 1 %, held for nought, its
/// power-off answered within [`SILENT`] and asked again each 25 ms, the
/// system bus at `bus`.
fn silenced(bus: String) -> Service {
    served(
        laptop_draining(500_000),
        Pace {
            answer: SILENT,
            ..emptying(Duration::ZERO, Duration::from_millis(25))
        },
        bus,
    )
}

/// What the service says of a bus at `bus` that did not answer within
/// [`SILENT`], at the journal's highest priority.
fn unanswered_line(bus: &str) -> String {
    format!(
        "<0>atomos-power: the machine could not be powered off, and is asked again in 0.025 s \
         while the battery stays empty: systemd's manager did not answer on the bus at {bus} \
         within 0.15 s\n"
    )
}

/// Requirement: decision 0327 as the coordinator ruled the power service's
/// way to the manager (2026-12-27, condition 1) -- the call has a bound of
/// its own; a bus that does not answer is said at once, at the highest
/// priority, and the call is made again, never given up after one try.
/// Technique: state transition -- a bus that takes each connection and
/// answers nothing, held through three tries. Oracle: the ruling, and
/// sd-journal's priorities (`<0>`, `LOG_EMERG`).
#[test]
fn a_silent_bus_is_said_at_once_at_the_highest_priority_and_asked_again() {
    let mut silent = Silent::start();
    let bus = silent.address();
    let service = silenced(bus.clone());
    // Each try a connection of its own, taken and never answered.
    for tried in 1..=3 {
        assert_eq!(silent.hold(), tried);
    }
    let (_, journal) = service.stopped();
    let unanswered = unanswered_line(&bus);
    assert!(
        said_at(&journal, &now_line(1)) < said_at(&journal, &unanswered),
        "{journal}"
    );
    // Said once, at the first silence: each try again with the same answer
    // is said no more.
    assert_eq!(journal.matches(&unanswered).count(), 1, "{journal}");
    assert!(!journal.contains("systemd took"), "{journal}");
}

/// Requirement: as the test before, the second half of condition 1 --
/// once the bus answers again, the
/// power-off the service asks again is taken. Technique: state transition
/// -- silent for the first try, then the bus and systemd's manager on it
/// answering on the same socket. Oracle: the ruling, and systemd's
/// `StartUnit` as logind makes it.
#[test]
fn a_bus_that_answers_again_takes_the_power_off_asked_again() {
    let mut silent = Silent::start();
    let bus = silent.address();
    let service = silenced(bus.clone());
    assert_eq!(silent.hold(), 1);
    let manager = silent.answering(&[Answer::Job]);
    assert_eq!(manager.called(), start_of_poweroff());
    let (_, journal) = service.stopped();
    let unanswered = said_at(&journal, &unanswered_line(&bus));
    let took = said_at(
        &journal,
        &format!("<6>atomos-power: systemd took the power-off as {JOB}\n"),
    );
    assert!(unanswered < took, "{journal}");
}

/// The kernel's announcement that the 1-Wire battery was added
/// (`common::one_wire_battery`), at the place it lays it: below a bus
/// master of no parent, whatever USB port its adapter is plugged into.
fn announce_one_wire(service: &mut Service) {
    service
        .announce
        .write_all(
            b"add@/devices/w1_bus_master1/30-0000000a1b2c/power_supply/ds2760-battery.0\0\
              ACTION=add\0DEVPATH=/devices/w1_bus_master1/30-0000000a1b2c/power_supply/\
              ds2760-battery.0\0SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=ds2760-battery.0\0\
              SEQNUM=4212\0",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// What the service says, once, of the 1-Wire battery it leaves out.
const ONE_WIRE_LEFT_OUT: &str = "<5>atomos-power: the power supply ds2760-battery.0 is not the \
                                 machine's and does not count: it hangs from w1_bus_master1, \
                                 which no firmware places in the machine\n";

/// A pace whose empty battery's hold lasts a tenth of a second, so that a
/// battery wrongly counted would be held and the machine powered off within
/// the test.
fn short_hold() -> Pace {
    emptying(Duration::from_millis(100), Timeout::Answer.duration())
}

/// What the journal of a service that counted only the machine's own
/// supplies beside the 1-Wire battery says: the battery left out, said
/// once, and no battery held empty.
fn left_out_once(journal: &str) {
    assert_eq!(journal.matches(ONE_WIRE_LEFT_OUT).count(), 1, "{journal}");
    assert!(!journal.contains("the battery is empty"), "{journal}");
}

/// Verifies: REQ-POWER-26 on the running service (the finding
/// attack-r70-1, its first probe turned positive). Technique: scenario --
/// a machine without a battery, nobody signed in, a USB 1-Wire adapter
/// with a battery monitor plugged in, its battery empty and discharging.
/// Oracle: decision 0202 as amended 2027-01-01 -- the battery is no
/// machine's, said once: the machine stays on mains with no battery and
/// nothing is held or powered off. Breaker: the place left out of
/// `Source::owned` (the scope alone) makes the battery the machine's, held
/// and powered off.
#[test]
fn a_one_wire_battery_plugged_into_a_machine_without_one_powers_nothing_off() {
    let mut service = paced(common::older_desktop, short_hold());
    nobody_signed_in(&service);
    let mut client = service.client();
    common::one_wire_battery(&service.sysfs());
    announce_one_wire(&mut service);
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["mains"], true);
    assert_eq!(state(&read)["battery"], Value::Null);
    assert_eq!(state(&read)["poweringOff"], false);
    // Read again at a later announcement, it is not said again.
    service.announce();
    asked(&mut client, &call("GetState", &json!({}), false));
    let (_, journal) = service.stopped();
    left_out_once(&journal);
}

/// Verifies: REQ-POWER-27, the notice said again for a supply that comes
/// back. Technique: scenario -- the 1-Wire adapter plugged in, pulled out
/// and plugged in again, the service asked after each. Oracle: decision
/// 0202 as amended 2027-01-01 -- said once while it stays, and again after
/// it was gone; never counted. Breaker: a notice kept past the supply's
/// going says it once in all, and one never kept says it at every reading.
#[test]
fn a_one_wire_battery_plugged_in_again_is_said_again() {
    let mut service = paced(common::older_desktop, short_hold());
    nobody_signed_in(&service);
    let mut client = service.client();
    let sysfs = service.sysfs();
    common::one_wire_battery(&sysfs);
    announce_one_wire(&mut service);
    asked(&mut client, &call("GetState", &json!({}), false));
    // Pulled out: its class entry and its bus master gone, as the kernel
    // takes them away.
    std::fs::remove_file(sysfs.join("class/power_supply/ds2760-battery.0"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::remove_dir_all(sysfs.join("devices/w1_bus_master1"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    service.announce();
    asked(&mut client, &call("GetState", &json!({}), false));
    common::one_wire_battery(&sysfs);
    announce_one_wire(&mut service);
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["battery"], Value::Null);
    assert_eq!(state(&read)["poweringOff"], false);
    let (_, journal) = service.stopped();
    assert_eq!(journal.matches(ONE_WIRE_LEFT_OUT).count(), 2, "{journal}");
    assert!(!journal.contains("the battery is empty"), "{journal}");
}

/// Verifies: REQ-POWER-26 at the service's start (attack-r70-1, the first
/// probe's second case). Technique: scenario -- the adapter left plugged
/// in when the machine starts. Oracle: as above. Breaker: as above, the
/// machine powered off at every start.
#[test]
fn a_one_wire_battery_present_at_the_start_powers_nothing_off() {
    let service = paced(
        |sysfs: &Path| {
            common::older_desktop(sysfs);
            common::one_wire_battery(sysfs);
        },
        short_hold(),
    );
    nobody_signed_in(&service);
    let mut client = service.client();
    let read = asked(&mut client, &call("GetState", &json!({}), false));
    assert_eq!(state(&read)["mains"], true);
    assert_eq!(state(&read)["battery"], Value::Null);
    assert_eq!(state(&read)["poweringOff"], false);
    let (_, journal) = service.stopped();
    left_out_once(&journal);
}

/// Verifies: REQ-POWER-26 and REQ-POWER-10 on a laptop (attack-r70-1, the
/// second probe). Technique: scenario -- the Intel laptop on its adapter,
/// its own battery charging at 3 % and then at 50 %, the 1-Wire battery
/// plugged in beside it. Oracle: decision 0202 as amended 2027-01-01 --
/// the machine stays on mains with its own battery's percentage, never the
/// mean with the stranger's, and nothing is held or powered off. Breaker:
/// the scope alone puts the laptop on battery at 2 % and powers it off on
/// its adapter, and at 50 % says 25 %.
#[test]
fn a_one_wire_battery_beside_a_laptop_s_own_changes_nothing() {
    for (energy, percent) in [(1_500_000, 3), (25_000_000, 50)] {
        let mut service = paced(
            |sysfs: &Path| {
                common::intel_laptop(sysfs);
                common::battery(sysfs, "BAT0", "Charging", energy);
            },
            short_hold(),
        );
        let mut client = service.client();
        common::one_wire_battery(&service.sysfs());
        announce_one_wire(&mut service);
        let read = asked(&mut client, &call("GetState", &json!({}), false));
        assert_eq!(state(&read)["mains"], true, "{percent} %");
        assert_eq!(state(&read)["outside"], true, "{percent} %");
        assert_eq!(state(&read)["battery"]["percent"], percent);
        assert_eq!(state(&read)["battery"]["charging"], true, "{percent} %");
        assert_eq!(state(&read)["lowBattery"], false, "{percent} %");
        assert_eq!(state(&read)["poweringOff"], false, "{percent} %");
        let (_, journal) = service.stopped();
        left_out_once(&journal);
    }
}
