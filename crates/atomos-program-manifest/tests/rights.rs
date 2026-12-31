// SPDX-License-Identifier: Apache-2.0

//! What a program may do, generated from its manifest alone (decision 0411
//! item 5 and rule 3): the listing of three programs of different kinds
//! held to its golden copy -- a service, a helper's parent, and a part of a
//! person's session --, what it may never do read off the walls its unit is
//! compiled with, and a grant no vocabulary has a word for refused without
//! its reason.
//!
//! A listing changed is a reviewed diff: `ATOMOS_BLESS=1 cargo test -p
//! atomos-program-manifest --test rights` writes the copies again.

mod common;

use std::path::Path;

use atomos_program_manifest::rights::{Bound, Entry, Rights, Unreasoned};
use atomos_program_manifest::{
    Capability, ClockAccess, Device, Directories, Exception, Helpers, Kind, Limits, Network,
    PersonBus, PersonsOwn, ProgramManifest, Restart, Root, Screen, Session, Shown, SystemCalls,
    User,
};
use atomos_programs::{HomeBase, HomePlace};

use common::plain;

/// The golden copy of the listing `case`.
fn golden(case: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/rights")
        .join(format!("{case}.md"))
}

/// A service as the time service's steerer is: its own account, the one
/// capability its work is, a `/run` of its own with a socket it is shown,
/// a path it writes, a group it is in, and bounds.
fn service() -> ProgramManifest {
    ProgramManifest {
        kind: Kind::Notify,
        restart: Restart::OnceABoot,
        user: User::Fixed("atomos-steerer".to_owned()),
        groups: vec!["atomos-time".to_owned()],
        capabilities: vec![Capability::SetClock],
        writable: vec!["-/var/lib/atomos-time/saved".to_owned()],
        own_run: Some(vec![Shown::read("/run/atomos-time")]),
        directories: Directories {
            runtime: vec!["atomos-steerer".to_owned()],
            ..Directories::default()
        },
        private_devices: true,
        limits: Limits {
            memory: Some("32M".to_owned()),
            tasks: Some(2),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            "atomos-steerer",
            "Set the clock as the time service asks, within the image's bounds",
        )
        .running(&["/usr/lib/atomos/atomos-time", "steer"])
        .reaching(Network::Unix)
        .because(
            "atomos-time",
            "the time service's socket, which it answers, is this group's",
        )
        .because(
            "/var/lib/atomos-time/saved",
            "it keeps the last time it set there",
        )
        .because(
            "/run/atomos-time",
            "the time service's record, by which it bounds a step",
        )
    }
}

/// A program whose helpers confine themselves (decision 0139), a user of
/// the moment refused the privileged and the resources' calls, reaching
/// the internet and the hypervisor's clock.
fn helper() -> ProgramManifest {
    ProgramManifest {
        helpers: Helpers::Confined,
        refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
        devices: vec![Device::PtpClocks],
        clock: ClockAccess::Read,
        netlink: true,
        hidden: vec!["/etc/kea".to_owned()],
        ..ProgramManifest::new(
            "atomos-thumbnails",
            "Make the pictures' thumbnails in helpers that confine themselves",
        )
        .running(&["/usr/lib/atomos/atomos-thumbnails"])
        .reaching(Network::Internet)
    }
}

/// A part of a person's session: the person's account, the compositor's
/// screen on the first console, what of the person's home it sees, the
/// person's bus, and the realtime grant's exception.
fn app() -> ProgramManifest {
    ProgramManifest {
        user: User::Fixed("ada".to_owned()),
        session: Some(Session {
            pam: "atomos-desktop".to_owned(),
            console: 1,
            screen: Screen::NodesFromLogind,
        }),
        persons_own: Some(PersonsOwn {
            uid: 1000,
            home: "/home/ada".to_owned(),
            places: &[],
            runtime: true,
        }),
        person_bus: Some(PersonBus {
            uid: 1000,
            at: "/run/user/1000/bus".to_owned(),
        }),
        oom_score_adjust: Some(-100),
        ..ProgramManifest::new("atomos-shell", "The person's desktop shell")
            .running(&["/usr/lib/atomos/atomos-shell"])
            .reaching(Network::Unix)
            .excepted(Exception::RealtimeGrant)
    }
}

/// Verifies: REQ-SEC-283.
/// Each of the three kinds' listing is its golden copy, and says each
/// bound in its order. Technique: golden master over three manifests of
/// different kinds. Oracle: the copies, reviewed as a diff when blessed.
#[test]
fn a_service_a_helper_s_parent_and_a_session_s_part_are_listed_as_their_copies_say() {
    for (case, program) in [("service", service()), ("helper", helper()), ("app", app())] {
        let rights = Rights::of(&program).expect("every grant reasoned");
        let bounds: Vec<Bound> = rights
            .sections
            .iter()
            .map(|section| section.bound)
            .collect();
        assert_eq!(bounds, Bound::ALL, "{case}");
        let text = rights.text();
        for bound in Bound::ALL {
            assert!(
                text.contains(&format!("\n## {}\n", bound.title())),
                "{case}: {text}"
            );
        }
        atomos_testkit::golden::held(golden(case), text);
    }
}

/// Verifies: REQ-SEC-283.
/// What a program may never do is each line of the baseline its unit says:
/// at the closed end, every one of them; and a directive its case lifts is
/// no longer among them but said among its powers, with the unit's own
/// reason -- the listing and the unit cannot disagree. Technique: partition
/// over a closed manifest, one whose case lifts a directive, and one whose
/// grant leaves one out. Oracle: the walls' lines (`Walls::said`).
#[test]
fn what_it_may_never_do_is_what_its_unit_keeps_it_from() {
    let never = |program: &ProgramManifest| -> Vec<String> {
        let rights = Rights::of(program).expect("every grant reasoned");
        rights
            .sections
            .into_iter()
            .find(|section| section.bound == Bound::Never)
            .map_or_default(|section| {
                section
                    .entries
                    .into_iter()
                    .map(|entry| entry.grant)
                    .collect()
            })
    };
    let closed = never(&plain());
    for kept in [
        "gain a privilege its parent did not have",
        "write anywhere but where it is granted above",
        "load a kernel module",
        "set the clock, or read its discipline",
        "map memory both writable and executable",
        "reach a device it is not granted",
        "hold a capability",
        "open a socket",
    ] {
        assert!(
            closed.iter().any(|grant| grant == kept),
            "{kept}: {closed:?}"
        );
    }
    let browser = never(&plain().excepted(Exception::Browser));
    assert!(
        !browser
            .iter()
            .any(|grant| grant == "map memory both writable and executable"),
        "{browser:?}"
    );
    assert!(
        browser
            .iter()
            .any(|grant| grant == "make a namespace but of net pid user"),
        "{browser:?}"
    );
    let clock = ProgramManifest {
        capabilities: vec![Capability::SetClock],
        ..plain()
    };
    assert!(
        !never(&clock)
            .iter()
            .any(|grant| grant == "set the clock, or read its discipline")
    );
    let powers = Rights::of(&clock)
        .expect("every grant reasoned")
        .sections
        .into_iter()
        .find(|section| section.bound == Bound::Powers)
        .map_or_default(|section| section.entries);
    assert!(
        powers.iter().any(|entry| entry.grant == "CAP_SYS_TIME"
            && entry.because == "it keeps the clock, which is setting it"),
        "{powers:?}"
    );
    assert!(
        powers
            .iter()
            .any(|entry| entry.grant == "without ProtectClock="
                && entry
                    .because
                    .starts_with("setting the clock is what this unit is for")),
        "{powers:?}"
    );
}

/// Verifies: REQ-SEC-283.
/// A grant no vocabulary has a word for is refused without its reason,
/// naming the program, the grant and the key it is looked for by: a path
/// it writes -- by the path without systemd's `-` --, a path of `/run` it
/// is shown, and a group it is in; and is listed once reasoned. A root's
/// case reasons its own, by the case. Technique: partition over the three
/// kinds of such a grant, each with and without its reason. Oracle: the
/// rule (decision 0411, rule 3).
#[test]
fn a_grant_no_vocabulary_has_a_word_for_is_refused_without_its_reason() {
    let written = ProgramManifest {
        writable: vec!["-/srv/thing".to_owned()],
        ..plain()
    };
    let shown = ProgramManifest {
        own_run: Some(vec![Shown::read("/run/other")]),
        ..plain()
    };
    let member = ProgramManifest {
        groups: vec!["other".to_owned()],
        ..plain()
    };
    for (program, grant, key) in [
        (
            &written,
            "/srv/thing, to write, where it is there",
            "/srv/thing",
        ),
        (
            &shown,
            "/run/other, to read, where it is there",
            "/run/other",
        ),
        (&member, "a member of the group other", "other"),
    ] {
        let refused = Rights::of(program).expect_err("refused without its reason");
        assert_eq!(
            refused,
            Unreasoned::Grant {
                program: "thing".to_owned(),
                grant: grant.to_owned(),
                key: key.to_owned(),
            }
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "thing is granted {grant} with no reason: say why in its manifest's reasons, by \
                 {key:?} (decision 0411, rule 3)"
            )
        );
        let reasoned = program.clone().because(&format!("-{key}"), "it must");
        let text = Rights::of(&reasoned).expect("every grant reasoned").text();
        assert!(text.contains(&format!("- {grant}: it must\n")), "{text}");
        // A reason left behind by a grant taken away names nothing: refused.
        let stale = reasoned.because("/srv/gone", "it once wrote there");
        let refused = Rights::of(&stale).expect_err("a reason of no grant");
        assert_eq!(
            refused,
            Unreasoned::Reason {
                program: "thing".to_owned(),
                key: "/srv/gone".to_owned(),
            }
        );
        let text = refused.to_string();
        assert!(text.contains("names no path it writes"), "{text}");
    }
    // A reason by the notify socket, which its kind reasons, names no
    // grant of the manifest's map either.
    let notified = ProgramManifest {
        kind: Kind::Notify,
        ..plain()
    }
    .because("/run/systemd/notify", "it says it is ready");
    assert!(matches!(
        Rights::of(&notified),
        Err(Unreasoned::Reason { key, .. }) if key == "/run/systemd/notify"
    ));
    let root = ProgramManifest {
        user: User::Root(Root::Vault),
        kind: Kind::Notify,
        ..plain()
    };
    let text = Rights::of(&root).expect("every grant reasoned").text();
    assert!(
        text.contains(&format!(
            "- root: it {}; with only the powers below, under the whole baseline\n",
            Root::Vault.because()
        )),
        "{text}"
    );
    assert!(
        text.contains(
            "- /run/systemd/notify, to read: it tells systemd it is ready over its manager's \
             socket\n"
        ),
        "{text}"
    );
}

/// Verifies: REQ-SEC-283.
/// A program's listing lies where the build lays it, named as its unit is.
#[test]
fn a_listing_lies_under_the_documentation_by_its_program_s_name() {
    assert_eq!(
        atomos_programs::rights_listing("atomos-time"),
        "/usr/share/doc/atomos/rights/atomos-time.md"
    );
}

/// Verifies: REQ-SEC-283.
/// What no description says yet is said as such, never as nothing: the
/// part of the buses says that the names a program owns there and the
/// Varlink interfaces it serves are not said until roadmap M4.155, beside
/// its entries or none. An exception's power says what it lets the
/// program do, as its subject. And what a module adds to a part comes
/// after the manifest's entries of it, in that part. Technique: partition
/// over a part with entries and one without. Oracle: the listing's text.
#[test]
fn what_no_description_says_yet_is_said_and_a_module_adds_to_its_part() {
    let unsaid = Bound::Names
        .unsaid()
        .expect("the buses' part says what waits");
    assert!(unsaid.contains("M4.155"), "{unsaid}");
    for program in [plain(), app()] {
        let text = Rights::of(&program).expect("every grant reasoned").text();
        let part = text
            .split_once("## The buses it speaks on\n")
            .and_then(|(_, rest)| rest.split("\n## ").next())
            .unwrap_or_else(|| panic!("no part of buses:\n{text}"));
        assert!(part.contains(unsaid), "{part}");
    }
    for bound in Bound::ALL {
        assert_eq!(bound.unsaid().is_some(), bound == Bound::Names, "{bound:?}");
    }
    let text = Rights::of(&app()).expect("every grant reasoned").text();
    assert!(
        text.contains(&format!(
            "- the case of the grant of realtime scheduling: it {}\n",
            Exception::RealtimeGrant
                .because()
                .replace('<', "\\<")
                .replace('>', "\\>")
        )),
        "{text}"
    );
    let listed = Rights::of(&plain())
        .expect("every grant reasoned")
        .listed(
            Bound::Network,
            [Entry::of(
                "tcp/80 opened from the network lan",
                "the firewall opens it",
            )],
        )
        .text();
    let network = listed
        .split_once("## The network it reaches\n\n")
        .and_then(|(_, rest)| rest.split("\n## ").next())
        .unwrap_or_default();
    assert!(
        network.ends_with("- tcp/80 opened from the network lan: the firewall opens it\n"),
        "{network}"
    );
}

/// Verifies: REQ-SEC-283.
/// Each capability is said with its vocabulary's reason; a program of the
/// person's session that is not shown the person's runtime directory is
/// listed with the places of the home it sees alone, and with nothing of
/// the person's own where it sees none of them; a part its case
/// leaves empty says so; and what a module adds to a part the listing does
/// not hold changes nothing. Technique: one case a capability the three
/// copies above grant none of; partition over the runtime directory seen
/// and not, and places seen and none.
/// Oracle: the vocabulary's words, and the listing's text.
#[test]
fn each_capability_its_home_s_places_and_an_empty_part_are_said_as_they_are() {
    const PLACES: [HomePlace; 1] = [HomePlace {
        base: HomeBase::Config,
        name: "dconf",
        writes: false,
    }];
    let granted = ProgramManifest {
        capabilities: vec![
            Capability::SwitchUser,
            Capability::SignalOthers,
            Capability::WriteAudit,
        ],
        ..service()
    };
    let text = Rights::of(&granted).expect("every grant reasoned").text();
    for reason in [
        "it starts as root and becomes its own account",
        "it stops the helpers it starts as somebody else",
        "it logs a session in, to the audit log",
    ] {
        assert!(text.contains(&format!(": {reason}\n")), "{reason}:\n{text}");
    }
    let unshown = ProgramManifest {
        persons_own: Some(PersonsOwn {
            uid: 1000,
            home: "/home/ada".to_owned(),
            places: &PLACES,
            runtime: false,
        }),
        ..app()
    };
    let text = Rights::of(&unshown).expect("every grant reasoned").text();
    let own = text
        .lines()
        .find(|line| line.starts_with("- of the person's own, "))
        .unwrap_or_else(|| panic!("nothing of the person's own:\n{text}"));
    assert!(
        own.starts_with("- of the person's own, /home/ada/.config/dconf: "),
        "{own}"
    );
    let blind = ProgramManifest {
        persons_own: Some(PersonsOwn {
            uid: 1000,
            home: "/home/ada".to_owned(),
            places: &[],
            runtime: false,
        }),
        ..app()
    };
    let text = Rights::of(&blind).expect("every grant reasoned").text();
    assert!(!text.contains("of the person's own"), "{text}");
    let mut rights = Rights::of(&plain()).expect("every grant reasoned");
    for section in &mut rights.sections {
        if section.bound == Bound::Never {
            section.entries.clear();
        }
    }
    assert!(
        rights.text().contains(
            "## What it may never do\n\nIts case lifts every wall of the baseline; see its \
             powers.\n"
        ),
        "{}",
        rights.text()
    );
    rights
        .sections
        .retain(|section| section.bound != Bound::Network);
    let held = rights.clone();
    assert_eq!(
        rights.listed(
            Bound::Network,
            [Entry::of(
                "tcp/80 opened from the network lan",
                "the firewall opens it"
            )]
        ),
        held
    );
}

/// Verifies: REQ-SEC-283.
/// A case that lifts every wall -- the container host's -- has none of its
/// walls said, in its unit or in its listing: it is listed as root with
/// every power root has, every file, device, address family and
/// capability, the system bus as root, what root has of a part it is
/// granted nothing of its own in -- never "nothing beyond the baseline" --
/// and nothing it may never do; a case that lifts two keeps
/// the rest in both, its families as its unit names them. Technique:
/// partition over a case that lifts every wall and one that lifts two.
/// Oracle: the unit's lines (`Walls::lines`) and the listing's text.
#[test]
fn a_case_that_lifts_every_wall_says_none_in_its_unit_or_its_listing() {
    let host = ProgramManifest {
        user: User::Root(Root::ContainerHost),
        ..ProgramManifest::new("k3s", "Run k3s, a server of the site's cluster")
            .running(&["/usr/bin/k3s", "server"])
            .reaching(Network::Internet)
            .excepted(Exception::ContainerHost)
    };
    assert!(host.walls().lifted_whole());
    assert_eq!(host.walls().lines(), Vec::<String>::new());
    let text = Rights::of(&host).expect("every grant reasoned").text();
    for said in [
        "- root, with every power root has: ",
        "- every file of the machine, to read and write: ",
        "- every device of the machine: ",
        "- sockets of every address family: ",
        "- every capability: ",
        "## What it may never do\n\nIts case lifts every wall of the baseline; see its powers.\n",
    ] {
        assert!(text.contains(said), "{said:?}:\n{text}");
    }
    assert!(text.contains("- the system bus, as root: "), "{text}");
    assert!(
        text.contains(
            "## How much of the machine it may use\n\n- all of it that root has: its case lifts \
             every wall of the baseline, and none holds it here\n"
        ),
        "{text}"
    );
    for unsaid in [
        "under the whole baseline",
        "- hold a capability: ",
        "and no other",
        "Nothing beyond the baseline",
    ] {
        assert!(!text.contains(unsaid), "{unsaid:?}:\n{text}");
    }
    let session = app();
    assert!(!session.walls().lifted_whole());
    let lines = session.walls().lines();
    let families = lines
        .iter()
        .find_map(|line| line.strip_prefix("RestrictAddressFamilies="))
        .unwrap_or_else(|| panic!("no families: {lines:?}"));
    let text = Rights::of(&session).expect("every grant reasoned").text();
    for said in [
        format!(
            "- sockets of {}: ",
            families.split_whitespace().collect::<Vec<_>>().join(", ")
        ),
        "- gain a privilege its parent did not have: ".to_owned(),
    ] {
        assert!(text.contains(&said), "{said:?}:\n{text}");
    }
}

/// Verifies: REQ-SEC-283.
/// A listing is `CommonMark` that says each grant and reason as it is: an
/// angle bracket or an ampersand is escaped, so that a renderer neither
/// drops `<pid>` as a tag nor reads `&amp;` as a character. Technique:
/// error guessing -- each of the three characters, in a grant and in its
/// reason. Oracle: `CommonMark`'s backslash escapes.
#[test]
fn an_angle_bracket_or_an_ampersand_is_said_as_it_is() {
    let text = Rights::of(&plain())
        .expect("every grant reasoned")
        .listed(
            Bound::Files,
            [Entry::of(
                "/proc/<pid>/limits & /proc/<pid>/task",
                "it reads the caller's <limits> & &amp;",
            )],
        )
        .text();
    assert!(
        text.contains(
            "- /proc/\\<pid\\>/limits \\& /proc/\\<pid\\>/task: it reads the caller's \
             \\<limits\\> \\& \\&amp;\n"
        ),
        "{text}"
    );
    assert!(!text.contains("<pid>"), "{text}");
}
