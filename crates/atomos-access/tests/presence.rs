// SPDX-License-Identifier: Apache-2.0

//! Presence held to its five clauses, clause by clause, and to the rule
//! that a fact not known is never presence.

use atomos_access::presence::{
    Absence, Channel, Fact, Facts, Focus, Requester, SSH, Screen, Session, USER, presence,
};
use proptest::prelude::*;

/// A process's identity in these tests: a number, as a pidfd's inode is.
type Identity = u64;

/// The requester: process 7 of user 1000, in session 40, group 41.
const REQUESTER: Requester<Identity> = Requester {
    process: 7,
    uid: 1000,
    session: 40,
    group: 41,
};

/// Every clause holding: the requester's window focused in its person's
/// active desktop session, unlocked and shown, the dialog there.
fn all_present() -> Facts<'static, Identity> {
    Facts {
        requester: REQUESTER,
        session: Some(Session {
            uid: 1000,
            class: USER,
            service: "atomos-desktop",
            remote: false,
            seated: true,
            active: true,
        }),
        screen: Some(Screen {
            locked: false,
            switched_away: false,
            remote_input: false,
        }),
        focus: Some(Focus::Client(7)),
        channel: Some(Channel::Dialog),
        dialog: Some(true),
    }
}

/// Verifies: REQ-SEC-5. Every clause of the five, broken alone, is the
/// absence it names, and all holding is presence. Technique: decision table
/// of the clauses, one broken at a time (each-choice). Oracle:
/// permissionseverywhere section 6's clauses.
#[test]
fn each_clause_broken_alone_is_the_absence_it_names() {
    type Change = fn(&mut Facts<'static, Identity>);
    assert!(presence(&all_present()).is_ok());
    let broken: [(Change, Absence); 13] = [
        (
            |facts| facts.session.as_mut().expect("a session").uid = 1001,
            Absence::Stranger,
        ),
        (
            |facts| facts.session.as_mut().expect("a session").class = "greeter",
            Absence::Class("greeter".to_owned()),
        ),
        (
            |facts| facts.session.as_mut().expect("a session").service = SSH,
            Absence::Ssh,
        ),
        (
            |facts| facts.session.as_mut().expect("a session").remote = true,
            Absence::Remote,
        ),
        (
            |facts| facts.session.as_mut().expect("a session").seated = false,
            Absence::Unseated,
        ),
        (
            |facts| facts.session.as_mut().expect("a session").active = false,
            Absence::Inactive,
        ),
        (
            |facts| facts.screen.as_mut().expect("a screen").locked = true,
            Absence::Locked,
        ),
        (
            |facts| facts.screen.as_mut().expect("a screen").switched_away = true,
            Absence::SwitchedAway,
        ),
        (
            |facts| facts.screen.as_mut().expect("a screen").remote_input = true,
            Absence::RemoteInput,
        ),
        (
            |facts| facts.focus = Some(Focus::Client(8)),
            Absence::Background,
        ),
        (
            |facts| {
                facts.focus = Some(Focus::Terminal {
                    session: 40,
                    group: 42,
                });
            },
            Absence::Background,
        ),
        (
            |facts| facts.channel = Some(Channel::Requester),
            Absence::OwnInput,
        ),
        (|facts| facts.dialog = Some(false), Absence::NoDialog),
    ];
    for (change, absence) in broken {
        let mut facts = all_present();
        change(&mut facts);
        assert_eq!(presence(&facts), Err(absence.clone()), "{absence}");
    }
}

/// Verifies: REQ-SEC-5. The `terminal:` rule: a command in the focused
/// tab's foreground group of its session is present; one in another group
/// or another session -- a background job, a command in a tab behind -- is
/// not. Technique: partition of the requester's session and group against
/// the tab's. Oracle: permissionseverywhere section 3, the `terminal:` rule
/// (`setpgid(2)` admits only groups of the caller's own session).
#[test]
fn a_command_in_the_focused_tab_s_foreground_group_alone_is_present() {
    let tab = |session, group| Facts {
        focus: Some(Focus::Terminal { session, group }),
        ..all_present()
    };
    assert!(presence(&tab(40, 41)).is_ok());
    assert_eq!(presence(&tab(40, 99)), Err(Absence::Background));
    assert_eq!(presence(&tab(99, 41)), Err(Absence::Background));
}

/// Verifies: REQ-SEC-5. Each fact not known is the absence of that fact.
/// Technique: each-choice over the five facts. Oracle: the rule that a fact
/// the caller could not read is never presence.
#[test]
fn each_fact_not_known_is_its_own_absence() {
    let unknown = [
        (
            Facts {
                session: None,
                ..all_present()
            },
            Fact::Session,
        ),
        (
            Facts {
                screen: None,
                ..all_present()
            },
            Fact::Screen,
        ),
        (
            Facts {
                focus: None,
                ..all_present()
            },
            Fact::Focus,
        ),
        (
            Facts {
                channel: None,
                ..all_present()
            },
            Fact::Channel,
        ),
        (
            Facts {
                dialog: None,
                ..all_present()
            },
            Fact::Dialog,
        ),
    ];
    for (facts, fact) in unknown {
        assert_eq!(presence(&facts), Err(Absence::Unknown(fact)));
    }
}

#[test]
fn every_absence_says_what_is_missing() {
    let said = [
        (Absence::Unknown(Fact::Session), "the session is not known"),
        (Absence::Unknown(Fact::Screen), "the screen is not known"),
        (Absence::Unknown(Fact::Focus), "the focus is not known"),
        (Absence::Unknown(Fact::Channel), "the channel is not known"),
        (Absence::Unknown(Fact::Dialog), "the dialog is not known"),
        (Absence::Stranger, "the session is another user's"),
        (
            Absence::Class("manager".to_owned()),
            "the session is of class \"manager\", not a person's own",
        ),
        (Absence::Ssh, "the session is an SSH login"),
        (Absence::Remote, "the session is remote"),
        (Absence::Unseated, "the session is at no seat"),
        (
            Absence::Inactive,
            "the session is not the active one of its seat",
        ),
        (Absence::Locked, "the screen is locked"),
        (Absence::SwitchedAway, "another session is shown"),
        (
            Absence::RemoteInput,
            "a remote-input session drives the screen",
        ),
        (
            Absence::Background,
            "the requester is not in the foreground",
        ),
        (
            Absence::OwnInput,
            "the question would be put on the requester's own input",
        ),
        (Absence::NoDialog, "the protected dialog is not there"),
    ];
    for (absence, text) in said {
        assert_eq!(absence.to_string(), text);
    }
}

#[test]
fn a_class_logind_wrote_long_is_repeated_abridged() {
    let long = "c".repeat(100);
    let facts = Facts {
        session: Some(Session {
            class: &long,
            ..all_present().session.expect("a session")
        }),
        ..all_present()
    };
    assert_eq!(presence(&facts), Err(Absence::Class("c".repeat(32))));
}

/// Any facts, each known or not.
fn facts() -> impl Strategy<Value = (Facts<'static, Identity>, [bool; 5])> {
    let class = prop_oneof![Just(USER), Just("greeter"), Just("manager")];
    let service = prop_oneof![Just("atomos-desktop"), Just(SSH)];
    (
        (class, service, 999u32..=1001, any::<[bool; 3]>()),
        any::<[bool; 3]>(),
        prop_oneof![
            (6u64..=8).prop_map(Focus::Client),
            (39u32..=41, 40u32..=42)
                .prop_map(|(session, group)| Focus::Terminal { session, group }),
        ],
        prop_oneof![Just(Channel::Dialog), Just(Channel::Requester)],
        any::<bool>(),
        any::<[bool; 5]>(),
    )
        .prop_map(
            |(
                (class, service, uid, [remote, seated, active]),
                screen,
                focus,
                channel,
                dialog,
                known,
            )| {
                let facts = Facts {
                    requester: REQUESTER,
                    session: known[0].then_some(Session {
                        uid,
                        class,
                        service,
                        remote,
                        seated,
                        active,
                    }),
                    screen: known[1].then_some(Screen {
                        locked: screen[0],
                        switched_away: screen[1],
                        remote_input: screen[2],
                    }),
                    focus: known[2].then_some(focus),
                    channel: known[3].then_some(channel),
                    dialog: known[4].then_some(dialog),
                };
                (facts, known)
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-5. A presence fact missing is never presence, and
    /// presence is exactly the conjunction of the clauses. Technique:
    /// property over generated facts. Oracle: permissionseverywhere section
    /// 6, its clauses written as one boolean formula.
    #[test]
    fn presence_is_every_fact_known_and_every_clause_holding((facts, known) in facts()) {
        let holds = facts.session.is_some_and(|session| {
            session.uid == 1000
                && session.class == USER
                && session.service != SSH
                && !session.remote
                && session.seated
                && session.active
        }) && facts.screen.is_some_and(|screen| {
            !screen.locked && !screen.switched_away && !screen.remote_input
        }) && facts.focus.is_some_and(|focus| match focus {
            Focus::Client(client) => client == 7,
            Focus::Terminal { session, group } => session == 40 && group == 41,
        }) && facts.channel == Some(Channel::Dialog)
            && facts.dialog == Some(true);
        prop_assert_eq!(presence(&facts).is_ok(), holds);
        if known.contains(&false) {
            prop_assert!(presence(&facts).is_err());
        }
    }
}
