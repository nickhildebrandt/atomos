// SPDX-License-Identifier: Apache-2.0

//! What `atomos-portal` does run as a program: answers its command line as
//! its tree says, `--help` and `--version` among it; ends saying why where
//! the session's bus is not named or not there, or its name is another's;
//! and serves its name until the bus closes the connection -- or ends
//! saying so where the bus breaks the protocol. Its buses are scripted ones of the test's own
//! (`atomos_testkit_bus::bus::Scripted`), which answer the program's questions
//! as the test's script says.

use std::num::NonZeroU32;

use atomos_dbus::message::{Flags, Message};
use atomos_dbus::specified::{ACCESS_DENIED, FAILED, NAME_HAS_NO_OWNER};
use atomos_dbus::value::Value;
use atomos_journal::message::Message as Catalogued;
use atomos_journal::message::portal::{PORTAL_ENDED, PORTAL_MESSAGES_LET_GO};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::run::Run;
use atomos_testkit_bus::bus::{Client, Scripted};

/// A bus the test scripts, the one connection it accepts authenticated,
/// passing descriptors, and its `Hello` answered before `script` goes on.
fn welcomed(script: impl FnOnce(&mut Client) + Send + 'static) -> Scripted {
    Scripted::serve(|client| {
        client.authenticate(true);
        client.welcome();
        script(client);
    })
}

/// The program, its session's bus at `address`, its settings' files out of
/// reach.
fn program(address: &str) -> Run {
    Run::new(env!("CARGO_BIN_EXE_atomos-portal"))
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .env("HOME", "/nonexistent")
        .env("XDG_CONFIG_HOME", "relative")
        .env("XDG_DATA_DIRS", "")
        .env("XDG_CURRENT_DESKTOP", "atomos:GNOME")
        .env_remove("DCONF_PROFILE")
}

/// The program's standard error, its status, as it ended.
fn ended(run: Run) -> (Option<i32>, String) {
    let out = run.output().expect("the program runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Whether `said`, the program's standard error, holds an entry of
/// `message` at `level` -- a stream shows it as `<level>[name] text` --
/// that names `data`.
fn entry(said: &str, message: &Catalogued, level: u8, data: &str) -> bool {
    let start = format!("<{level}>[{}] ", message.name);
    said.lines()
        .any(|line| line.starts_with(&start) && line.contains(data))
}

/// The portal's questions before its name read and answered -- the rules
/// of dconf's notices, from dconf's name alone, and of that name's holder,
/// and who holds it, nobody -- and then its `RequestName` read.
fn asked_for_its_name(peer: &mut Client) -> Message {
    asked_for_its_name_flooded(peer, |_| {})
}

/// [`asked_for_its_name`], `flood` run while the first rule waits for its
/// answer.
fn asked_for_its_name_flooded(peer: &mut Client, flood: impl FnOnce(&mut Client)) -> Message {
    let mut flood = Some(flood);
    for heard in [
        "type='signal',sender='ca.desrt.dconf',interface='ca.desrt.dconf.Writer',member='Notify'",
        "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',\
         member='NameOwnerChanged',path='/org/freedesktop/DBus',arg0='ca.desrt.dconf'",
    ] {
        let rule = peer.message();
        assert_eq!(rule.member().map(AsRef::as_ref), Some("AddMatch"));
        assert_eq!(rule.body().expect("a body")[0], Value::from(heard));
        if let Some(flood) = flood.take() {
            flood(peer);
        }
        peer.answer(&rule, Vec::new());
    }
    nobody_holds_dconf(peer);
    let name = peer.message();
    assert_eq!(name.member().map(AsRef::as_ref), Some("RequestName"));
    assert_eq!(
        name.body().expect("a body")[0],
        Value::from("org.freedesktop.portal.Desktop")
    );
    name
}

/// The portal's question who holds dconf's name read, and answered that
/// nobody does.
fn nobody_holds_dconf(peer: &mut Client) {
    let holder = peer.message();
    assert_eq!(holder.member().map(AsRef::as_ref), Some("GetNameOwner"));
    assert_eq!(
        holder.body().expect("a body")[0],
        Value::from("ca.desrt.dconf")
    );
    let nobody = Message::error(&holder, NAME_HAS_NO_OWNER, "nobody holds it").expect("a refusal");
    peer.send(&nobody);
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_portal::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit_programs::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-portal")),
            &atomos_portal::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

/// Without a home, the person's settings and data have no place: the
/// program says so and ends, rather than look for them anywhere else.
///
/// Verifies: REQ-DIRECTORIES-2. Technique: partition. Oracle: specification.
#[test]
fn the_program_without_a_home_says_so_and_ends() {
    for home in [None, Some("relative")] {
        let run = program(atomos_testkit::run::CLOSED).env_remove("XDG_DATA_HOME");
        let run = match home {
            Some(home) => run.env("HOME", home),
            None => run.env_remove("HOME"),
        };
        let (code, said) = ended(run);
        assert_eq!(code, Some(1));
        assert!(
            said.ends_with(&format!(
                "<3>[{}] the person's files have no place: \
                 neither XDG_CONFIG_HOME nor HOME names an absolute path\n",
                PORTAL_ENDED.name
            )),
            "{home:?}: {said}"
        );
    }
}

#[test]
fn the_program_without_a_session_bus_says_so_and_ends() {
    // Neither named nor in a runtime directory.
    let (code, said) = ended(
        program("")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR"),
    );
    assert_eq!(code, Some(1));
    assert!(
        entry(
            &said,
            &PORTAL_ENDED,
            3,
            "the session's bus is not named: neither DBUS_SESSION_BUS_ADDRESS nor \
             XDG_RUNTIME_DIR names the session bus"
        ),
        "{said}"
    );
    let (code, said) = ended(program(atomos_testkit::run::CLOSED));
    assert_eq!(code, Some(1));
    assert!(
        entry(
            &said,
            &PORTAL_ENDED,
            3,
            &format!(
                "the bus at {} could not be connected to",
                atomos_testkit::run::CLOSED
            )
        ),
        "{said}"
    );
}

#[test]
fn the_program_whose_name_another_holds_or_is_refused_ends() {
    let held = welcomed(|peer| {
        let name = asked_for_its_name(peer);
        peer.answer(&name, vec![Value::Uint32(3)]);
    });
    let (code, said) = ended(program(held.address()));
    held.ended();
    assert_eq!(code, Some(1));
    assert!(
        entry(
            &said,
            &PORTAL_ENDED,
            3,
            "org.freedesktop.portal.Desktop is held by another program"
        ),
        "{said}"
    );
    let refused = welcomed(|peer| {
        let name = asked_for_its_name(peer);
        let refusal = Message::error(&name, ACCESS_DENIED, "no").expect("a refusal");
        peer.send(&refusal);
    });
    let (code, said) = ended(program(refused.address()));
    refused.ended();
    assert_eq!(code, Some(1));
    assert!(
        entry(
            &said,
            &PORTAL_ENDED,
            3,
            "org.freedesktop.portal.Desktop could not be taken: the call was refused as org.freedesktop.DBus.Error.AccessDenied: no"
        ),
        "{said}"
    );
}

#[test]
fn the_program_refused_dconf_s_notices_ends() {
    let refused = welcomed(|peer| {
        let rule = peer.message();
        let refusal = Message::error(&rule, ACCESS_DENIED, "no").expect("a refusal");
        peer.send(&refusal);
    });
    let (code, said) = ended(program(refused.address()));
    refused.ended();
    assert_eq!(code, Some(1));
    assert!(
        entry(
            &said,
            &PORTAL_ENDED,
            3,
            "dconf could not be followed: the session's bus failed: the call was refused as org.freedesktop.DBus.Error.AccessDenied: no"
        ),
        "{said}"
    );
}

#[test]
fn messages_let_go_while_the_program_waited_make_it_ask_dconf_s_holder_again() {
    let bus = welcomed(|peer| {
        let name = asked_for_its_name_flooded(peer, |peer| {
            // More than the connection keeps while a call waits: 17 MiB.
            let large = Value::from("x".repeat(1 << 20));
            for _ in 0..17 {
                let signal = Message::signal("/a", atomos_namespace::name!("Test", "Loud"), "Said")
                    .and_then(|signal| signal.with_sender(":1.9"))
                    .and_then(|signal| signal.with_body(vec![large.clone()]))
                    .expect("a signal");
                peer.send(&signal);
            }
        });
        peer.answer(&name, vec![Value::Uint32(1)]);
        // Asked again, what was let go perhaps dconf's name changing hands.
        nobody_holds_dconf(peer);
    });
    let (code, said) = ended(program(bus.address()));
    bus.ended();
    assert_eq!(code, Some(0), "{said}");
    assert!(entry(&said, &PORTAL_MESSAGES_LET_GO, 4, ""), "{said}");
}

#[test]
fn the_program_serves_until_the_bus_closes_and_ends_where_it_breaks() {
    let closing = welcomed(|peer| {
        let name = asked_for_its_name(peer);
        peer.answer(&name, vec![Value::Uint32(1)]);
    });
    let (code, said) = ended(program(closing.address()));
    closing.ended();
    assert_eq!(code, Some(0), "{said}");
    let breaking = welcomed(|peer| {
        let name = asked_for_its_name(peer);
        peer.answer(&name, vec![Value::Uint32(1)]);
        // A byte order no message has.
        peer.write(&[b'x'; 16]);
    });
    let (code, said) = ended(program(breaking.address()));
    breaking.ended();
    assert_eq!(code, Some(1));
    assert!(
        entry(
            &said,
            &PORTAL_ENDED,
            3,
            "the session's bus failed: a message broke the protocol"
        ),
        "{said}"
    );
}

#[test]
fn a_call_without_answer_is_not_answered_and_one_that_does_not_read_is_refused() {
    let bus = welcomed(|peer| {
        let name = asked_for_its_name(peer);
        peer.answer(&name, vec![Value::Uint32(1)]);
        // A second answer to the portal's question, which nothing waits
        // for: passed over, nothing said back.
        let late = Message::error(&name, FAILED, "late").expect("an error");
        peer.send(&late);
        let call = |member: &str, body: Vec<Value>| {
            Message::method_call("/org/freedesktop/portal/desktop", member)
                .and_then(|call| {
                    call.with_interface(ReverseDomainName::standard(
                        Standard::FreeDesktop,
                        "org.freedesktop.portal.Settings",
                    ))
                })
                .and_then(|call| call.with_destination("org.freedesktop.portal.Desktop"))
                .and_then(|call| call.with_sender(":1.2"))
                .and_then(|call| call.with_body(body))
                .expect("a call")
        };
        // Asked for no answer.
        let quiet =
            call("ReadOne", vec!["QQQQ".into(), "k".into()]).with_flags(Flags::NO_REPLY_EXPECTED);
        peer.send(&quiet);
        // Its first argument no UTF-8, which a bus that checks bodies never
        // passes on: the portal refuses it, and serves on.
        let (broken, mut bytes) = peer.encoded(&call("ReadOne", vec!["QQQQ".into(), "k".into()]));
        let at = bytes
            .windows(4)
            .rposition(|window| window == b"QQQQ")
            .expect("the text");
        bytes[at..at + 4].copy_from_slice(&[0xff; 4]);
        peer.write(&bytes);
        let answer = peer.message();
        assert_eq!(
            answer.reply_serial().map(NonZeroU32::get),
            Some(broken),
            "the first answer is the broken call's"
        );
        assert_eq!(
            answer.error_name().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );
    });
    let (code, said) = ended(program(bus.address()));
    bus.ended();
    assert_eq!(code, Some(0), "{said}");
}
