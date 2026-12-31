// SPDX-License-Identifier: Apache-2.0

//! What `atomos-authority` does run as a program: says its version, as
//! every atomos program does (decision 0068); refuses to serve without its
//! one word, the image's table, or with a table that does not read;
//! serves the bus `DBUS_SYSTEM_BUS_ADDRESS` names -- a bus of the test's
//! own -- once it holds its name, saying `READY=1` to the socket
//! `NOTIFY_SOCKET` names, and answers a check of this test's own process
//! with its record; ends with 0 when its bus ends; ends with 1, said,
//! where its name is another's; and, stopped and killed in the middle of a
//! check, authorises nothing.

mod common;

use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::Instant;

use atomos_authority::interface::{INTERFACE, PATH, REASON};
use atomos_authority_model::bus::NAME;
use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified;
use atomos_dbus::value::Value;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

use common::{CHVT, PATIENCE, asked, call_on, check, details, result, subject, table};

/// The program, started with `arguments` on the bus at `address`, telling
/// systemd's socket at `notify`; what it says on standard error kept.
fn started(arguments: &[&Path], address: &str, notify: &Path) -> Child {
    atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-authority"))
        .args(arguments)
        .env("DBUS_SYSTEM_BUS_ADDRESS", address)
        .env("NOTIFY_SOCKET", notify)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program starts")
}

/// What `child` said on standard error, once it ended within its bound.
fn ended_saying(child: Child) -> (Option<i32>, String) {
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
        "the program ended"
    );
    let output = child.wait_with_output().expect("its output");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-authority"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-authority"))
    );
}

/// Verifies: REQ-SEC-4. Without its table, or with one that does not read,
/// the program serves nothing: it ends with 1 and says why -- with the
/// usage status, 2, where its command line names no table. Technique:
/// fault injection. Oracle: decision 0297 point 4 -- no check is answered
/// from anything but the image's table.
#[test]
fn the_program_without_a_table_that_reads_serves_nothing() {
    let directory = atomos_testkit::shallow::directory("authority-table").expect("a directory");
    let broken = directory.path().join("table.json");
    std::fs::write(&broken, "{").expect("written");
    let absent = directory.path().join("absent.json");
    let nowhere = format!("unix:path={}", directory.path().join("nothing").display());
    let notify = directory.path().join("nobody");
    let (code, out) = ended_saying(started(&[], &nowhere, &notify));
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("missing table operand"), "{out}");
    for (arguments, said) in [
        (
            vec![absent.as_path()],
            format!(
                "the authority's table {} could not be read: ",
                absent.display()
            ),
        ),
        (
            vec![broken.as_path()],
            format!("the authority's table {} does not read: ", broken.display()),
        ),
    ] {
        let (code, out) = ended_saying(started(&arguments, &nowhere, &notify));
        assert_eq!(code, Some(1), "{out}");
        assert!(out.contains(&said), "{out}");
    }
}

/// Verifies: REQ-SEC-4. A system bus's address that is no text is
/// refused, never replaced by the bus's usual place: the program ends with
/// 1, saying so, its table read and nothing served. Technique: fault
/// injection. Oracle: `atomos_dbus::address::of_the_process`, the one
/// reader of the address (coretech-r126 E-1).
#[test]
fn the_program_refuses_a_bus_address_that_is_no_text() {
    use std::os::unix::ffi::OsStringExt as _;
    let directory = atomos_testkit::shallow::directory("authority-address").expect("a directory");
    let written = directory.path().join("table.json");
    std::fs::write(&written, table().json().expect("written")).expect("the table");
    let child = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-authority"))
        .arg(&written)
        .env(
            "DBUS_SYSTEM_BUS_ADDRESS",
            std::ffi::OsString::from_vec(b"unix:path=/run/\xff".to_vec()),
        )
        .env("NOTIFY_SOCKET", directory.path().join("nobody"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program starts");
    let (code, out) = ended_saying(child);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains(
            "the system bus's address could not be read: DBUS_SYSTEM_BUS_ADDRESS holds no UTF-8 \
             text"
        ),
        "{out}"
    );
}

/// Verifies: REQ-SEC-242. The program serves its bus once its name is its
/// own, answers a check of the caller's own process at once -- an action
/// the image lacks, which no dialog answers yet -- and records it; a second
/// program finds the name taken; the first ends with its bus. Technique:
/// scenario. Oracle: polkit's interface description and decision 0297
/// point 4.
#[test]
fn the_program_serves_its_bus_and_ends_with_it() {
    let directory = atomos_testkit::shallow::directory("authority-serve").expect("a directory");
    let written = directory.path().join("table.json");
    std::fs::write(&written, table().json().expect("written")).expect("the table");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
    let mut bus = Bus::configured("authority", Configuration::system().owning(NAME));
    let program = started(&[written.as_path()], bus.address(), &notify);
    let mut said = [0_u8; 64];
    let Ok(length) = Uninterrupted::new(&systemd, Timeout::Start.duration())
        .received(|socket| socket.recv(&mut said))
    else {
        panic!("no READY=1 said: {:?}", ended_saying(program));
    };
    assert_eq!(&said[..length], b"READY=1");
    let mut client = bus.connect();
    let unique = client.unique_name().to_string();
    let answer = asked(
        &mut client,
        "CheckAuthorization",
        check(
            subject(
                "system-bus-name",
                vec![("name", Value::from(unique.as_str()))],
            ),
            "org.example.Absent.do",
            details(&[]),
        ),
    )
    .expect("answered");
    assert_eq!(
        result(&answer),
        (
            false,
            false,
            vec![(
                REASON.to_owned(),
                "nobody is present to authenticate: the protected dialog is not there".to_owned()
            )]
        )
    );
    let second = started(
        &[written.as_path()],
        bus.address(),
        &directory.path().join("nobody"),
    );
    let (code, out) = ended_saying(second);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("org.freedesktop.PolicyKit1 is owned by another process"),
        "{out}"
    );
    drop(client);
    bus.stop();
    let (code, out) = ended_saying(program);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("authorise org.example.Absent.do: refuse (default)"),
        "{out}"
    );
    assert!(out.contains("the system bus ended"), "{out}");
}

/// Verifies: REQ-SEC-4. An authority stopped in the middle of a check, and
/// killed then, authorises nothing: its caller is answered by the bus that
/// no answer came -- an error, never `is_authorized` -- within its bound.
/// Technique: fault injection (`SIGSTOP` with a check sent, then
/// `SIGKILL`). Oracle: fail closed (decision 0297 point 4; the
/// CVE-2021-3560 class, an error on the way never grants).
#[test]
fn an_authority_stopped_in_the_middle_of_a_check_authorises_nothing() {
    use atomos_syscall_process::process::{Pid, Signal, kill_process};
    let directory = atomos_testkit::shallow::directory("authority-stop").expect("a directory");
    let written = directory.path().join("table.json");
    std::fs::write(&written, table().json().expect("written")).expect("the table");
    let notify = directory.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).expect("systemd's socket");
    let mut bus = Bus::configured("authority", Configuration::system().owning(NAME));
    let mut program = started(&[written.as_path()], bus.address(), &notify);
    let mut said = [0_u8; 64];
    let Ok(length) = Uninterrupted::new(&systemd, Timeout::Start.duration())
        .received(|socket| socket.recv(&mut said))
    else {
        panic!("no READY=1 said: {:?}", ended_saying(program));
    };
    assert_eq!(&said[..length], b"READY=1");
    let mut client = bus.connect();
    let stopped = Pid::from_raw(i32::try_from(program.id()).expect("a pid")).expect("a pid");
    kill_process(stopped, Signal::STOP).expect("the authority stopped");
    let unique = client.unique_name().to_string();
    let call = call_on(
        PATH,
        INTERFACE,
        "CheckAuthorization",
        check(
            subject(
                "system-bus-name",
                vec![("name", Value::from(unique.as_str()))],
            ),
            CHVT,
            details(&[]),
        ),
    );
    let serial = client.send(&call, PATIENCE).expect("sent");
    // The bus takes one connection's messages in order: once it answers
    // this client's next call, the check is queued to the stopped
    // authority, which still owns its name -- killed only then, so that the
    // bus answers for it, and never that nobody owned the name.
    let whose = Message::method_call(specified::BUS_PATH, "GetNameOwner")
        .and_then(|asked| asked.with_interface(specified::BUS))
        .and_then(|asked| asked.with_destination(specified::BUS.word()))
        .and_then(|asked| asked.with_body(vec![Value::from(NAME)]))
        .expect("a call");
    let owned = client.call(&whose, PATIENCE).expect("the bus answers");
    assert_eq!(owned.kind(), Kind::MethodReturn, "{owned:?}");
    program.kill().expect("the authority killed");
    let began = Instant::now();
    let answer = std::iter::from_fn(|| {
        let left = Timeout::Answer.duration().saturating_sub(began.elapsed());
        client.receive(left).expect("received")
    })
    .find(|message| message.reply_serial() == Some(serial))
    .expect("an answer within the bound");
    assert_eq!(answer.kind(), Kind::Error);
    assert_eq!(
        answer.error_name().map(ToString::to_string),
        Some(specified::NO_REPLY.word().to_owned())
    );
    drop(client);
    bus.stop();
    let (code, _) = ended_saying(program);
    assert_eq!(code, None, "killed");
}
