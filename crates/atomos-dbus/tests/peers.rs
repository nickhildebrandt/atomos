// SPDX-License-Identifier: Apache-2.0

//! The codec and the client held to the implementations the rest of the
//! machine speaks with (decision 0150): systemd's sd-bus (`busctl`),
//! GLib's GDBus (`gdbus`) and libdbus (`dbus-send`). Through atomos's own
//! broker (`atomos-bus`), each calls an object this crate's client serves --
//! answered in the byte order the machine does not use, so each reads the
//! other -- and sends a signal this crate's client receives; and each
//! authenticates against this crate's server side directly, with no
//! broker between, and calls it. And libdbus and this crate's
//! reader of addresses are given the same addresses: each refuses one
//! for a byte left unescaped where the other does. And GDBus and sd-bus
//! read an object served from its description (`served`): its
//! introspection document, by their own parsers, and its properties.
//!
//! Oracles (§5d rule 33): each asks Debian's program, as an image installs
//! it, pinned and laid over the machine's own in a namespace of its own
//! (decision 0077), and the mechanism stage lays them out and runs them
//! (their oracle group, in `ci/oracles.tsv`).

#[expect(
    dead_code,
    reason = "the crate's test programs share the helpers, and this one uses some of them"
)]
mod common;

use std::process::Output;
use std::thread::JoinHandle;

use atomos_dbus::address;
use atomos_dbus::connection::Connection;
use atomos_dbus::description::{Access, Argument, Interface, Method, Object, Property, Signal};
use atomos_dbus::marshalling::Endianness;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::served::{self, Implementation, Outcome};
use atomos_dbus::signature::{Signature, Type};
use atomos_dbus::specified::UNKNOWN_METHOD;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_testkit::run::Run;
use atomos_testkit_bus::bus::{Client, Scripted};

use common::bus::{Bus, PATIENCE, connected};

/// The name the object is served under, and its interface.
const TEST: ReverseDomainName = atomos_namespace::name!("Test");

/// [`TEST`]'s text, as a destination and the tools take it.
const NAME: &str = TEST.word();

/// Its path.
const PATH: &str = "/de/ts13/atomos/Test";

/// The arguments of every type `busctl` and `gdbus` send, as `busctl`
/// takes them.
const BUSCTL: [&str; 23] = [
    "ybnqiuxtdsogvas(sa{sv})",
    "7",
    "true",
    "-2",
    "3",
    "-4",
    "5",
    "-6",
    "7",
    "1.5",
    "text",
    "/a/b",
    "a{sv}",
    "s",
    "inner",
    "2",
    "x",
    "y",
    "first",
    "1",
    "key",
    "u",
    "8",
];

/// The same, as `gdbus` takes them: `GVariant`'s text.
const GDBUS: [&str; 15] = [
    "byte 7",
    "true",
    "int16 -2",
    "uint16 3",
    "-4",
    "uint32 5",
    "int64 -6",
    "uint64 7",
    "1.5",
    "'text'",
    "objectpath '/a/b'",
    "signature 'a{sv}'",
    "<'inner'>",
    "['x', 'y']",
    "('first', {'key': <uint32 8>})",
];

/// What `dbus-send` takes, which writes no signature and no structure.
const DBUS_SEND: [&str; 14] = [
    "byte:7",
    "boolean:true",
    "int16:-2",
    "uint16:3",
    "int32:-4",
    "uint32:5",
    "int64:-6",
    "uint64:7",
    "double:1.5",
    "string:text",
    "objpath:/a/b",
    "variant:string:inner",
    "array:string:x,y",
    "dict:string:uint32:key,8",
];

/// The basic values all three send first, as this crate reads them.
fn basic() -> Vec<Value> {
    vec![
        Value::Byte(7),
        Value::Boolean(true),
        Value::Int16(-2),
        Value::Uint16(3),
        Value::Int32(-4),
        Value::Uint32(5),
        Value::Int64(-6),
        Value::Uint64(7),
        Value::Double(1.5),
        "text".into(),
        ObjectPath::read("/a/b").expect("a path").into(),
    ]
}

/// What `busctl` and `gdbus` send, as this crate reads it.
fn what_sd_bus_and_gdbus_send() -> Vec<Value> {
    let mut values = basic();
    values.extend([
        Signature::read("a{sv}").expect("a signature").into(),
        Value::Variant(Box::new("inner".into())),
        Array::new(Type::String, vec!["x".into(), "y".into()])
            .expect("strings")
            .into(),
        Value::Struct(vec![
            "first".into(),
            Array::dictionary(
                Type::String,
                Type::Variant,
                vec![("key".into(), Value::Variant(Box::new(Value::Uint32(8))))],
            )
            .expect("a dictionary")
            .into(),
        ]),
    ]);
    values
}

/// What `dbus-send` sends, as this crate reads it.
fn what_dbus_send_sends() -> Vec<Value> {
    let mut values = basic();
    values.extend([
        Value::Variant(Box::new("inner".into())),
        Array::new(Type::String, vec!["x".into(), "y".into()])
            .expect("strings")
            .into(),
        Array::dictionary(
            Type::String,
            Type::Uint32,
            vec![("key".into(), Value::Uint32(8))],
        )
        .expect("a dictionary")
        .into(),
    ]);
    values
}

/// `gdbus`'s print of [`what_sd_bus_and_gdbus_send`].
const GDBUS_SAID: &str = "(byte 0x07, true, int16 -2, uint16 3, -4, uint32 5, int64 -6, \
    uint64 7, 1.5, 'text', objectpath '/a/b', signature 'a{sv}', <'inner'>, ['x', 'y'], \
    ('first', {'key': <uint32 8>}))\n";

/// `busctl`'s print of [`what_sd_bus_and_gdbus_send`].
const BUSCTL_SAID: &str = "ybnqiuxtdsogvas(sa{sv}) 7 true -2 3 -4 5 -6 7 1.5 \"text\" \"/a/b\" \
    \"a{sv}\" s \"inner\" 2 \"x\" \"y\" \"first\" 1 \"key\" u 8\n";

/// `dbus-send`'s print of [`what_dbus_send_sends`], past its first line.
const DBUS_SEND_SAID: &str = "   byte 7
   boolean true
   int16 -2
   uint16 3
   int32 -4
   uint32 5
   int64 -6
   uint64 7
   double 1.5
   string \"text\"
   object path \"/a/b\"
   variant       string \"inner\"
   array [
      string \"x\"
      string \"y\"
   ]
   array [
      dict entry(
         string \"key\"
         uint32 8
      )
   ]
";

/// `program`, Debian's pinned ([`atomos_testkit_oracles::oracle::words`]), to be
/// given its arguments and run.
fn pinned(program: &str) -> Run {
    let words = atomos_testkit_oracles::oracle::words(program);
    Run::new(&words[0]).args(&words[1..])
}

/// What `program` said with `arguments`, having ended well.
fn said(program: &str, arguments: &[&str]) -> String {
    said_on(pinned(program), program, arguments)
}

/// What `run` of `program` said with `arguments`, having ended well.
fn said_on(run: Run, program: &str, arguments: &[&str]) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = run
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    let said = String::from_utf8(stdout).expect("UTF-8");
    assert!(
        status.success(),
        "{program} {arguments:?}: {status}\n{said}{}",
        String::from_utf8_lossy(&stderr)
    );
    said
}

/// `busctl` asked to call `Echo` on the bus at `address`.
fn busctl_call(address: &str) -> String {
    let address = format!("--address={address}");
    let mut arguments = vec![address.as_str(), "call", NAME, PATH, NAME, "Echo", "--"];
    arguments.extend(BUSCTL);
    said("busctl", &arguments)
}

/// `gdbus` asked to call `Echo` on the bus at `address`.
fn gdbus_call(address: &str) -> String {
    let mut arguments = vec![
        "call",
        "--address",
        address,
        "--dest",
        NAME,
        "--object-path",
        PATH,
        "--method",
        "de.ts13.atomos.Test.Echo",
        "--",
    ];
    arguments.extend(GDBUS);
    said("gdbus", &arguments)
}

/// `dbus-send` asked to call `Echo` on the bus at `address`: what it
/// printed of the answer, past the line that names it.
fn dbus_send_call(address: &str) -> String {
    let address = format!("--bus={address}");
    let destination = format!("--dest={NAME}");
    let mut arguments = vec![
        address.as_str(),
        "--print-reply",
        destination.as_str(),
        PATH,
        "de.ts13.atomos.Test.Echo",
    ];
    arguments.extend(DBUS_SEND);
    let said = said("dbus-send", &arguments);
    let (named, printed) = said.split_once('\n').expect("a line naming the answer");
    assert!(named.starts_with("method return "), "{named}");
    printed.to_owned()
}

/// The object: `Echo` answered with what it was given, in the byte order
/// other than the machine's, every other method refused, until `Quit`:
/// what `Echo` was called with, in order.
fn serve(bus: &Bus) -> JoinHandle<Vec<Vec<Value>>> {
    let mut connection = connected(bus);
    assert_eq!(
        connection
            .request_name(TEST, 4, PATIENCE)
            .expect("the name"),
        1,
        "the primary owner"
    );
    let other = match Endianness::NATIVE {
        Endianness::Little => Endianness::Big,
        Endianness::Big => Endianness::Little,
    };
    std::thread::spawn(move || {
        let mut called = Vec::new();
        loop {
            let call = connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("a call before the test ends");
            if call.kind() != Kind::MethodCall {
                continue;
            }
            let member = call.member().map_or_else(String::new, ToString::to_string);
            let answer = match member.as_str() {
                "Echo" => Message::method_return(&call)
                    .and_then(|answer| answer.with_body(call.body().expect("its body").to_vec()))
                    .map(|answer| answer.with_endianness(other)),
                "Quit" => Message::method_return(&call),
                _ => Message::error(&call, UNKNOWN_METHOD, "no"),
            }
            .expect("an answer");
            connection.send(&answer, PATIENCE).expect("answered");
            match member.as_str() {
                "Echo" => called.push(call.body().expect("its body").to_vec()),
                "Quit" => return called,
                _ => {}
            }
        }
    })
}

/// The object asked to end: what it was called with.
fn quit(bus: &Bus, serving: JoinHandle<Vec<Vec<Value>>>) -> Vec<Vec<Value>> {
    let quit = Message::method_call(PATH, "Quit")
        .and_then(|quit| quit.with_interface(TEST))
        .and_then(|quit| quit.with_destination(NAME))
        .expect("a call");
    connected(bus).call(&quit, PATIENCE).expect("ended");
    serving.join().expect("served")
}

/// A connection to `bus` that receives the signals of [`NAME`].
fn listening(bus: &Bus) -> Connection {
    let mut connection = connected(bus);
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(NAME)
        .expect("a rule");
    connection.add_match(&rule, PATIENCE).expect("asked for");
    connection
}

/// What the signal `Said` that `connection` receives next carries -- the
/// bus's own to it (`NameAcquired`) passed over.
fn heard(connection: &mut Connection) -> Vec<Value> {
    loop {
        let signal = connection
            .receive(PATIENCE)
            .expect("the bus")
            .expect("the signal before the test ends");
        if signal.member().is_some_and(|member| *member == "Said") {
            assert_eq!(signal.interface().map(AsRef::as_ref), Some(NAME));
            assert_eq!(signal.path().map(AsRef::as_ref), Some(PATH));
            return signal.body().expect("its body").to_vec();
        }
    }
}

/// A fake bus's script: the program's `Hello` answered, every other call
/// refused but `Echo`, answered with what it was given -- `expected` --
/// which ends it.
fn echo_once(peer: &mut Client, expected: &[Value]) {
    assert!(peer.authenticate(true).unix_fds);
    loop {
        let call = peer.message();
        if call.kind() != Kind::MethodCall {
            continue;
        }
        let answer = match call.member().map(AsRef::as_ref) {
            Some("Hello") => Message::method_return(&call)
                .and_then(|answer| answer.with_body(vec![Scripted::UNIQUE.into()])),
            Some("Echo") => Message::method_return(&call)
                .and_then(|answer| answer.with_body(call.body().expect("its body").to_vec())),
            _ => Message::error(&call, UNKNOWN_METHOD, "no"),
        }
        .and_then(|answer| answer.with_sender("org.freedesktop.DBus"))
        .expect("an answer");
        peer.send(&answer);
        if call.member().is_some_and(|member| *member == "Echo") {
            assert_eq!(call.body().expect("its body"), expected);
            return;
        }
    }
}

#[test]
#[ignore = "an oracle: needs the pinned busctl, and unshare, and the mechanism stage runs it"]
fn sd_bus_calls_an_object_this_crate_serves() {
    let bus = Bus::start("dbus");
    let serving = serve(&bus);
    assert_eq!(busctl_call(bus.address()), BUSCTL_SAID);
    assert_eq!(quit(&bus, serving), [what_sd_bus_and_gdbus_send()]);
}

#[test]
#[ignore = "an oracle: needs the pinned gdbus, and unshare, and the mechanism stage runs it"]
fn gdbus_calls_an_object_this_crate_serves() {
    let bus = Bus::start("dbus");
    let serving = serve(&bus);
    assert_eq!(gdbus_call(bus.address()), GDBUS_SAID);
    assert_eq!(quit(&bus, serving), [what_sd_bus_and_gdbus_send()]);
}

#[test]
#[ignore = "an oracle: needs the pinned dbus-send, and unshare, and the mechanism stage runs it"]
fn libdbus_calls_an_object_this_crate_serves() {
    let bus = Bus::start("dbus");
    let serving = serve(&bus);
    assert_eq!(dbus_send_call(bus.address()), DBUS_SEND_SAID);
    assert_eq!(quit(&bus, serving), [what_dbus_send_sends()]);
}

#[test]
#[ignore = "an oracle: needs the pinned busctl, and unshare, and the mechanism stage runs it"]
fn sd_bus_signals_this_crate_receives() {
    let bus = Bus::start("dbus");
    let mut connection = listening(&bus);
    let address = format!("--address={}", bus.address());
    let mut arguments = vec![address.as_str(), "emit", PATH, NAME, "Said", "--"];
    arguments.extend(BUSCTL);
    said("busctl", &arguments);
    assert_eq!(heard(&mut connection), what_sd_bus_and_gdbus_send());
}

#[test]
#[ignore = "an oracle: needs the pinned gdbus, and unshare, and the mechanism stage runs it"]
fn gdbus_signals_this_crate_receives() {
    let bus = Bus::start("dbus");
    let mut connection = listening(&bus);
    // As the session's bus, not by --address: gdbus emit greets no bus
    // it is given the address of, and a bus routes nothing from a
    // connection that has not said Hello.
    let mut arguments = vec![
        "emit",
        "--session",
        "--object-path",
        PATH,
        "--signal",
        "de.ts13.atomos.Test.Said",
        "--",
    ];
    arguments.extend(GDBUS);
    said_on(
        pinned("gdbus").env("DBUS_SESSION_BUS_ADDRESS", bus.address()),
        "gdbus",
        &arguments,
    );
    assert_eq!(heard(&mut connection), what_sd_bus_and_gdbus_send());
}

#[test]
#[ignore = "an oracle: needs the pinned dbus-send, and unshare, and the mechanism stage runs it"]
fn libdbus_signals_this_crate_receives() {
    let bus = Bus::start("dbus");
    let mut connection = listening(&bus);
    let address = format!("--bus={}", bus.address());
    let mut arguments = vec![
        address.as_str(),
        "--type=signal",
        PATH,
        "de.ts13.atomos.Test.Said",
    ];
    arguments.extend(DBUS_SEND);
    said("dbus-send", &arguments);
    assert_eq!(heard(&mut connection), what_dbus_send_sends());
}

/// Verifies: REQ-BUS-166. Technique: partition -- a byte of each kind a
/// value holds only escaped (a space, `=`, `:`, `~`, a byte outside
/// ASCII, one in a list's second address), and the same escaped, and the
/// plain set. Oracle: reference -- libdbus's `dbus_parse_address`, through
/// `dbus-send`, which refuses such an address before it connects ("should
/// have been escaped") and fails only to connect to every other.
#[test]
#[ignore = "an oracle: needs the pinned dbus-send, and unshare, and the mechanism stage runs it"]
fn libdbus_and_this_crate_refuse_the_same_bytes_unescaped_in_an_address() {
    for (text, unescaped) in [
        ("unix:path=/nonexistent/a b", true),
        ("unix:path=/nonexistent/a=b", true),
        ("unix:path=/nonexistent/a:b", true),
        ("unix:path=/nonexistent/a~b", true),
        ("unix:path=/nonexistent/caf\u{e9}", true),
        ("unix:path=/nonexistent/a;unix:path=/nonexistent/b c", true),
        ("unix:path=/nonexistent/a%20b", false),
        ("unix:path=/nonexistent/a%3db%3Ac", false),
        ("unix:path=/nonexistent/caf%C3%A9", false),
        ("unix:path=/nonexistent/a-b_c.d\\e*f/0Z", false),
    ] {
        let bus = format!("--bus={text}");
        let Output { status, stderr, .. } = pinned("dbus-send")
            .env("LC_ALL", "C")
            .args([
                bus.as_str(),
                "--type=signal",
                PATH,
                "de.ts13.atomos.Test.Said",
            ])
            .output()
            .unwrap_or_else(|error| panic!("dbus-send: {}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&stderr);
        assert!(!status.success(), "{text}: {said}");
        assert_eq!(
            said.contains("should have been escaped"),
            unescaped,
            "{text}: {said}"
        );
        assert_eq!(
            matches!(address::read(text), Err(address::Error::Unescaped { .. })),
            unescaped,
            "{text}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned busctl, and unshare, and the mechanism stage runs it"]
fn sd_bus_authenticates_against_this_crate_s_server() {
    let fake = Scripted::serve(|peer| echo_once(peer, &what_sd_bus_and_gdbus_send()));
    assert_eq!(busctl_call(fake.address()), BUSCTL_SAID);
    fake.ended();
}

#[test]
#[ignore = "an oracle: needs the pinned gdbus, and unshare, and the mechanism stage runs it"]
fn gdbus_authenticates_against_this_crate_s_server() {
    let fake = Scripted::serve(|peer| echo_once(peer, &what_sd_bus_and_gdbus_send()));
    assert_eq!(gdbus_call(fake.address()), GDBUS_SAID);
    fake.ended();
}

#[test]
#[ignore = "an oracle: needs the pinned dbus-send, and unshare, and the mechanism stage runs it"]
fn libdbus_authenticates_against_this_crate_s_server() {
    let fake = Scripted::serve(|peer| echo_once(peer, &what_dbus_send_sends()));
    assert_eq!(dbus_send_call(fake.address()), DBUS_SEND_SAID);
    fake.ended();
}

/// The interface the described object serves.
const DESCRIBED: Interface = Interface::new(
    TEST,
    &[Method::new(
        "Echo",
        &[Argument::new("said", "s")],
        &[Argument::new("heard", "s")],
    )],
    &[Signal::new("Said", &[Argument::new("what", "s")])],
    &[
        Property::new("Count", "u", Access::Read),
        Property::new("Label", "s", Access::ReadWrite),
    ],
);

/// The described object's values.
struct Values;

impl Implementation for Values {
    fn call(&mut self, _: &'static Interface, _: &'static Method, call: &Message) -> Outcome {
        Outcome::Returned(call.body().expect("its body").to_vec())
    }

    fn property(&self, _: &'static Interface, property: &'static Property) -> Value {
        match property.name() {
            "Count" => Value::Uint32(3),
            _ => Value::from("third"),
        }
    }
}

/// An object served at [`PATH`] from its description ([`DESCRIBED`]),
/// answered by `served::answer` until it is asked to quit: nothing it was
/// called with kept.
fn serve_described(bus: &Bus) -> JoinHandle<Vec<Vec<Value>>> {
    let mut connection = connected(bus);
    assert_eq!(
        connection
            .request_name(TEST, 4, PATIENCE)
            .expect("the name"),
        1,
        "the primary owner"
    );
    let object = Object::new(&[&DESCRIBED]).expect("described");
    std::thread::spawn(move || {
        loop {
            let call = connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("a call before the test ends");
            if call.kind() != Kind::MethodCall {
                continue;
            }
            if call.member().is_some_and(|member| **member == *"Quit") {
                let answer = Message::method_return(&call).expect("an answer");
                connection.send(&answer, PATIENCE).expect("answered");
                return Vec::new();
            }
            let answered = served::answer(&object, &[], &call, &mut Values).expect("answered");
            if let Some(reply) = answered.reply {
                connection.send(&reply, PATIENCE).expect("answered");
            }
        }
    })
}

/// Verifies: REQ-BUS-163. Technique: example, an object of a method, a
/// signal and two properties. Oracle: reference implementation -- GDBus's
/// parser of the introspection document (`gdbus introspect`), which reads
/// the properties' values by `GetAll` too.
#[test]
#[ignore = "an oracle: needs the pinned gdbus, and unshare, and the mechanism stage runs it"]
fn gdbus_reads_the_document_and_the_properties_of_a_described_object() {
    let bus = Bus::start("dbus");
    let serving = serve_described(&bus);
    let printed = said(
        "gdbus",
        &[
            "introspect",
            "--address",
            bus.address(),
            "--dest",
            NAME,
            "--object-path",
            PATH,
        ],
    );
    quit(&bus, serving);
    for line in [
        "interface de.ts13.atomos.Test {",
        "interface org.freedesktop.DBus.Properties {",
        "interface org.freedesktop.DBus.Peer {",
        "Said(s what);",
        "readonly u Count = 3;",
        "readwrite s Label = 'third';",
    ] {
        assert!(printed.contains(line), "{line} in {printed}");
    }
}

/// Verifies: REQ-BUS-163. Technique: example, as GDBus reads it. Oracle:
/// reference implementation -- sd-bus's parser of the introspection
/// document (`busctl introspect`), which reads each property by `Get`.
#[test]
#[ignore = "an oracle: needs the pinned busctl, and unshare, and the mechanism stage runs it"]
fn sd_bus_reads_the_document_and_the_properties_of_a_described_object() {
    let bus = Bus::start("dbus");
    let serving = serve_described(&bus);
    let address = format!("--address={}", bus.address());
    let printed = said("busctl", &[address.as_str(), "introspect", NAME, PATH]);
    quit(&bus, serving);
    let rows: Vec<Vec<&str>> = printed
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    for row in [
        &["de.ts13.atomos.Test", "interface", "-", "-", "-"][..],
        &[".Echo", "method", "s", "s", "-"],
        &[".Count", "property", "u", "3"],
        &[".Label", "property", "s", "\"third\""],
        &[".Said", "signal", "s", "-", "-"],
    ] {
        assert!(
            rows.iter().any(|printed| printed.starts_with(row)),
            "{row:?} in {printed}"
        );
    }
}
