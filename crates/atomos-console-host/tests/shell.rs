// SPDX-License-Identifier: GPL-3.0-or-later

//! A shell's unit: the request read from the Console's options, the unit's
//! name, the program it runs, and the call that starts it.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use atomos_console_host::shell::{
    FALLBACK_SHELL, Invalid, Request, arguments, login_shell, start_unit, unit_name,
};
use atomos_console_model::interface;
use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_peer::unit::is_terminal;
use proptest::prelude::*;

fn options(entries: Vec<(&str, Value)>) -> Value {
    Value::Array(
        Array::dictionary(
            Type::String,
            Type::Variant,
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
                .collect(),
        )
        .expect("a{sv}"),
    )
}

fn strings(strings: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            strings.iter().map(|string| (*string).into()).collect(),
        )
        .expect("as"),
    )
}

#[test]
fn every_option_is_read() {
    let request = Request::read(Some(&options(vec![
        (interface::DIRECTORY, "/home/anna".into()),
        (interface::COMMAND, strings(&["htop", "-d", "10"])),
        (interface::TERMINAL_VERSION, 8001_u32.into()),
        (interface::FLOW_CONTROL, true.into()),
    ])))
    .expect("read");
    assert_eq!(
        request,
        Request {
            directory: Some(PathBuf::from("/home/anna")),
            command: vec!["htop".into(), "-d".into(), "10".into()],
            terminal_version: Some(8001),
            flow_control: true,
        }
    );
    assert_eq!(
        Request::read(Some(&options(Vec::new()))),
        Ok(Request::default())
    );
}

#[test]
fn options_of_the_wrong_form_are_refused() {
    assert_eq!(Request::read(None), Err(Invalid::NoOptions));
    assert_eq!(
        Request::read(Some(&strings(&["a"]))),
        Err(Invalid::NoOptions)
    );
    let other = Value::Array(
        Array::dictionary(
            Type::String,
            Type::String,
            vec![("directory".into(), "/".into())],
        )
        .expect("a{ss}"),
    );
    assert_eq!(Request::read(Some(&other)), Err(Invalid::NoOptions));
    assert_eq!(
        Request::read(Some(&options(vec![
            (interface::COMMAND, strings(&["a", "b"]).clone()),
            (interface::COMMAND, 1_u32.into())
        ]))),
        Err(Invalid::Value(interface::COMMAND))
    );
    let too_long: Vec<&str> =
        std::iter::repeat_n("x", atomos_console_host::shell::MAX_ARGUMENTS + 1).collect();
    assert_eq!(
        Request::read(Some(&options(vec![(
            interface::COMMAND,
            strings(&too_long)
        )]))),
        Err(Invalid::Value(interface::COMMAND))
    );
    assert_eq!(
        Request::read(Some(&options(vec![(interface::DIRECTORY, 1_u32.into())]))),
        Err(Invalid::Value(interface::DIRECTORY))
    );
    assert_eq!(
        Request::read(Some(&options(vec![("shell", "/bin/zsh".into())]))),
        Err(Invalid::Unknown("shell".to_owned()))
    );
    assert_eq!(
        Invalid::Unknown("x".to_owned()).to_string(),
        "there is no option \"x\""
    );
}

#[test]
fn a_unit_s_name_is_the_one_the_service_makes() {
    let name = unit_name([0xab; 16]);
    assert_eq!(
        name,
        format!("app-atomos-console-shell-{}.service", "ab".repeat(16))
    );
    assert!(is_terminal(&name));
    assert!(!is_terminal("app-atomos-console-shell-AB.service"));
    assert!(!is_terminal(&format!(
        "app-atomos-console-shell-{}.service",
        "AB".repeat(16)
    )));
    assert!(!is_terminal(&format!(
        "app-atomos-console-shell-{}.scope",
        "ab".repeat(16)
    )));
    assert!(!is_terminal("sshd.service"));
}

#[test]
fn the_program_is_the_person_s_shell_or_the_command() {
    let shell = Path::new("/bin/bash");
    assert_eq!(login_shell(Some(shell)), shell);
    assert_eq!(
        login_shell(Some(Path::new("bash"))),
        Path::new(FALLBACK_SHELL)
    );
    assert_eq!(login_shell(None), Path::new(FALLBACK_SHELL));
    let request = |command: &[&str]| Request {
        command: command
            .iter()
            .map(|argument| (*argument).to_owned())
            .collect(),
        ..Request::default()
    };
    assert_eq!(
        arguments(&request(&[]), shell),
        ("/bin/bash".to_owned(), vec!["/bin/bash".to_owned()])
    );
    assert_eq!(
        arguments(&request(&["/usr/bin/top", "-d", "1"]), shell),
        (
            "/usr/bin/top".to_owned(),
            vec!["/usr/bin/top".to_owned(), "-d".to_owned(), "1".to_owned()]
        )
    );
    // A program without a slash is found by the shell, on the person's PATH.
    assert_eq!(
        arguments(&request(&["top", "-d", "1"]), shell),
        (
            "/bin/bash".to_owned(),
            ["/bin/bash", "-c", "exec \"$0\" \"$@\"", "top", "-d", "1"]
                .map(str::to_owned)
                .to_vec()
        )
    );
}

#[test]
fn the_start_call_asks_for_the_unit_as_its_properties_say() {
    let request = Request {
        directory: Some(PathBuf::from("/srv/data")),
        ..Request::default()
    };
    let call = start_unit(
        &request,
        &unit_name([1; 16]),
        Path::new("/dev/pts/4"),
        Path::new("/bin/bash"),
    )
    .expect("a call");
    let call = call.message();
    assert_eq!(
        call.member().map(ToString::to_string).as_deref(),
        Some("StartTransientUnit")
    );
    assert_eq!(call.signature().to_string(), "ssa(sv)a(sa(sv))");
    let body = call.body().expect("a body");
    assert_eq!(body[1], Value::String("fail".to_owned()));
    let properties = body[2].array().expect("a(sv)");
    let property = |name: &str| {
        properties
            .items()
            .iter()
            .find(|property| property.fields().expect("(sv)")[0] == Value::String(name.to_owned()))
            .and_then(|property| property.fields().expect("(sv)")[1].variant().cloned())
    };
    assert_eq!(
        property("WorkingDirectory"),
        Some(Value::String("-/srv/data".to_owned()))
    );
    assert_eq!(
        property("TTYPath"),
        Some(Value::String("/dev/pts/4".to_owned()))
    );
    assert_eq!(
        property("Description"),
        Some(Value::String("Shell of Console".to_owned()))
    );
    assert_eq!(
        property("CollectMode"),
        Some(Value::String("inactive-or-failed".to_owned()))
    );
    let exec = property("ExecStart").expect("ExecStart");
    assert_eq!(exec.type_of().to_string(), "a(sasb)");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Every name the service makes is a shell unit's, and no other name
    /// of that form is.
    #[test]
    fn every_name_made_is_a_shell_unit_s(random in any::<[u8; 16]>()) {
        prop_assert!(is_terminal(&unit_name(random)));
    }
}

/// The fuzz target's seeds (`fuzz/corpus/read_console_request`): `Open`
/// calls as the Console sends them, with every option, with none, and one
/// of each refusal. `ATOMOS_BLESS=1` writes them; the test holds them to
/// what it writes, and to what the service reads of each.
#[test]
fn the_fuzzer_s_seeds_are_the_calls_the_console_sends() {
    let every = options(vec![
        (interface::DIRECTORY, "/home/person/notes".into()),
        (interface::COMMAND, strings(&["vim", "plan.txt"])),
        (interface::TERMINAL_VERSION, 8000_u32.into()),
        (interface::FLOW_CONTROL, true.into()),
    ]);
    let seeds: [(&str, Value, Result<Request, Invalid>); 5] = [
        (
            "every-option.bin",
            every,
            Ok(Request {
                directory: Some(PathBuf::from("/home/person/notes")),
                command: vec!["vim".to_owned(), "plan.txt".to_owned()],
                terminal_version: Some(8000),
                flow_control: true,
            }),
        ),
        ("no-option.bin", options(Vec::new()), Ok(Request::default())),
        (
            "relative-directory.bin",
            options(vec![(interface::DIRECTORY, "notes".into())]),
            Err(Invalid::Value(interface::DIRECTORY)),
        ),
        (
            "empty-command.bin",
            options(vec![(interface::COMMAND, strings(&[]))]),
            Err(Invalid::Value(interface::COMMAND)),
        ),
        (
            "unknown-option.bin",
            options(vec![("colour", "red".into())]),
            Err(Invalid::Unknown("colour".to_owned())),
        ),
    ];
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_console_request");
    let blessing = atomos_testkit::golden::Mode::asked().blesses();
    for (name, options, read) in seeds {
        let call = Message::method_call(interface::PATH, interface::OPEN)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME.word()))
            .and_then(|call| call.with_body(vec![options]))
            .and_then(|call| call.encode(NonZeroU32::MIN))
            .expect("a call");
        let path = directory.join(name);
        if blessing {
            std::fs::create_dir_all(&directory).expect("the corpus");
            std::fs::write(&path, &call).expect("a seed written");
        }
        let seed = std::fs::read(&path).unwrap_or_else(|error| {
            panic!(
                "{}: {}; write it with ATOMOS_BLESS=1",
                path.display(),
                atomos_error::said(&error)
            )
        });
        assert_eq!(
            seed, call,
            "{name} is not the call written; write it with ATOMOS_BLESS=1"
        );
        let message = Message::read(&seed).expect("a message");
        let body = message.body().expect("a body");
        assert_eq!(Request::read(body.first()), read, "{name}");
    }
}
