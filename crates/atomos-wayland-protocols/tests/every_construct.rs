// SPDX-License-Identifier: Apache-2.0

//! The code of every construct a protocol can say, compiled and linted
//! with the crate: `tests/fixtures/every-construct/every-construct.xml`, a protocol
//! of the tests' own, generated into `tests/golden/every-construct/` by
//! the generator as it stands and held to it byte for byte, as the
//! protocols' own code is. What no protocol atomos
//! speaks says yet -- a request that makes an object of any interface, an
//! event with a descriptor or one that makes an object, eight arguments --
//! is generated, compiled and linted all the same, so that a protocol that
//! says it later finds code that builds.
//!
//! The files are held to the generator by `cargo xtask validate generated` in
//! stage 2, and `cargo xtask build generated every-construct` writes them anew
//! where a change of the generator changes them.

/// The string the generated code sends, as it names it:
/// `crate::WireString`.
pub use atomos_wayland_protocols::WireString;
/// The core protocol, as the generated code names it: `crate::wayland`.
pub use atomos_wayland_protocols::wayland;

// Generated, as the crate's own code is: rustfmt leaves it as written.
#[rustfmt::skip]
#[path = "golden/every-construct/every_construct/mod.rs"]
pub mod every_construct;

/// `text` as a message sends it.
fn wire(text: &str) -> WireString {
    WireString::new(text).expect("no NUL")
}

#[test]
fn a_message_s_debug_withholds_each_argument_named_as_a_secret() {
    // CONTRIBUTING section 5d rule 48: a password, a key held as bytes and
    // a token, singular or plural, are withheld; a name, a handle's token,
    // a public key, key codes and a number are shown as derived.
    use every_construct::{client, server};
    let unlock = server::ec_vault::Request::Unlock {
        password: wire("hunter2"),
        attempts: 3,
        key: vec![7, 7],
        key_name: wire("front door"),
    };
    assert_eq!(
        format!("{unlock:?}"),
        r#"Unlock { password: "withheld", attempts: 3, key: "withheld", key_name: "front door" }"#
    );
    let granted = |token: &str| -> [String; 2] {
        [
            format!(
                "{:?}",
                server::ec_vault::Event::Granted {
                    token: wire(token),
                    handle_token: wire("request-1"),
                    tokens: vec![1],
                    public_key: vec![2],
                    keys: vec![30],
                }
            ),
            format!(
                "{:?}",
                client::ec_vault::Event::Granted {
                    token: wire(token),
                    handle_token: wire("request-1"),
                    tokens: vec![1],
                    public_key: vec![2],
                    keys: vec![30],
                }
            ),
        ]
    };
    for shown in granted("4f2c") {
        assert_eq!(
            shown,
            r#"Granted { token: "withheld", handle_token: "request-1", tokens: "withheld", public_key: [2], keys: [30] }"#
        );
    }
    // A message of none beside them is shown whole.
    let refused = server::ec_vault::Event::Refused {
        attempts_left: 2,
        reason: wire("wrong"),
    };
    assert_eq!(
        format!("{refused:?}"),
        r#"Refused { attempts_left: 2, reason: "wrong" }"#
    );
    assert_eq!(format!("{:?}", server::ec_vault::Event::Closed), "Closed");
    assert_eq!(format!("{:?}", server::ec_vault::Request::Forget), "Forget");
    let (file, _other) = std::io::pipe().expect("a pipe");
    let handed = client::ec_vault::Request::HandOver {
        token: wire("4f2c"),
        file: std::os::fd::AsFd::as_fd(&file),
    };
    let shown = format!("{handed:?}");
    assert!(
        shown.starts_with(r#"HandOver { token: "withheld", file: "#),
        "{shown}"
    );
    assert!(!shown.contains("4f2c"), "{shown}");
}
