// SPDX-License-Identifier: Apache-2.0

//! What `atomos-resolver-tls` says to its arguments: to `--version`,
//! `--help` and a word it does not know what its tree says, as every atomos
//! program says it -- and a command line without Unbound's address, its
//! account, the connections and a network refused with the usage status --
//! before it takes any socket.

use std::io::Write as _;
use std::path::Path;

use atomos_journal::Priority;
use atomos_testkit::run::Run;

/// The program under test.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-resolver-tls");

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help` and
/// a word it does not know. Oracle: specification (its tree,
/// `atomos_resolver_tls::command_line::COMMAND_LINE`: the help, the version
/// line of decision 0068, GNU's refusal said in the journal at error, with
/// the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered_at(
            Path::new(PROGRAM),
            &atomos_resolver_tls::command_line::COMMAND_LINE,
            Some(Priority::Error),
        ),
        Vec::<String>::new()
    );
}

/// `text` as the program says it on a standard error that is not the
/// journal's stream: each line an entry of the catalogue's
/// `command-line-refused` at error, written by the journal's own writer.
fn journalled(text: &str) -> String {
    let mut said: Vec<u8> = Vec::new();
    {
        let mut lines = atomos_journal::command_line_refusals(&mut said, Priority::Error);
        lines
            .write_all(text.as_bytes())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    String::from_utf8_lossy(&said).into_owned()
}

/// Verifies: REQ-ARG-17. Technique: partition -- no operand, an address
/// that is none, each operand missing, a count that is none, a network
/// that is none. Oracle: specification (GNU's refusal and its pointer to
/// the help, in the journal at error, with the usage status, 2).
#[test]
fn a_call_without_its_four_operands_is_refused_with_the_usage_status() {
    let cases: [(&[&str], &str); 8] = [
        (&[], "missing unbound operand"),
        (
            &["no address", "unbound", "256", "192.168.10.0/24"],
            "invalid argument 'no address' for 'UNBOUND': not an address and its port, \
             ADDRESS:PORT",
        ),
        (&["127.0.0.1:8853"], "missing account operand"),
        (
            &["127.0.0.1:8853", "unbound"],
            "missing connections operand",
        ),
        (
            &["127.0.0.1:8853", "256", "192.168.10.0/24"],
            "missing network operand",
        ),
        (
            &["127.0.0.1:8853", "unbound", "no number", "192.168.10.0/24"],
            "invalid argument 'no number' for 'CONNECTIONS': not a decimal number",
        ),
        (
            &["127.0.0.1:8853", "unbound", "256"],
            "missing network operand",
        ),
        (
            &["127.0.0.1:8853", "unbound", "256", "no network"],
            "invalid argument 'no network' for 'NETWORK': \"no network\" is no address with \
             its prefix length: write `192.0.2.1/24` or `2001:db8::1/64`, the length at most \
             32 for IPv4 and 128 for IPv6",
        ),
    ];
    for (arguments, refusal) in cases {
        let out = Run::new(PROGRAM)
            .args(arguments)
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_PID")
            .env_remove("JOURNAL_STREAM")
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{arguments:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{arguments:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            journalled(&format!(
                "{PROGRAM}: {refusal}\nTry '{PROGRAM} --help' for more information.\n"
            )),
            "{arguments:?}"
        );
    }
}
