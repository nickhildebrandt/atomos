// SPDX-License-Identifier: GPL-3.0-or-later

//! A reference implementation asked: a Python program beside its fixtures
//! that calls the libraries upstream calls through ctypes, reads one JSON
//! request a line on its standard input and writes one JSON answer a line
//! on its standard output. Python and the libraries it calls -- GLib and
//! Pango -- are an image's, Debian's pinned and laid over the machine's
//! (decision 0077).

use std::io::Write as _;
use std::process::Stdio;

/// The answers of the oracle program at `program` to `requests`, one a
/// request. The requests are written by a thread of their own, as the
/// oracle answers each as it reads it: so neither side waits on a full
/// pipe.
pub(crate) fn ask(program: &str, requests: &[atomos_json::Value]) -> Vec<atomos_json::Value> {
    let mut child = atomos_testkit::run::pinned("python3")
        .args(["-I", program])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("unshare starts: {}", atomos_error::said(&error)));
    let mut input = child
        .stdin
        .take()
        .unwrap_or_else(|| panic!("the oracle has an input"));
    let lines: Vec<String> = requests.iter().map(ToString::to_string).collect();
    let writer = std::thread::spawn(move || {
        for line in lines {
            writeln!(input, "{line}").unwrap_or_else(|error| {
                panic!("the oracle is asked: {}", atomos_error::said(&error))
            });
        }
    });
    let output = atomos_testkit::run::finished(child, atomos_testkit::timeout::Timeout::Answer)
        .unwrap_or_else(|error| panic!("the oracle answers: {}", atomos_error::said(&error)));
    assert!(output.status.success(), "the oracle ends well");
    assert!(writer.join().is_ok(), "every request is written");
    let answers: Vec<atomos_json::Value> = output
        .stdout
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            atomos_json::from_slice(line).unwrap_or_else(|error| {
                panic!("the oracle's answer: {}", atomos_error::said(&error))
            })
        })
        .collect();
    assert_eq!(answers.len(), requests.len(), "every request is answered");
    answers
}
