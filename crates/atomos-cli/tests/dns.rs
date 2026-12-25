// SPDX-License-Identifier: Apache-2.0

//! `atomos dns why`, end to end: what a person sees of a name a machine's
//! configuration settles, and of one that is no name. A name the machine's
//! answer decides is asked of the machine and of a resolver it asks
//! upstream, over the network, and Feodo Tracker fetched from the internet,
//! none of which a test here reaches: the command's own tests stand in for
//! all three (`src/dns.rs`).

#[expect(
    dead_code,
    reason = "a summary read back alone: this target runs every command itself"
)]
mod common;

use std::path::Path;
use std::process::Output;

use atomos_testkit::timeout::Timeout;

use common::summary::report_line;

/// The office's example project.
const OFFICE: &str = "../../examples/office";

fn asked_of_atomos(arguments: &[&str]) -> Output {
    common::atomos()
        .env(
            "ATOMOS_ADMIN_KEY",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/dns-administrator/id_atomos"),
        )
        .args(arguments)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What `atomos dns why` answered, held to have succeeded.
fn answered_by_atomos(arguments: &[&str]) -> String {
    let out = asked_of_atomos(arguments);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

#[test]
fn a_name_below_the_instance_s_domain_is_never_refused_and_said_why() {
    let gateway = format!("{OFFICE}/gw01.atomos.yaml");
    let stdout = answered_by_atomos(&["dns", "why", "WWW.Office.Example.com.", &gateway]);
    assert!(
        stdout.contains("www.office.example.com on gw01"),
        "{stdout}"
    );
    assert_eq!(
        report_line(&stdout, "Refused"),
        "never: office.example.com is the instance's domain, and the machine never refuses it, \
         nor a name below it, whatever a feed lists"
    );
    assert!(!stdout.contains("allowances:"), "{stdout}");
}

#[test]
fn a_machine_that_asks_no_resolver_upstream_refuses_nothing_as_a_threat() {
    let stdout = answered_by_atomos(&[
        "dns",
        "why",
        "c2.example.net",
        &format!("{OFFICE}/files.atomos.yaml"),
    ]);
    assert!(stdout.contains("c2.example.net on files"), "{stdout}");
    assert_eq!(
        report_line(&stdout, "Refused"),
        "never as a threat: the machine asks no resolver upstream, so it fetches no feed and \
         refuses nothing a feed lists"
    );
}

/// The office copied into a directory of the test's own, its project's
/// file ending in `project` and the router's `dns` block in `dns`.
fn office_with(project: &str, dns: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    for file in ["files.atomos.yaml", "motd"] {
        atomos_testkit::mode::copied(Path::new(OFFICE).join(file), directory.path().join(file))
            .expect("copied");
    }
    let office = std::fs::read_to_string(Path::new(OFFICE).join("atomos.project.yaml"))
        .expect("the project");
    // Where `project` writes the project's threats, they are its alone.
    let kept: Vec<&str> = if project.contains("\nthreats:\n") {
        let mut within = false;
        office
            .lines()
            .filter(|line| {
                within = *line == "threats:"
                    || within && (line.starts_with("  - feed:") || line.starts_with("    key:"));
                !within
            })
            .collect()
    } else {
        office.lines().collect()
    };
    let written = kept.join("\n") + "\n" + project;
    std::fs::write(directory.path().join("atomos.project.yaml"), written).expect("written");
    let gateway = std::fs::read_to_string(Path::new(OFFICE).join("gw01.atomos.yaml"))
        .expect("the router")
        .replace(
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            &format!("  upstream: [9.9.9.9, 149.112.112.112]\n{dns}"),
        );
    std::fs::write(directory.path().join("gw01.atomos.yaml"), gateway).expect("written");
    directory
}

/// The line of `file` that is `wanted`, counted from one.
fn line_of(file: &Path, wanted: &str) -> usize {
    std::fs::read_to_string(file)
        .expect("the file")
        .lines()
        .position(|line| line == wanted)
        .expect("the line")
        + 1
}

#[test]
fn a_name_let_through_for_every_client_is_said_with_its_reason_and_line() {
    let directory = office_with(
        "",
        "  allowances:\n    - name: vendor.example.net\n      because: the printers' \
         firmware, which a feed listed by mistake\n",
    );
    let file = directory.path().join("gw01.atomos.yaml");
    let line = line_of(&file, "    - name: vendor.example.net");
    let stdout = answered_by_atomos(&[
        "dns",
        "why",
        "files.vendor.example.net",
        &file.display().to_string(),
    ]);
    assert_eq!(
        report_line(&stdout, "Refused"),
        "never: the machine's dns.allowances lets vendor.example.net through, with every name \
         below it, for every client"
    );
    assert_eq!(
        report_line(&stdout, "Because"),
        "the printers' firmware, which a feed listed by mistake"
    );
    assert_eq!(
        report_line(&stdout, "Written"),
        format!("{}:{line}", file.display())
    );
    assert!(!stdout.contains("allowances:"), "{stdout}");
}

#[test]
fn a_name_the_project_lets_through_is_said_with_the_project_s_line() {
    let directory = office_with(
        "\ndns:\n  allowances:\n    - name: calendar.example.net\n      because: the \
         office's shared calendar\n",
        "",
    );
    let project = directory.path().join("atomos.project.yaml");
    let line = line_of(&project, "    - name: calendar.example.net");
    let stdout = answered_by_atomos(&[
        "dns",
        "why",
        "www.calendar.example.net",
        &directory
            .path()
            .join("gw01.atomos.yaml")
            .display()
            .to_string(),
    ]);
    assert_eq!(
        report_line(&stdout, "Refused"),
        "never: the project's dns.allowances lets calendar.example.net through, with every \
         name below it, for every client"
    );
    assert_eq!(
        report_line(&stdout, "Written"),
        format!("{}:{line}", project.display())
    );
}

#[test]
fn a_project_that_takes_no_feed_of_names_refuses_nothing_as_a_threat_and_says_where() {
    let directory = office_with(
        // The framed digest (`digest::framed`, domain "atomos finding facts") of
        // "threat-feed-left-out", "", "threats: drop", as an independent implementation (Python's
        // hashlib over the length-prefixed fields) computes it.
        "\nthreats:\n  - feed: drop\nacknowledge:\n  - warning: threat-feed-left-out\n    \
         digest: a8095f3077de5c697ab65636f00d5c4de8419595182e6fe2cd4d64e8986b2b3f\n    because: \
         the office's provider filters names upstream\n",
        "",
    );
    // Where the list is written: its first feed's line.
    let project = directory.path().join("atomos.project.yaml");
    let line = line_of(&project, "  - feed: drop");
    let stdout = answered_by_atomos(&[
        "dns",
        "why",
        "c2.example.net",
        &directory
            .path()
            .join("gw01.atomos.yaml")
            .display()
            .to_string(),
    ]);
    assert_eq!(
        report_line(&stdout, "Refused"),
        "never as a threat: the project's `threats` takes no feed of names, a risk it \
         acknowledges"
    );
    assert_eq!(
        report_line(&stdout, "Written"),
        format!("{}:{line}", project.display())
    );
}

#[test]
fn a_name_that_no_feed_could_list_is_refused_with_why() {
    let out = asked_of_atomos(&[
        "dns",
        "why",
        "localhost",
        &format!("{OFFICE}/gw01.atomos.yaml"),
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "the name to ask about: \"localhost\" is no name a feed lists: it has one label"
        ),
        "{stderr}"
    );
}
