// SPDX-License-Identifier: Apache-2.0

//! The projects `validate` is asked of in more than one test, and how
//! what it said is held: a golden copy, an acknowledgement copied from its
//! stop.

use super::atomos;

/// The digest the stop of `machine`, of the project in `at`, says to copy
/// for its finding `id`: as a person copies it into the acknowledgement.
pub(super) fn digest_said(at: &std::path::Path, machine: &str, id: &str) -> String {
    let out = atomos()
        .args(["validate", machine])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    said.split(&format!("- warning: {id}\n"))
        .nth(1)
        .and_then(|block| {
            block
                .lines()
                .find_map(|line| line.trim().strip_prefix("digest: "))
        })
        .unwrap_or_else(|| panic!("no digest of {id} said: {said}"))
        .to_owned()
}

/// A project of a router and a server, written into a directory of its own:
/// one of each test's, which `test` names. The router acknowledges its
/// state in memory, by the digest its stop says.
pub(super) fn office_project(test: &str) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-project-{test}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let router = "networks:\n  - network: lan\n    role: provider\n    socket: pci-0000:00:10.0\n    \
                  tagged: false\n  - network: uplink\n    role: consumer\n    address: dhcp\n    \
                  socket: pci-0000:00:11.0\n    tagged: false\ndns:\n  upstream: [9.9.9.9, \
                  149.112.112.112]\nvault:\n  unlock: passphrase\n";
    for (file, text) in [
        (
            "atomos.project.yaml",
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
             instances: one\n",
        ),
        ("gw.atomos.yaml", router),
        (
            "files.atomos.yaml",
            "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n    \
             socket: pci-0000:00:10.0\n    tagged: false\n",
        ),
    ] {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let digest = digest_said(at, "gw", "state-in-memory");
    let gw = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        format!(
            "{gw}acknowledge:\n  - warning: state-in-memory\n    digest: {digest}\n    because: \
             the router fetches its feeds again at every start\n"
        ),
    )
    .expect("written");
    temporary
}

/// Each finding that holds `machine`, of the project in `at`, acknowledged
/// in its own file as its stop says to copy it -- identifier, subject and
/// digest -- with `because`.
pub(super) fn answered_by_its_own_file(at: &std::path::Path, machine: &str, because: &str) {
    use std::fmt::Write as _;
    let out = atomos()
        .args(["validate", machine])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    let mut blocks = String::new();
    for block in said.split("- warning: ").skip(1) {
        let mut lines = block.lines();
        let id = lines.next().expect("its identifier");
        writeln!(blocks, "  - warning: {id}").expect("written");
        for line in lines.map(str::trim) {
            if line.starts_with("because: ") {
                break;
            }
            if line.starts_with("subject: ") || line.starts_with("digest: ") {
                writeln!(blocks, "    {line}").expect("written");
            }
        }
        writeln!(blocks, "    because: {because}").expect("written");
    }
    let file = at.join(format!("{machine}.atomos.yaml"));
    let text = std::fs::read_to_string(&file).expect("written");
    let opened = if text.contains("\nacknowledge:\n") {
        ""
    } else {
        "acknowledge:\n"
    };
    std::fs::write(&file, format!("{text}{opened}{blocks}")).expect("written");
    let out = atomos()
        .args(["validate", machine])
        .current_dir(at)
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// What `validate` said of a machine, the way a golden copy holds it: the
/// exit code, then standard output and standard error, the project's
/// directory as `<project>` and each step's seconds as `[..]`.
pub(super) fn as_golden(at: &std::path::Path, out: &std::process::Output) -> String {
    let directory = at.display().to_string();
    let timed = |line: &str| -> String {
        let Some(rest) = line.strip_suffix(" s") else {
            return line.to_owned();
        };
        match rest.rsplit_once(' ') {
            Some((before, seconds))
                if !seconds.is_empty()
                    && seconds.chars().all(|c| c.is_ascii_digit() || c == '.') =>
            {
                format!("{before} [..] s")
            }
            _ => line.to_owned(),
        }
    };
    let lines = |bytes: &[u8]| -> String {
        String::from_utf8_lossy(bytes)
            .replace(&directory, "<project>")
            .lines()
            .map(|line| timed(line) + "\n")
            .collect()
    };
    format!(
        "exit: {}\n--- standard output\n{}--- standard error\n{}",
        out.status
            .code()
            .map_or_else(|| "none".to_owned(), |code| code.to_string()),
        lines(&out.stdout),
        lines(&out.stderr)
    )
}
