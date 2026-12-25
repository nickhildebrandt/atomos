// SPDX-License-Identifier: Apache-2.0

//! Every Varlink description and every socket unit a crate ships, read as
//! the names decision 0319 makes.
//!
//! An interface a service serves is made a typed name as its program is
//! compiled -- `name!`, which `atomos_varlink`'s `Interface` takes with the
//! description that declares it -- and its socket by `varlink_socket!`. A
//! file is no constant: a description no service includes, a client's copy
//! or one moved to a crate of its own, and a socket unit's
//! `ListenStream=`, which systemd reads and not the compiler. So each is
//! read here as such a name. A description declares, on its first line
//! neither empty nor a comment, `interface <name>`, a name within atomos's
//! namespace or a standard's, and is named `<name>.varlink`; a socket unit
//! of a crate that serves Varlink -- one that ships a description -- that
//! listens at a path listens at `/run/<program>/<name>`: the program the
//! unit's name without `.socket` and an instance's `@`, the name one of
//! atomos's own that a description declares. A socket of a crate that ships
//! no description speaks another protocol, the print service's IPP (decision
//! 0249), and its path is that protocol's.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_namespace::{REVERSE_DOMAIN, Standard, is_within};

/// The workspace's crates, whose `data/` directories hold what each ships.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

/// The name the description `text` declares: what follows `interface ` on
/// its first line that is neither empty nor a comment.
fn declared(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?
        .strip_prefix("interface ")
        .map(str::trim)
}

/// The crate `path` is shipped by: its element after `crates/`.
fn crate_of(path: &str) -> &str {
    path.split('/').nth(1).unwrap_or(path)
}

/// The last element of `path`, the file's own name.
fn file_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// What is wrong with the names of `files`, each by its path from the
/// repository's root and its text: one line for each description and each
/// socket's path that is not as the module says.
fn faults(files: &[(String, String)]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut names = BTreeSet::new();
    let mut serving = BTreeSet::new();
    for (path, text) in files.iter().filter(|(path, _)| path.ends_with(".varlink")) {
        serving.insert(crate_of(path));
        let Some(name) = declared(text) else {
            faults.push(format!("{path} declares no interface first"));
            continue;
        };
        let standard_s = Standard::EVERY
            .iter()
            .any(|standard| is_within(name, standard.namespace()));
        if !is_within(name, REVERSE_DOMAIN) && !standard_s {
            faults.push(format!("{path} declares {name}, within no namespace"));
        } else if file_name(path) != format!("{name}.varlink") {
            faults.push(format!("{path} declares {name}, and is named otherwise"));
        }
        names.insert(name);
    }
    let varlink_s = |path: &str| path.ends_with(".socket") && serving.contains(crate_of(path));
    for (path, text) in files.iter().filter(|(path, _)| varlink_s(path)) {
        let program = file_name(path)
            .trim_end_matches(".socket")
            .trim_end_matches('@');
        let listened = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .filter(|(key, _)| key.trim() == "ListenStream")
            .map(|(_, listened)| listened.trim())
            // A port or an address is no path.
            .filter(|listened| listened.starts_with(['/', '%']));
        for listened in listened {
            let name = listened
                .strip_prefix("/run/")
                .and_then(|rest| rest.strip_prefix(program))
                .and_then(|rest| rest.strip_prefix('/'));
            if !name.is_some_and(|name| is_within(name, REVERSE_DOMAIN) && names.contains(name)) {
                faults.push(format!(
                    "{path} listens at {listened}, not at /run/{program}/<interface>"
                ));
            }
        }
    }
    faults
}

/// Every `.varlink` and `.socket` file under `directory`, by its path from
/// the repository's root -- `crates/` and its path from `crates` -- with
/// its text, into `files`.
fn read(crates: &Path, directory: &Path, files: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            read(crates, &path, files);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "varlink" || extension == "socket")
        {
            let name = format!(
                "crates/{}",
                path.strip_prefix(crates)
                    .expect("under the crates")
                    .to_string_lossy()
            );
            files.push((name, std::fs::read_to_string(&path).expect("a text")));
        }
    }
}

/// Every description and socket unit the workspace's crates ship, each
/// under its crate's `data/`, in the order of their paths.
fn shipped() -> Vec<(String, String)> {
    let crates = Path::new(CRATES);
    let mut files = Vec::new();
    for entry in std::fs::read_dir(crates).expect("the crates") {
        let data = entry.expect("a crate").path().join("data");
        if data.is_dir() {
            read(crates, &data, &mut files);
        }
    }
    files.sort();
    files
}

/// `files` written out as a case: each path and its text.
fn case(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect()
}

/// Verifies: REQ-NAMESPACE-6. Technique: exhaustive, every description
/// and socket unit the crates ship. Oracle: specification, decision 0319's
/// names and sockets.
#[test]
fn every_description_and_socket_unit_a_crate_ships_is_named_within_the_namespace() {
    let files = shipped();
    let paths: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    for read in [
        "crates/atomos-forecasts/data/atomos-forecasts.socket",
        "crates/atomos-forecasts-interface/data/de.ts13.atomos.Forecasts.varlink",
        "crates/atomos-login/data/de.ts13.atomos.Login.varlink",
        "crates/atomos-power/data/de.ts13.atomos.Power.varlink",
        "crates/atomos-varlink/data/org.varlink.service.varlink",
    ] {
        assert!(paths.contains(&read), "{read} is not read: {paths:?}");
    }
    assert_eq!(faults(&files), Vec::<String>::new());
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, each invalid class of
/// a description's and a socket's name. Oracle:
/// specification, decision 0319's names and sockets.
#[test]
fn each_name_outside_the_namespace_or_its_place_is_found() {
    let description = (
        "crates/a/data/de.ts13.atomos.A.varlink",
        "interface de.ts13.atomos.A\n",
    );
    for (files, found) in [
        (
            vec![(
                "crates/a/data/org.atomos.A.varlink",
                "interface org.atomos.A\n",
            )],
            "crates/a/data/org.atomos.A.varlink declares org.atomos.A, within no namespace",
        ),
        (
            vec![(
                "crates/a/data/a.varlink",
                "# The interface.\n\ninterface de.ts13.atomos.A\n",
            )],
            "crates/a/data/a.varlink declares de.ts13.atomos.A, and is named otherwise",
        ),
        (
            vec![(
                "crates/a/data/de.ts13.atomos.A.varlink",
                "# The interface.\nmethod A() -> ()\ninterface de.ts13.atomos.A\n",
            )],
            "crates/a/data/de.ts13.atomos.A.varlink declares no interface first",
        ),
        (
            vec![
                description,
                (
                    "crates/a/data/atomos-a.socket",
                    "[Socket]\nListenStream=/run/atomos-a/socket\n",
                ),
            ],
            "crates/a/data/atomos-a.socket listens at /run/atomos-a/socket, not at \
             /run/atomos-a/<interface>",
        ),
        (
            vec![
                description,
                (
                    "crates/a/data/atomos-a.socket",
                    "[Socket]\nListenStream=/run/atomos-b/de.ts13.atomos.A\n",
                ),
            ],
            "crates/a/data/atomos-a.socket listens at /run/atomos-b/de.ts13.atomos.A, not at \
             /run/atomos-a/<interface>",
        ),
        (
            vec![
                description,
                (
                    "crates/a/data/atomos-a.socket",
                    "[Socket]\nListenStream=/run/atomos-a/de.ts13.atomos.B\n",
                ),
            ],
            "crates/a/data/atomos-a.socket listens at /run/atomos-a/de.ts13.atomos.B, not at \
             /run/atomos-a/<interface>",
        ),
        (
            vec![
                description,
                (
                    "crates/a/data/atomos-a.socket",
                    "[Socket]\nListenStream=%t/atomos-a/de.ts13.atomos.A\n",
                ),
            ],
            "crates/a/data/atomos-a.socket listens at %t/atomos-a/de.ts13.atomos.A, not at \
             /run/atomos-a/<interface>",
        ),
        (
            vec![
                description,
                (
                    "crates/a/data/atomos-a.socket",
                    "[Socket]\nListenStream = /run/atomos-a/socket\n",
                ),
            ],
            "crates/a/data/atomos-a.socket listens at /run/atomos-a/socket, not at \
             /run/atomos-a/<interface>",
        ),
    ] {
        assert_eq!(faults(&case(&files)), [found]);
    }
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, each valid class of a
/// description's and a socket's name. Oracle: specification, decision
/// 0319's names and sockets.
#[test]
fn names_within_the_namespace_in_their_places_are_kept() {
    let kept = case(&[
        (
            "crates/a/data/de.ts13.atomos.A.varlink",
            "# The interface.\n\n  interface de.ts13.atomos.A  \n\nmethod A() -> ()\n",
        ),
        (
            "crates/atomos-varlink/data/org.varlink.service.varlink",
            "interface org.varlink.service\n",
        ),
        (
            "crates/a/data/atomos-a.socket",
            "[Socket]\nListenStream=/run/atomos-a/de.ts13.atomos.A\nListenStream=7443\n",
        ),
        (
            "crates/a/data/atomos-a@.socket",
            "[Socket]\nListenStream=/run/atomos-a/de.ts13.atomos.A\n",
        ),
        // A socket of a crate that ships no description speaks another
        // protocol.
        (
            "crates/b/data/atomos-b.socket",
            "[Socket]\nListenStream=/run/atomos-b/ipp\n",
        ),
        // A file of another kind is no description.
        ("crates/a/data/a.txt", "interface org.atomos.A\n"),
    ]);
    assert_eq!(faults(&kept), Vec::<String>::new());
}
