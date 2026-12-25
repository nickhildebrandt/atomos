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
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// The name the description `text` declares: what follows `interface ` on
/// its first line that is neither empty nor a comment.
fn declared(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?
        .strip_prefix("interface ")
        .map(str::trim)
}

/// A file a crate ships: the crate's folder and the file's path, each from
/// the repository's root, and its text. The crate is the one the file was
/// found in, never read back from its path, which a component's `data/`
/// (roadmap M3.252) would make another's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Shipped {
    path: String,
    krate: String,
    text: String,
}

/// The last element of `path`, the file's own name.
fn file_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// What is wrong with the names of `files`, each by its path from the
/// repository's root and its text: one line for each description and each
/// socket's path that is not as the module says.
fn faults(files: &[Shipped]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut names = BTreeSet::new();
    let mut serving = BTreeSet::new();
    for Shipped { path, krate, text } in files.iter().filter(|file| file.path.ends_with(".varlink"))
    {
        serving.insert(krate.as_str());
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
    let varlink_s =
        |file: &Shipped| file.path.ends_with(".socket") && serving.contains(file.krate.as_str());
    for Shipped { path, text, .. } in files.iter().filter(|file| varlink_s(file)) {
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

/// The path of `path`, beneath `crates`, from the repository's root:
/// `crates/` and its path from `crates`.
fn from_root(crates: &Path, path: &Path) -> String {
    format!(
        "crates/{}",
        path.strip_prefix(crates)
            .expect("under the crates")
            .to_string_lossy()
    )
}

/// Every `.varlink` and `.socket` file under `directory`, of the crate
/// `krate`, into `files`.
fn read(crates: &Path, krate: &str, directory: &Path, files: &mut Vec<Shipped>) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            read(crates, krate, &path, files);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "varlink" || extension == "socket")
        {
            files.push(Shipped {
                path: from_root(crates, &path),
                krate: krate.to_owned(),
                text: std::fs::read_to_string(&path).expect("a text"),
            });
        }
    }
}

/// Every description and socket unit the workspace's crates ship, each
/// under its crate's `data/`, in the order of their paths.
fn shipped() -> Vec<Shipped> {
    let crates = Path::new(CRATES);
    let mut files = Vec::new();
    for directory in
        atomos_testkit::workspace::crate_directories(crates).expect("the crates listed")
    {
        let data = directory.join("data");
        if data.is_dir() {
            read(crates, &from_root(crates, &directory), &data, &mut files);
        }
    }
    files.sort();
    files
}

/// `files` written out as a case: each path and its text, laid as a
/// crate's `data/` is, the crate its folder before `/data/`.
fn case(files: &[(&str, &str)]) -> Vec<Shipped> {
    files
        .iter()
        .map(|(path, text)| Shipped {
            path: (*path).to_owned(),
            krate: path
                .split_once("/data/")
                .map_or(*path, |(krate, _)| krate)
                .to_owned(),
            text: (*text).to_owned(),
        })
        .collect()
}

/// Verifies: REQ-NAMESPACE-6. Technique: exhaustive, every description
/// and socket unit the crates ship. Oracle: specification, decision 0319's
/// names and sockets.
#[test]
fn every_description_and_socket_unit_a_crate_ships_is_named_within_the_namespace() {
    let files = shipped();
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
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

/// Verifies: REQ-NAMESPACE-6, roadmap M3.82. Technique: partition (a crate
/// serving Varlink and one serving none, both in one component under its
/// place). Oracle: specification, decision 0319's sockets.
/// After the repository's move, a socket is its own crate's -- the
/// directory before its `data/`, under its place -- so that the socket of a
/// crate serving Varlink is held to its interface and a neighbour's is not.
#[test]
fn a_socket_is_its_own_crate_s_under_its_place() {
    let files = case(&[
        (
            "crates/desktop/apps/a/atomos-a/data/de.ts13.atomos.A.varlink",
            "interface de.ts13.atomos.A\n",
        ),
        (
            "crates/desktop/apps/a/atomos-a/data/atomos-a.socket",
            "[Socket]\nListenStream=/run/atomos-a/socket\n",
        ),
        (
            "crates/desktop/apps/a/atomos-b/data/atomos-b.socket",
            "[Socket]\nListenStream=/run/atomos-b/socket\n",
        ),
    ]);
    assert_eq!(
        faults(&files),
        [
            "crates/desktop/apps/a/atomos-a/data/atomos-a.socket listens at /run/atomos-a/socket, \
          not at /run/atomos-a/<interface>"
        ]
    );
}

/// Verifies: REQ-NAMESPACE-6, roadmap M3.252. Technique: partition (two
/// crates of one component, their files in the component's `data/`, as the
/// lift lays them). Oracle: specification -- a socket is held to the
/// interfaces of the crate it was found in, never of another crate whose
/// files lie in the same folder.
#[test]
fn a_file_is_its_own_crate_s_wherever_its_data_lies() {
    let files = [
        Shipped {
            path: "crates/desktop/apps/a/data/de.ts13.atomos.A.varlink".to_owned(),
            krate: "crates/desktop/apps/a/atomos-a".to_owned(),
            text: "interface de.ts13.atomos.A\n".to_owned(),
        },
        Shipped {
            path: "crates/desktop/apps/a/data/atomos-b.socket".to_owned(),
            krate: "crates/desktop/apps/a/atomos-b".to_owned(),
            text: "[Socket]\nListenStream=/run/atomos-b/socket\n".to_owned(),
        },
    ];
    assert_eq!(faults(&files), Vec::<String>::new());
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
