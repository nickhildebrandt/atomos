// SPDX-License-Identifier: Apache-2.0

//! Every file a crate ships that names something atomos coins, read as the
//! names decision 0319 makes.
//!
//! A name a program serves, owns or asks for is made a typed name as the
//! program is compiled -- `name!`, `reverse_domain!` and their kin -- and
//! the text of the files beside it is no constant: a description no
//! service includes, a socket unit's `ListenStream=`, which systemd reads
//! and not the compiler, a desktop entry, an AppStream component, a
//! settings schema, a resource bundle's manifest, the session bus's
//! activation file and an interface's introspection, which GLib, systemd
//! and the bus read. So each is read here as such a name, by the rule of
//! its kind, where `<name>` is the name the file is named by (its name
//! without the kind's suffix) and a name within atomos's namespace:
//!
//! - **a Varlink description** (`.varlink`) declares, on its first line
//!   neither empty nor a comment, `interface <name>`, a name within
//!   atomos's namespace or a standard's;
//! - **a socket unit** of a crate that serves Varlink -- one that ships a
//!   description -- that listens at a path listens at
//!   `/run/<program>/<interface>`: the program the unit's name without
//!   `.socket` and an instance's `@`, the interface one of atomos's own
//!   that a description declares. A socket of a crate that ships no
//!   description speaks another protocol, the print service's IPP
//!   (decision 0249), and its path is that protocol's;
//! - **a desktop entry** (`.desktop`, `.desktop.in`) is `<name>`'s: its
//!   `[Desktop Entry]`'s `Icon=` is `<name>`, and each interface its
//!   `Implements=` lists is within atomos's namespace or a standard's;
//! - **an AppStream component** (`.metainfo.xml`, `.metainfo.xml.in`) has
//!   the `<id>` `<name>`, the desktop entry `<name>.desktop` as its
//!   launchable, the namespace itself as its developer's id, and `<name>`
//!   as every bus name it says it owns (`<dbus>`);
//! - **a settings schema** (`.gschema.xml`) declares schemas, enumerations
//!   and flags whose ids are `<name>` or below it, each schema at the path
//!   its id makes, `/` and its labels apart by `/` and `/`;
//! - **a resource bundle's manifest** (`.gresource.xml`) puts its resources
//!   under `<name>`'s path or below it;
//! - **an activation file** of the session bus (`.service` with a
//!   `[D-BUS Service]` group) starts the name `Name=` says, `<name>`;
//! - **a service unit** of systemd's (`.service` without that group) that
//!   says the bus name it takes (`[Service]`'s `BusName=`, of a
//!   `Type=dbus` unit) takes one within atomos's namespace or a
//!   standard's, and, where its crate ships an activation file, one an
//!   activation file of its crate starts -- the name systemd waits for is
//!   the one the bus starts it for;
//! - **an introspection** (`.xml` with a `<node>`) names only interfaces
//!   within atomos's namespace or a standard's;
//! - **a user interface's description** (`.ui`) shows only icons of its
//!   crate's app among those named within atomos's namespace: an icon
//!   whose name is the name of a desktop entry the crate ships, or begins
//!   with it and a `.` or a `-` (the Icon Theme Specification's own and
//!   symbolic forms, as the table of programs lays them).
//!
//! It reads what is there; it scans for no spelling.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_namespace::{REVERSE_DOMAIN, Standard, is_within};

/// The workspace's crates, whose `data/` directories hold what each ships.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// The suffixes of the kinds of file read, each a name's kind ends in.
const SUFFIXES: [&str; 11] = [
    ".varlink",
    ".socket",
    ".desktop",
    ".desktop.in",
    ".metainfo.xml",
    ".metainfo.xml.in",
    ".gschema.xml",
    ".gresource.xml",
    ".service",
    ".xml",
    ".ui",
];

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

/// Whether `name` is within atomos's namespace or a standard's.
fn within_a_namespace(name: &str) -> bool {
    is_within(name, REVERSE_DOMAIN)
        || Standard::EVERY
            .iter()
            .any(|standard| is_within(name, standard.namespace()))
}

/// The path a name in reverse-domain notation makes: `/` and its labels
/// apart by `/`.
fn path_of(name: &str) -> String {
    format!("/{}", name.replace('.', "/"))
}

/// The values of the key `key` in `text`'s group `group` of an INI-like
/// file, the desktop entry's and the bus's: each line `key=value`, from the
/// group's header to the next.
fn values<'a>(text: &'a str, group: &str, key: &str) -> Vec<&'a str> {
    let mut inside = false;
    let mut found = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == format!("[{group}]");
        } else if inside
            && let Some((named, value)) = line.split_once('=')
            && named.trim() == key
        {
            found.push(value.trim());
        }
    }
    found
}

/// The values of the attribute `attribute` of every element `element` in
/// the XML `text`, each between its quotes.
fn attributes<'a>(text: &'a str, element: &str, attribute: &str) -> Vec<&'a str> {
    let opening = format!("<{element} ");
    let named = format!(" {attribute}=\"");
    text.match_indices(&opening)
        .filter_map(|(start, _)| {
            let tag = &text[start..];
            let tag = &tag[..tag.find('>').unwrap_or(tag.len())];
            let value = &tag[tag.find(&named)? + named.len()..];
            value.find('"').map(|end| &value[..end])
        })
        .collect()
}

/// The text of every element `element` without attributes in the XML
/// `text`, and of every one whose attributes begin with `attributes`.
fn contents<'a>(text: &'a str, element: &str, attributes: &str) -> Vec<&'a str> {
    let opening = format!("<{element}{attributes}>");
    let closing = format!("</{element}>");
    text.match_indices(&opening)
        .filter_map(|(start, _)| {
            let content = &text[start + opening.len()..];
            content.find(&closing).map(|end| content[..end].trim())
        })
        .collect()
}

/// What is wrong with the names of `files`, each by its path from the
/// repository's root and its text: one line for each file and each name
/// in it that is not as the module says.
fn faults(files: &[Shipped]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut names = BTreeSet::new();
    let mut serving = BTreeSet::new();
    let mut apps = BTreeSet::new();
    let mut started = BTreeSet::new();
    for Shipped { path, krate, text } in files {
        let file = file_name(path);
        let Some(suffix) = SUFFIXES.iter().find(|suffix| file.ends_with(*suffix)) else {
            continue;
        };
        let name = &file[..file.len() - suffix.len()];
        match *suffix {
            ".varlink" => {
                serving.insert(krate.as_str());
                described(path, name, text, &mut names, &mut faults);
            }
            ".socket" | ".ui" => {}
            ".desktop" | ".desktop.in" => {
                apps.insert((krate.as_str(), name));
                entry(path, name, text, &mut faults);
            }
            ".metainfo.xml" | ".metainfo.xml.in" => component(path, name, text, &mut faults),
            ".gschema.xml" => schemas(path, name, text, &mut faults),
            ".gresource.xml" => resources(path, name, text, &mut faults),
            ".service" => {
                for name in activation(path, name, text, &mut faults) {
                    started.insert((krate.as_str(), name));
                }
            }
            _ => introspection(path, text, &mut faults),
        }
    }
    let varlink_s =
        |file: &Shipped| file.path.ends_with(".socket") && serving.contains(file.krate.as_str());
    for Shipped { path, text, .. } in files.iter().filter(|file| varlink_s(file)) {
        socket(path, text, &names, &mut faults);
    }
    for Shipped { path, krate, text } in files.iter().filter(|file| file.path.ends_with(".service"))
    {
        let crate_s: Vec<&str> = started
            .iter()
            .filter(|(owner, _)| *owner == krate.as_str())
            .map(|(_, name)| *name)
            .collect();
        unit(path, text, &crate_s, &mut faults);
    }
    let description =
        |path: &str| file_name(path).rsplit_once('.').map(|(_, kind)| kind) == Some("ui");
    for Shipped { path, krate, text } in files.iter().filter(|file| description(&file.path)) {
        let own: Vec<&str> = apps
            .iter()
            .filter(|(owner, _)| *owner == krate.as_str())
            .map(|(_, app)| *app)
            .collect();
        shown(path, text, &own, &mut faults);
    }
    faults
}

/// The faults of the user interface's description `text` at `path`, of a
/// crate whose apps are `own`.
fn shown(path: &str, text: &str, own: &[&str], faults: &mut Vec<String>) {
    let opening = "<property name=\"icon-name\">";
    let icons = text.match_indices(opening).filter_map(|(start, _)| {
        let icon = &text[start + opening.len()..];
        icon.find('<').map(|end| icon[..end].trim())
    });
    for icon in icons.filter(|icon| icon.starts_with(&format!("{REVERSE_DOMAIN}."))) {
        let of_its_app = own.iter().any(|app| {
            icon.strip_prefix(app)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '-']))
        });
        if !of_its_app {
            faults.push(format!(
                "{path} shows the icon {icon}, of no app of its crate"
            ));
        }
    }
}

/// The faults of the Varlink description `text` at `path`, named `name`;
/// the name it declares into `names`.
fn described<'a>(
    path: &str,
    name: &str,
    text: &'a str,
    names: &mut BTreeSet<&'a str>,
    faults: &mut Vec<String>,
) {
    let Some(declared) = declared(text) else {
        faults.push(format!("{path} declares no interface first"));
        return;
    };
    if !within_a_namespace(declared) {
        faults.push(format!("{path} declares {declared}, within no namespace"));
    } else if declared != name {
        faults.push(format!(
            "{path} declares {declared}, and is named otherwise"
        ));
    }
    names.insert(declared);
}

/// The faults of the socket unit `text` at `path`, of a crate that serves
/// the interfaces `names`.
fn socket(path: &str, text: &str, names: &BTreeSet<&str>, faults: &mut Vec<String>) {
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

/// Whether the file `path`, named `name`, is named within atomos's
/// namespace; if not, the fault said into `faults`.
fn named_within(path: &str, name: &str, faults: &mut Vec<String>) -> bool {
    let within = is_within(name, REVERSE_DOMAIN);
    if !within {
        faults.push(format!(
            "{path} is named {name}, not within {REVERSE_DOMAIN}"
        ));
    }
    within
}

/// The faults of the desktop entry `text` at `path`, named `name`.
fn entry(path: &str, name: &str, text: &str, faults: &mut Vec<String>) {
    if !named_within(path, name, faults) {
        return;
    }
    for icon in values(text, "Desktop Entry", "Icon") {
        if icon != name {
            faults.push(format!("{path} shows the icon {icon}, not {name}"));
        }
    }
    for implemented in values(text, "Desktop Entry", "Implements")
        .into_iter()
        .flat_map(|list| list.split(';'))
        .filter(|implemented| !implemented.is_empty())
    {
        if !within_a_namespace(implemented) {
            faults.push(format!(
                "{path} implements {implemented}, within no namespace"
            ));
        }
    }
}

/// The faults of the AppStream component `text` at `path`, named `name`.
fn component(path: &str, name: &str, text: &str, faults: &mut Vec<String>) {
    if !named_within(path, name, faults) {
        return;
    }
    let launched = format!("{name}.desktop");
    for (found, wanted, what) in [
        (contents(text, "id", ""), name, "is the component"),
        (
            contents(text, "launchable", " type=\"desktop-id\""),
            launched.as_str(),
            "is launched by",
        ),
        (
            attributes(text, "developer", "id"),
            REVERSE_DOMAIN,
            "is developed by",
        ),
    ] {
        if found != [wanted] {
            faults.push(format!("{path} {what} {found:?}, not {wanted}"));
        }
    }
    for kind in ["user", "system"] {
        for owned in contents(text, "dbus", &format!(" type=\"{kind}\"")) {
            if owned != name {
                faults.push(format!("{path} owns {owned} on the {kind} bus, not {name}"));
            }
        }
    }
}

/// The faults of the settings schemas `text` at `path`, named `name`.
fn schemas(path: &str, name: &str, text: &str, faults: &mut Vec<String>) {
    if !named_within(path, name, faults) {
        return;
    }
    let below = |id: &str| {
        id == name
            || id
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('.'))
    };
    let schemas = attributes(text, "schema", "id");
    if !schemas.contains(&name) {
        faults.push(format!("{path} declares no schema {name}"));
    }
    for element in ["schema", "enum", "flags"] {
        for id in attributes(text, element, "id") {
            if !below(id) {
                faults.push(format!(
                    "{path} declares the {element} {id}, not below {name}"
                ));
            }
        }
    }
    let at = attributes(text, "schema", "path");
    for (id, at) in schemas.iter().zip(&at) {
        let wanted = format!("{}/", path_of(id));
        if *at != wanted {
            faults.push(format!("{path} keeps {id} at {at}, not at {wanted}"));
        }
    }
    if at.len() != schemas.len() {
        faults.push(format!("{path} declares a schema without its path"));
    }
}

/// The faults of the resource bundle's manifest `text` at `path`, named
/// `name`.
fn resources(path: &str, name: &str, text: &str, faults: &mut Vec<String>) {
    if !named_within(path, name, faults) {
        return;
    }
    let base = path_of(name);
    for prefix in attributes(text, "gresource", "prefix") {
        let below = prefix
            .strip_prefix(base.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        if !below {
            faults.push(format!(
                "{path} puts resources under {prefix}, not under {base}"
            ));
        }
    }
}

/// The faults of the `.service` file `text` at `path`, named `name`, and
/// the names it starts: none for a unit of systemd's, which has no
/// `[D-BUS Service]` group.
fn activation<'a>(path: &str, name: &str, text: &'a str, faults: &mut Vec<String>) -> Vec<&'a str> {
    if !text.lines().any(|line| line.trim() == "[D-BUS Service]") {
        return Vec::new();
    }
    let started = values(text, "D-BUS Service", "Name");
    if named_within(path, name, faults) && started != [name] {
        faults.push(format!("{path} starts {started:?}, not {name}"));
    }
    started
}

/// The faults of the `.service` file `text` at `path`, of a crate whose
/// activation files start the names `started`: none for an activation
/// file, which has no `[Service]` group, or a unit that takes no bus name.
fn unit(path: &str, text: &str, started: &[&str], faults: &mut Vec<String>) {
    for taken in values(text, "Service", "BusName") {
        if !within_a_namespace(taken) {
            faults.push(format!("{path} takes {taken}, within no namespace"));
        } else if !started.is_empty() && !started.contains(&taken) {
            faults.push(format!(
                "{path} takes {taken}, which no activation file of its crate starts"
            ));
        }
    }
}

/// The faults of the introspection `text` at `path`: none for an XML file
/// of another kind, which has no `<node>`.
fn introspection(path: &str, text: &str, faults: &mut Vec<String>) {
    if !text.contains("<node") {
        return;
    }
    for interface in attributes(text, "interface", "name") {
        if !within_a_namespace(interface) {
            faults.push(format!("{path} names {interface}, within no namespace"));
        }
    }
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

/// Every file of a kind read under `directory`, of the crate `krate`, into
/// `files`.
fn read(crates: &Path, krate: &str, directory: &Path, files: &mut Vec<Shipped>) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        let name = path.to_string_lossy();
        if path.is_dir() {
            read(crates, krate, &path, files);
        } else if SUFFIXES.iter().any(|suffix| name.ends_with(suffix)) {
            files.push(Shipped {
                path: from_root(crates, &path),
                krate: krate.to_owned(),
                text: std::fs::read_to_string(&path).expect("a text"),
            });
        }
    }
}

/// Every file of a kind read the workspace's crates ship, each under its
/// crate's `data/`, in the order of their paths.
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

/// Verifies: REQ-NAMESPACE-6, REQ-NAMESPACE-12. Technique: exhaustive,
/// every file of a kind read the crates ship. Oracle: specification,
/// decision 0319's names and sockets.
#[test]
fn every_file_a_crate_ships_names_what_atomos_coins_within_the_namespace() {
    let files = shipped();
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    for read in [
        "crates/atomos-forecasts/data/atomos-forecasts.socket",
        "crates/atomos-forecasts-interface/data/de.ts13.atomos.Forecasts.varlink",
        "crates/atomos-login/data/de.ts13.atomos.Login.varlink",
        "crates/atomos-power/data/de.ts13.atomos.Power.varlink",
        "crates/atomos-varlink/data/org.varlink.service.varlink",
        "crates/atomos-calculator/data/de.ts13.atomos.Calculator.desktop.in",
        "crates/atomos-calculator/data/de.ts13.atomos.Calculator.metainfo.xml.in",
        "crates/atomos-calculator/data/de.ts13.atomos.Calculator.gschema.xml",
        "crates/atomos-calculator/data/resources/de.ts13.atomos.Calculator.gresource.xml",
        "crates/atomos-console-host/data/de.ts13.atomos.ConsoleHost.service",
        "crates/atomos-console-host/data/atomos-console-host.service",
        "crates/atomos-compositor/data/de.ts13.atomos.Compositor.xml",
        "crates/atomos-bus/data/org.freedesktop.DBus.xml",
        "crates/atomos-camera/data/ui/window.ui",
        "crates/atomos-weather/data/de.ts13.atomos.Weather.metainfo.xml.in",
    ] {
        assert!(paths.contains(&read), "{read} is not read: {paths:?}");
    }
    assert_eq!(faults(&files), Vec::<String>::new());
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, each invalid class of
/// a description's and a socket's name. Oracle: specification, decision
/// 0319's names and sockets.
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

/// The paths of a crate `a`'s files of each kind, named `de.ts13.atomos.A`.
const ENTRY: &str = "crates/a/data/de.ts13.atomos.A.desktop.in";
/// Its AppStream component.
const COMPONENT: &str = "crates/a/data/de.ts13.atomos.A.metainfo.xml.in";
/// Its settings schema.
const SCHEMA: &str = "crates/a/data/de.ts13.atomos.A.gschema.xml";
/// Its resource bundle's manifest.
const BUNDLE: &str = "crates/a/data/resources/de.ts13.atomos.A.gresource.xml";
/// Its activation file.
const ACTIVATION: &str = "crates/a/data/de.ts13.atomos.A.service";
/// Its introspection.
const NODE: &str = "crates/a/data/de.ts13.atomos.A.xml";
/// Its user interface's description.
const DESCRIPTION: &str = "crates/a/data/ui/window.ui";

/// Each case's one fault found where its file is alone in crate `a` -- a
/// user interface's description beside the crate's entry, whose app its
/// icons are of.
fn each_found_alone(cases: &[(&str, String, String)]) {
    for (path, text, found) in cases {
        let entry = (ENTRY, "[Desktop Entry]\nIcon=de.ts13.atomos.A\n");
        let files = if *path == DESCRIPTION {
            vec![entry, (*path, text.as_str())]
        } else {
            vec![(*path, text.as_str())]
        };
        assert_eq!(faults(&case(&files)), [found.as_str()], "{path}");
    }
}

/// An AppStream component of `id`, launched by `launchable` and developed
/// by `developer`.
fn component_of(id: &str, launchable: &str, developer: &str) -> String {
    format!(
        "<component>\n  <id>{id}</id>\n  <developer id=\"{developer}\">\n  \
         <launchable type=\"desktop-id\">{launchable}</launchable>\n</component>\n"
    )
}

/// Verifies: REQ-NAMESPACE-12. Technique: partition, each invalid class of
/// a desktop entry's, a component's and a user interface's names. Oracle:
/// specification, the Desktop Entry Specification's, AppStream's and the
/// Icon Theme Specification's names, decision 0319's namespace.
#[test]
fn each_coined_name_of_an_app_s_files_outside_its_place_is_found() {
    each_found_alone(&[
        (
            "crates/a/data/org.atomos.A.desktop.in",
            "[Desktop Entry]\nIcon=org.atomos.A\n".to_owned(),
            "crates/a/data/org.atomos.A.desktop.in is named org.atomos.A, not within \
             de.ts13.atomos"
                .to_owned(),
        ),
        (
            ENTRY,
            "[Desktop Entry]\nIcon=de.ts13.atomos.B\n".to_owned(),
            format!("{ENTRY} shows the icon de.ts13.atomos.B, not de.ts13.atomos.A"),
        ),
        (
            ENTRY,
            "[Desktop Entry]\nIcon=de.ts13.atomos.A\nImplements=de.ts13.atomos.B;org.atomos.B;\n"
                .to_owned(),
            format!("{ENTRY} implements org.atomos.B, within no namespace"),
        ),
        (
            COMPONENT,
            component_of(
                "de.ts13.atomos.B",
                "de.ts13.atomos.A.desktop",
                "de.ts13.atomos",
            ),
            format!("{COMPONENT} is the component [\"de.ts13.atomos.B\"], not de.ts13.atomos.A"),
        ),
        (
            COMPONENT,
            component_of(
                "de.ts13.atomos.A",
                "de.ts13.atomos.B.desktop",
                "de.ts13.atomos",
            ),
            format!(
                "{COMPONENT} is launched by [\"de.ts13.atomos.B.desktop\"], not \
                 de.ts13.atomos.A.desktop"
            ),
        ),
        (
            COMPONENT,
            component_of("de.ts13.atomos.A", "de.ts13.atomos.A.desktop", "org.atomos"),
            format!("{COMPONENT} is developed by [\"org.atomos\"], not de.ts13.atomos"),
        ),
        (
            COMPONENT,
            component_of(
                "de.ts13.atomos.A",
                "de.ts13.atomos.A.desktop",
                "de.ts13.atomos",
            ) + "<dbus type=\"user\">de.ts13.atomos.B</dbus>\n",
            format!("{COMPONENT} owns de.ts13.atomos.B on the user bus, not de.ts13.atomos.A"),
        ),
        (
            DESCRIPTION,
            "<property name=\"icon-name\">de.ts13.atomos.AB-symbolic</property>\n".to_owned(),
            format!(
                "{DESCRIPTION} shows the icon de.ts13.atomos.AB-symbolic, of no app of its crate"
            ),
        ),
    ]);
}

/// Verifies: REQ-NAMESPACE-12. Technique: partition, each invalid class of
/// a schema's, a resource bundle's, an activation file's and an
/// introspection's names. Oracle: specification, GSettings', GResource's
/// and the D-Bus Specification's names, decision 0319's namespace.
#[test]
fn each_coined_name_of_a_schema_a_bundle_or_the_bus_s_files_outside_its_place_is_found() {
    each_found_alone(&[
        (
            SCHEMA,
            "<schema id=\"de.ts13.atomos.A\" path=\"/de/ts13/atomos/A/\">\n<enum \
             id=\"de.ts13.atomos.B.Mode\">\n"
                .to_owned(),
            format!("{SCHEMA} declares the enum de.ts13.atomos.B.Mode, not below de.ts13.atomos.A"),
        ),
        (
            SCHEMA,
            "<schema id=\"de.ts13.atomos.A.Sub\" path=\"/de/ts13/atomos/A/Sub/\">\n".to_owned(),
            format!("{SCHEMA} declares no schema de.ts13.atomos.A"),
        ),
        (
            SCHEMA,
            "<schema id=\"de.ts13.atomos.A\" path=\"/org/atomos/A/\">\n".to_owned(),
            format!("{SCHEMA} keeps de.ts13.atomos.A at /org/atomos/A/, not at /de/ts13/atomos/A/"),
        ),
        (
            SCHEMA,
            "<schema id=\"de.ts13.atomos.A\" gettext-domain=\"a\">\n".to_owned(),
            format!("{SCHEMA} declares a schema without its path"),
        ),
        (
            BUNDLE,
            "<gresources>\n  <gresource prefix=\"/de/ts13/atomos/AB\">\n".to_owned(),
            format!(
                "{BUNDLE} puts resources under /de/ts13/atomos/AB, not under /de/ts13/atomos/A"
            ),
        ),
        (
            ACTIVATION,
            "[D-BUS Service]\nName=de.ts13.atomos.B\n".to_owned(),
            format!("{ACTIVATION} starts [\"de.ts13.atomos.B\"], not de.ts13.atomos.A"),
        ),
        (
            NODE,
            "<node>\n  <interface name=\"org.atomos.A\">\n".to_owned(),
            format!("{NODE} names org.atomos.A, within no namespace"),
        ),
    ]);
}

/// Verifies: REQ-NAMESPACE-12. Technique: partition, each invalid class of
/// a service unit's bus name: within no namespace, and not the name its
/// crate's activation file starts. Oracle: specification, systemd's
/// `BusName=` (systemd.service(5)) and the D-Bus Specification's activation
/// file, decision 0319's namespace.
#[test]
fn a_bus_name_a_unit_takes_outside_the_namespace_or_its_activation_is_found() {
    let unit = "crates/a/data/atomos-a.service";
    let activation = (ACTIVATION, "[D-BUS Service]\nName=de.ts13.atomos.A\n");
    for (files, found) in [
        (
            vec![(unit, "[Service]\nType=dbus\nBusName=org.atomos.A\n")],
            format!("{unit} takes org.atomos.A, within no namespace"),
        ),
        (
            vec![
                activation,
                (unit, "[Service]\nType=dbus\nBusName=de.ts13.atomos.A1\n"),
            ],
            format!("{unit} takes de.ts13.atomos.A1, which no activation file of its crate starts"),
        ),
    ] {
        assert_eq!(faults(&case(&files)), [found.as_str()]);
    }
}

/// Verifies: REQ-NAMESPACE-6, REQ-NAMESPACE-12. Technique: partition, each
/// valid class of every kind's names. Oracle: specification, decision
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
        // An action's icon is the theme's, not the entry's own.
        (
            "crates/a/data/de.ts13.atomos.A.desktop.in",
            "[Desktop Entry]\nIcon=de.ts13.atomos.A\nImplements=de.ts13.atomos.Shell.\
             LiveItems1;org.gnome.Shell.SearchProvider2;\n\n[Desktop Action new]\nIcon=window-new\n",
        ),
        (
            "crates/a/data/de.ts13.atomos.A.metainfo.xml.in",
            "<component>\n  <id>de.ts13.atomos.A</id>\n  <developer id=\"de.ts13.atomos\">\n  \
             <launchable type=\"desktop-id\">de.ts13.atomos.A.desktop</launchable>\n  <dbus \
             type=\"user\">de.ts13.atomos.A</dbus>\n",
        ),
        (
            "crates/a/data/de.ts13.atomos.A.gschema.xml",
            "<schemalist>\n<enum id=\"de.ts13.atomos.A.Mode\">\n<schema id=\"de.ts13.atomos.A\" \
             path=\"/de/ts13/atomos/A/\">\n<schema id=\"de.ts13.atomos.A.file-systems\" \
             path=\"/de/ts13/atomos/A/file-systems/\">\n",
        ),
        (
            "crates/a/data/resources/de.ts13.atomos.A.gresource.xml",
            "<gresources>\n  <gresource prefix=\"/de/ts13/atomos/A\">\n  <gresource \
             prefix=\"/de/ts13/atomos/A/icons\">\n",
        ),
        (
            "crates/a/data/de.ts13.atomos.A.service",
            "[D-BUS Service]\nName=de.ts13.atomos.A\nExec=/bin/false\n",
        ),
        // A unit of systemd's is no activation file; one that takes a bus
        // name takes the one its crate's activation file starts, or, in a
        // crate that ships none, one within the namespace.
        ("crates/a/data/atomos-a.service", "[Service]\nType=notify\n"),
        (
            "crates/a/data/atomos-a-bus.service",
            "[Unit]\nDescription=A\n\n[Service]\nType=dbus\nBusName=de.ts13.atomos.A\n",
        ),
        (
            "crates/c/data/atomos-c.service",
            "[Service]\nType=dbus\nBusName=de.ts13.atomos.C\n",
        ),
        (
            "crates/a/data/de.ts13.atomos.A.xml",
            "<node>\n  <interface name=\"org.freedesktop.DBus.Peer\">\n  <interface \
             name=\"de.ts13.atomos.A\">\n",
        ),
        // An icon of the crate's app, its own, its symbolic and one of its
        // own pictures; an icon of the theme's.
        (
            "crates/a/data/ui/window.ui",
            "<property name=\"icon-name\">de.ts13.atomos.A</property>\n<property \
             name=\"icon-name\">de.ts13.atomos.A-symbolic</property>\n<property \
             name=\"icon-name\">de.ts13.atomos.A.timer-symbolic</property>\n<property \
             name=\"icon-name\">go-next-symbolic</property>\n",
        ),
        // An XML file of another kind is no introspection.
        (
            "crates/a/data/printing.xml",
            "<style name=\"org.atomos\"/>\n",
        ),
        // A file of another kind is none of these.
        ("crates/a/data/a.txt", "interface org.atomos.A\n"),
    ]);
    assert_eq!(faults(&kept), Vec::<String>::new());
}
