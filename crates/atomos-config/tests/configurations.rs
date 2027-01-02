// SPDX-License-Identifier: Apache-2.0

//! Every configuration file the repository keeps goes through the check step.
//!
//! The examples, the acceptance tests' fixtures and the prober's own image
//! are read by tests that boot machines, which only the slower tiers run; a
//! fixture that a change to the schema left behind would be found there, an
//! hour later, as a machine that never built. Here it is found in a second,
//! by its file and line. What is checked is syntax, coherence, every held
//! finding acknowledged, as `atomos validate` checks them short of the
//! files on the disk -- and, as a build would refuse it, every
//! acknowledgement answering a finding the configuration raises (decision
//! 0154).

use std::path::{Path, PathBuf};

mod common;

/// Every configuration under `directory`, its subdirectories included: a
/// project's directory, or a `*.atomos.yaml` outside one.
fn configurations(directory: &Path, found: &mut Vec<PathBuf>) {
    if directory.join(atomos_config::project::FILE).is_file() {
        found.push(directory.join(atomos_config::project::FILE));
        return;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            configurations(&path, found);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".atomos.yaml"))
        {
            found.push(path);
        }
    }
}

/// Every machine of the project whose file is `path`, assembled and held to
/// its findings and its acknowledgements, as `atomos validate` and a build
/// read them -- an
/// acceptance test's fixture with an administrator admitted, as its tests
/// build it ([`common::administrators::admitted`]).
fn project(path: &Path, shown: &str) -> Result<(), atomos_config::error::Error> {
    use atomos_config::project;
    let mut source = std::fs::read_to_string(path).expect("readable");
    let admitted = shown.starts_with("crates/atomos-cli/data/machines/")
        && common::administrators::admitted_in_its_tests(path);
    if admitted {
        source = common::administrators::admitted(&source);
    }
    let directory = path.parent().expect("a directory");
    let resolved = common::variables::project(directory, shown, &source)?;
    let read = &resolved.project;
    let mut machines = Vec::new();
    for entry in &read.machines {
        let source =
            std::fs::read_to_string(directory.join(entry.file())).expect("the machine's file");
        // From the repository's root, as the project's file is named.
        let display = Path::new(shown)
            .with_file_name(entry.file())
            .display()
            .to_string();
        let machine = common::variables::machine(directory, &display, &source, &resolved)?;
        machines.push((entry, display, machine));
    }
    // What the project's own lines raise -- its workloads' and entries' --
    // held and answered as `validate` holds and answers them, its machines'
    // files read as `validate` reads them.
    let files: Vec<_> = machines
        .iter()
        .map(|(entry, display, machine)| (*entry, display.as_str(), machine))
        .collect();
    let platform = atomos_config::workload::shown::of(read, shown, &files)?;
    let written: Vec<_> = read.acknowledge.clone();
    let mut answered = std::collections::BTreeSet::new();
    // Every machine's findings, not the first machine's alone.
    let mut files = Vec::new();
    for (_, display, config) in project::assemble_every(read, shown, machines)? {
        match atomos_config::warnings::acknowledged(&display, &config.clone().into()) {
            Err(atomos_config::error::Error::Unacknowledged(stopped)) => {
                files.extend(stopped.files);
            }
            other => other?,
        }
        let raised = atomos_config::warnings::of_the_configuration(&config.clone().into());
        // What `validate` refuses a stale acknowledgement of is what the
        // configuration alone raises: nothing else is.
        for warning in &raised {
            assert_eq!(
                warning.entry.known,
                atomos_catalogue::Known::Configuration,
                "{display}: {}",
                warning.id()
            );
        }
        answered.extend(atomos_config::warnings::answered_by_the_project(
            &config, &raised,
        ));
    }
    let (of_the_project, answered_here) =
        atomos_config::warnings::said_of_the_project(&written, platform.findings);
    answered.extend(answered_here);
    let stops: Vec<atomos_config::warnings::Stop> = of_the_project
        .into_iter()
        .filter(atomos_config::warnings::stops)
        .map(|said| atomos_config::warnings::Stop {
            warning: said.warning,
            in_the_project: true,
            lapsed: said.lapsed,
        })
        .chain(
            atomos_config::warnings::unanswered_by_the_project(shown, &written, &answered)
                .into_iter()
                .map(|warning| atomos_config::warnings::Stop {
                    warning,
                    in_the_project: false,
                    lapsed: None,
                }),
        )
        .collect();
    if !stops.is_empty() {
        files.push(atomos_config::warnings::Stopped {
            path: shown.to_owned(),
            in_the_project: true,
            stops,
            listed: atomos_config::warnings::listed(&written, read.acknowledge_written.as_ref()),
        });
    }
    if files.is_empty() {
        Ok(())
    } else {
        Err(atomos_config::warnings::Unacknowledged { files }.at())
    }
}

#[test]
fn every_configuration_the_repository_keeps_passes_the_check() {
    // Each by its path, which the affected selection reads (M0.27).
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    configurations(&here.join("../../examples"), &mut found);
    // The reference project, every field written (M3.8).
    configurations(&here.join("../../docs/schema/reference"), &mut found);
    for crate_directory in common::crate_directories() {
        // What two crates' tests read is the data of the crate that owns
        // it (§5d rule 7): atomos-cli's machines, and the prober's image.
        configurations(&crate_directory.join("data"), &mut found);
    }
    found.sort();
    assert!(
        found
            .iter()
            .filter(|path| path.ends_with(atomos_config::project::FILE))
            .count()
            >= 4
            && found.len() >= 10,
        "the examples and fixtures are found: {found:?}"
    );

    let refused: Vec<String> = found
        .iter()
        .filter_map(|path| {
            let source = std::fs::read_to_string(path).expect("readable");
            // From the repository's root, as a reader names it.
            let shown = path
                .strip_prefix(here)
                .unwrap_or(path)
                .display()
                .to_string()
                .trim_start_matches("../")
                .to_owned();
            if path.ends_with(atomos_config::project::FILE) {
                return project(path, &shown).err().map(|error| error.to_string());
            }
            // A machine's file outside a project -- the prober's -- is the
            // one machine of a project that declares nothing else, called as
            // its file is, and writes its choices as every file does.
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".atomos.yaml"))
                .expect("a machine's file");
            atomos_config::project::alone(&shown, name, &source)
                .and_then(|config| {
                    atomos_config::warnings::acknowledged(&shown, &config.clone().into())
                })
                .err()
                .map(|error| error.to_string())
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n\n"));
}

/// What an example raises once its project admits an administrator and
/// the choices that apply from then on are written: each by the example,
/// its machine's file and the finding. The receiver of pushed versions, not
/// built for a machine with no vault of its own or for a class (decision
/// 0098): held, and acknowledged by the test.
const ADMITTED: &[(&str, &str, &str)] = &[
    ("company", "laptop.atomos.yaml", "unbuilt-receiver"),
    ("studio", "desk.atomos.yaml", "unbuilt-receiver"),
];

/// The machines of the examples whose admission recommends no network a
/// pushed version may arrive on, by the example and the machine's file:
/// each on no network its project runs that an administrator pushes from
/// (decision 0098; the coordinator's decision of 2026-12-22 on Q-492 takes
/// a network whose pool hands any device an address for one of guests).
/// The laptop joins networks somebody else runs, and the kiosk its
/// lobby's, which no machine of its project provides; the office's file
/// server is on a network with a pool alone, and so is each machine of the
/// company, whose sites' networks each hand any device an address. Every
/// other machine of an example that is asked is recommended a network: the
/// office's router `admin`, the administrators' own.
const BY_STICK_ALONE: &[(&str, &str)] = &[
    ("company", "gw-berlin.atomos.yaml"),
    ("company", "gw-vienna.atomos.yaml"),
    ("company", "gw-zurich.atomos.yaml"),
    ("company", "files.atomos.yaml"),
    ("laptop-desktop", "kq7zvx.atomos.yaml"),
    ("lobby", "kiosk01.atomos.yaml"),
    ("office", "files.atomos.yaml"),
];

/// A project whose one server speaks to the internet what has no business
/// there -- its web console, an administration interface -- so that
/// validating it is held until that is acknowledged (Q-336): the listing
/// the review of clarity round 6 measured the acknowledgement's shape by.
const PUBLIC: &str = "\
name: public
domain: public.example.org

sites:
  - name: office
    timezone: UTC
    people: 10

retention:
  security_evidence: 90d

networks:
  - name: uplink
    internet: exposed

machines:
  - name: web
    instances: one
plane: web

time:
  servers: [ptbtime1.ptb.de, ptbtime4.ptb.de, sth1.nts.netnod.se, sth2.nts.netnod.se]

organisation: Example Office
title: A web server that offers too much to the internet
language: en
";

/// [`PUBLIC`]'s one server: its pages an ordinary public service, its web
/// console on 9090 an administration interface wherever it listens.
const PUBLIC_WEB: &str = "\
keyboard: us
locale: C.UTF-8
target: installation

networks:
  - network: uplink

services:
  - name: pages
    package: nginx
    command: [/usr/sbin/nginx, -g, \"daemon off;\"]
    speaks: [http, https, http3]
    reachable_from: [uplink]
  - name: console
    command: [/usr/bin/console, --listen, \"0.0.0.0:9090\"]
    speaks: [administration/9090]
    reachable_from: [uplink]
";

/// The acknowledgement a held finding's refusal tells a person to paste,
/// laid out at forty, eighty and a hundred and twenty columns and in a log,
/// read back as YAML: one structure at every width, and the one the
/// finding asks for -- its identifier, subject, digest and a reason
/// (the clarity review's round 6, item 1: a terminal had re-indented it
/// into another). Oracle: the YAML structure, by atomos-yaml.
#[test]
fn the_acknowledgement_a_refusal_shows_is_the_same_yaml_at_every_width() {
    type Acknowledgements =
        std::collections::BTreeMap<String, Vec<std::collections::BTreeMap<String, String>>>;
    let at = tempfile::tempdir().expect("a directory for the project");
    std::fs::write(at.path().join("atomos.project.yaml"), PUBLIC).expect("written");
    std::fs::write(at.path().join("web.atomos.yaml"), PUBLIC_WEB).expect("written");
    let shown = "public/atomos.project.yaml";
    let path = at.path().join("atomos.project.yaml");
    let Err(atomos_config::error::Error::Unacknowledged(stopped)) = project(&path, shown) else {
        panic!("{shown} is held until it is acknowledged");
    };
    // The finding whose acknowledgement carries a subject and a digest:
    // the most a block to copy holds.
    let (file, held) = stopped
        .stops()
        .find(|(_, stop)| stop.warning.entry.id == "reached-from-the-internet")
        .unwrap_or_else(|| panic!("the console held: {stopped:?}"));
    let diagnostic = file
        .diagnostics()
        .into_iter()
        .rfind(|said| said.block.is_some())
        .expect("the file's block to copy")
        .rendered(&|_: &str| None);
    // The block is the diagnostic's last lines, from `acknowledge:` on, a
    // step in from the text before it.
    let pasted = |width: Option<usize>| -> Acknowledgements {
        let lines = diagnostic.laid_out(width);
        let at = lines
            .iter()
            .rposition(|line| line.trim() == "acknowledge:")
            .unwrap_or_else(|| panic!("the block at {width:?}: {lines:#?}"));
        let indent = lines[at].len() - "acknowledge:".len();
        let text: String = lines[at..]
            .iter()
            .flat_map(|line| [line.get(indent..).unwrap_or_default(), "\n"])
            .collect();
        atomos_yaml::read(&text)
            .unwrap_or_else(|error| panic!("{text}\n{}", atomos_error::said(&error)))
    };
    let logged = pasted(None);
    let item = logged["acknowledge"]
        .iter()
        .find(|item| item["warning"] == "reached-from-the-internet")
        .expect("its item");
    assert_eq!(item["warning"], "reached-from-the-internet");
    assert_eq!(item["subject"], "service console");
    assert_eq!(Some(item["digest"].clone()), held.warning.digest());
    assert_eq!(item["because"], "<why it is right anyway>");
    for width in [40, 80, 120] {
        assert_eq!(pasted(Some(width)), logged, "at {width} columns");
    }
}

/// What holds the project at `file`, shown as `shown`, each stop with the
/// path of the file it is said of: none where it holds; any other refusal
/// fails the test.
fn stops_by_path(file: &Path, shown: &str) -> Vec<(String, atomos_config::warnings::Stop)> {
    match project(file, shown) {
        Ok(()) => Vec::new(),
        Err(atomos_config::error::Error::Unacknowledged(stopped)) => stopped
            .stops()
            .map(|(file, stop)| (file.path.clone(), stop.clone()))
            .collect(),
        Err(other) => panic!(
            "{shown}, its choices written, refused: {}",
            atomos_error::said(&other)
        ),
    }
}

/// Every example as a person takes it up. As shipped it holds (above). Once
/// its project admits an administrator -- `atomos init` admits the person,
/// and a vault is made by one -- what applies from the admission on is
/// asked for and nothing else: `updates.reachable_from` on each single
/// machine on a network (decision 0098), each with the line to write. Where
/// nothing is recommended -- the machines [`BY_STICK_ALONE`] names, and
/// those alone -- the test answers as a person may: versions by stick alone,
/// the finding each such machine raises acknowledged by its digest. With
/// those lines written, what is left is [`ADMITTED`],
/// each acknowledged as the test answers it; then the project holds.
#[test]
fn every_example_once_admitted_asks_for_its_choices_and_holds_with_them_written() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut examples: Vec<PathBuf> = std::fs::read_dir(here.join("../../examples"))
        .expect("the examples")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join(atomos_config::project::FILE).is_file())
        .collect();
    examples.sort();
    assert!(examples.len() >= 5, "the examples are found: {examples:?}");
    let mut asked_in_all = 0;
    for example in examples {
        let name = example
            .file_name()
            .and_then(|name| name.to_str())
            .expect("the example's name")
            .to_owned();
        let at = tempfile::tempdir().expect("a directory for the copy");
        copied_tree(&example, at.path());
        let file = at.path().join(atomos_config::project::FILE);
        let source = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, common::administrators::admitted(&source)).expect("admitted");
        let shown = format!("examples/{name}/{}", atomos_config::project::FILE);
        let asked = match project(&file, &shown) {
            Ok(()) => Vec::new(),
            Err(atomos_config::error::Error::Unwritten(unwritten)) => unwritten.missing,
            Err(other) => panic!(
                "{shown}, admitted, refuses more than its choices: {}",
                atomos_error::said(&other)
            ),
        };
        for missing in &asked {
            assert_eq!(
                missing.field, "updates.reachable_from",
                "{shown}: {missing:?}"
            );
            assert!(
                missing.text.starts_with("updates: { reachable_from: ["),
                "{shown}: the line to write is given: {missing:?}"
            );
        }
        asked_in_all += asked.len();
        recommended_as_named(&name, &shown, &asked);
        atomos_config::recommended::write(at.path()).expect("its choices written");
        let machine = |path: &str| {
            at.path()
                .join(Path::new(path).file_name().expect("a machine's file"))
        };
        let by_stick: std::collections::BTreeSet<PathBuf> = asked
            .iter()
            .filter(|missing| missing.recommended.is_none())
            .map(|missing| machine(&missing.path))
            .collect();
        let (stick_alone, left): (Vec<_>, Vec<_>) = stops_by_path(&file, &shown)
            .into_iter()
            .partition(|(path, finding)| {
                finding.warning.id() == "updates-by-stick-alone"
                    && by_stick.contains(&machine(path))
            });
        assert_eq!(
            stick_alone
                .iter()
                .map(|(path, _)| machine(path))
                .collect::<std::collections::BTreeSet<_>>(),
            by_stick,
            "{shown}: each machine nothing reaches is by its stick alone"
        );
        for (path, finding) in &stick_alone {
            acknowledged(
                &machine(path),
                &finding.warning,
                "versions reach it by its installation medium alone, the test's own answer",
            );
        }
        as_admitted(&name, &shown, &left);
        for (path, finding) in &left {
            acknowledged(
                &machine(path),
                &finding.warning,
                "the test's own answer to what is not built yet",
            );
        }
        project(&file, &shown).unwrap_or_else(|error| {
            panic!(
                "{shown}, every finding answered, refused: {}",
                atomos_error::said(&error)
            )
        });
    }
    assert!(
        asked_in_all > 0,
        "an admission asks for a choice of some example"
    );
}

/// That an admission of the example `name` (shown as `shown`) leaves no
/// network recommended for exactly the machines [`BY_STICK_ALONE`] names,
/// and recommends the office's router its administrators' network alone:
/// `asked`, what the admission asks for.
fn recommended_as_named(name: &str, shown: &str, asked: &[atomos_config::choices::Missing]) {
    let unrecommended: Vec<(&str, &str)> = asked
        .iter()
        .filter(|missing| missing.recommended.is_none())
        .map(|missing| {
            let file = Path::new(&missing.path)
                .file_name()
                .and_then(|file| file.to_str())
                .expect("a machine's file");
            (name, file)
        })
        .collect();
    let named: Vec<(&str, &str)> = BY_STICK_ALONE
        .iter()
        .filter(|(example, _)| *example == name)
        .copied()
        .collect();
    assert_eq!(
        unrecommended, named,
        "{shown}, admitted: the machines no network is recommended for"
    );
    // The office's router, from its administrators' network alone: not
    // `private`, whose pool hands any device an address.
    if name == "office" {
        let router = asked
            .iter()
            .find(|missing| missing.path.ends_with("/gw01.atomos.yaml"))
            .expect("the router is asked");
        assert_eq!(router.recommended.as_deref(), Some("[admin]"), "{shown}");
    }
}

/// That `left`, the findings that stop the example `name` (shown as
/// `shown`) once admitted and its choices written, are those [`ADMITTED`]
/// names of it, by each finding's file and id.
fn as_admitted(name: &str, shown: &str, left: &[(String, atomos_config::warnings::Stop)]) {
    let found: Vec<(&str, String, String)> = left
        .iter()
        .map(|(path, finding)| {
            let file = Path::new(path)
                .file_name()
                .and_then(|file| file.to_str())
                .expect("a machine's file")
                .to_owned();
            (name, file, finding.warning.id().to_owned())
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let named: Vec<(&str, String, String)> = ADMITTED
        .iter()
        .filter(|(example, _, _)| *example == name)
        .map(|(example, file, id)| (*example, (*file).to_owned(), (*id).to_owned()))
        .collect();
    assert_eq!(found, named, "{shown}, admitted, its choices written");
}

/// Every file under `from` copied below `to`, its directories with it.
fn copied_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).expect("a directory").flatten() {
        let path = entry.path();
        let into = to.join(entry.file_name());
        if path.is_dir() {
            std::fs::create_dir_all(&into).expect("a directory");
            copied_tree(&path, &into);
        } else {
            std::fs::copy(&path, &into).expect("a file copied");
        }
    }
}

/// The machine's file `machine` acknowledging `warning`, the finding it
/// raised, for `because`: an entry first in its `acknowledge:` list, or the
/// list begun with it, naming the finding's subject and the digest of its
/// facts as an administrator's acknowledgement does.
fn acknowledged(machine: &Path, warning: &atomos_config::warnings::Warning, because: &str) {
    let text = std::fs::read_to_string(machine).expect("the machine's file");
    let entry = common::listed(&warning.acknowledgement_item(because, None));
    let written = match text.split_once("\nacknowledge:\n") {
        Some((before, after)) => format!("{before}\nacknowledge:\n{entry}{after}"),
        None => format!("{text}acknowledge:\n{entry}"),
    };
    std::fs::write(machine, written).expect("acknowledged");
}

/// Every Rust file a test target that boots machines -- one built only with
/// the `qemu` feature -- under `tests` compiles, with its text: the target's
/// own file, `tests/<name>.rs` or `tests/<name>/main.rs` as Cargo finds
/// them, and the file of every module it declares, and of theirs, as rustc
/// finds them. A module declared and found in no file, or declared in a form
/// not read here, is an error naming its line.
fn booting(tests: &Path, found: &mut Vec<(PathBuf, String)>) -> Result<(), String> {
    let Ok(entries) = std::fs::read_dir(tests) else {
        return Ok(());
    };
    for target in entries.flatten().filter_map(|entry| {
        let path = entry.path();
        if path.is_dir() {
            Some(path.join("main.rs")).filter(|main| main.is_file())
        } else {
            path.extension()
                .is_some_and(|found| found == "rs")
                .then_some(path)
        }
    }) {
        let source = std::fs::read_to_string(&target).expect("readable");
        let gated = source
            .lines()
            .any(|line| line.starts_with("#![cfg(") && line.contains("feature = \"qemu\""));
        if gated {
            // A crate's root looks for its modules beside it, as a `mod.rs`.
            let root = Owner {
                directory: target.parent().expect("a directory above").to_path_buf(),
                stem: None,
            };
            compiled(target, source, &root, found)?;
        }
    }
    Ok(())
}

/// Where the modules a file declares are looked for, as rustc looks for
/// them: the file's own directory, and below it, for a file that is neither
/// a crate's root, a `mod.rs` nor one a `#[path]` names, the directory of
/// the file's own name (the Rust Reference, "Module Source Filenames").
struct Owner {
    directory: PathBuf,
    stem: Option<String>,
}

impl Owner {
    /// The file of the module `module` a file so owned declares, `named` by
    /// a `#[path]` relative to the file's own directory or else
    /// `<module>.rs` or `<module>/mod.rs`, and where its own modules are
    /// looked for.
    fn module(&self, module: &str, named: Option<&str>) -> (PathBuf, Self) {
        if let Some(path) = named {
            // A file a `#[path]` names counts as a `mod.rs`.
            let path = self.directory.join(path);
            let directory = path.parent().map_or_else(PathBuf::new, Path::to_path_buf);
            return (
                path,
                Self {
                    directory,
                    stem: None,
                },
            );
        }
        let directory = match &self.stem {
            Some(stem) => self.directory.join(stem),
            None => self.directory.clone(),
        };
        let file = directory.join(format!("{module}.rs"));
        if file.is_file() {
            let stem = Some(module.to_owned());
            return (file, Self { directory, stem });
        }
        let directory = directory.join(module);
        (
            directory.join("mod.rs"),
            Self {
                directory,
                stem: None,
            },
        )
    }
}

/// The file `file`, holding `source` and looking for its modules as `owner`
/// says, in `found`, and before it every module file it declares, each where
/// [`Owner::module`] finds it.
fn compiled(
    file: PathBuf,
    source: String,
    owner: &Owner,
    found: &mut Vec<(PathBuf, String)>,
) -> Result<(), String> {
    let at = |number: usize| format!("{}:{}", file.display(), number + 1);
    // The file a `#[path]` names, for the module item after it.
    let mut named: Option<String> = None;
    // An attribute begun on an earlier line and not closed yet: the line it
    // began on, and its text so far.
    let mut open: Option<(usize, String)> = None;
    for (number, line) in source.lines().enumerate() {
        let (begun, text) = match open.take() {
            Some((begun, earlier)) => {
                if module_item(line).is_some() {
                    return Err(format!(
                        "{}: `{}` lies inside the attribute begun at line {}, which is not closed",
                        at(number),
                        line.trim(),
                        begun + 1
                    ));
                }
                (begun, format!("{earlier}\n{line}"))
            }
            None => (number, line.trim_start().to_owned()),
        };
        let Some((attributes, rest)) = attributes(&text) else {
            open = Some((begun, text));
            continue;
        };
        for attribute in attributes {
            match path_attribute(attribute) {
                PathAttribute::Named(path) => named = Some(path.to_owned()),
                PathAttribute::Other => {}
                PathAttribute::Unread => {
                    return Err(format!(
                        "{}: `{attribute}` names a module's file in a form the check does not read: `#[path = \"<file>\"]`",
                        at(begun)
                    ));
                }
            }
        }
        if rest.is_empty() || rest.starts_with('/') {
            continue;
        }
        let module = match module_item(rest) {
            None if named.is_some() => {
                return Err(format!(
                    "{}: a `#[path]` stands on `{rest}`, which is no module item",
                    at(number)
                ));
            }
            None => continue,
            // A `#[path]` on an inline module ends with it.
            Some(ModuleItem::Inline) => {
                named = None;
                continue;
            }
            Some(ModuleItem::Unread) => {
                return Err(format!(
                    "{}: `{rest}` declares a module in a form the check does not read: `mod <name>;`",
                    at(number)
                ));
            }
            Some(ModuleItem::Declared(module)) => module,
        };
        if line.starts_with(char::is_whitespace) {
            // Declared inside another item's block, an inline module's,
            // whose file lies where that module's name says: not followed.
            return Err(format!(
                "{}: `mod {module};` is declared inside a block, whose module files the check does not follow",
                at(number)
            ));
        }
        let (path, below) = owner.module(module, named.take().as_deref());
        let text = std::fs::read_to_string(&path).map_err(|error| {
            format!(
                "{}: `mod {module};` names {}, which cannot be read: {}",
                at(number),
                path.display(),
                atomos_error::said(&error)
            )
        })?;
        compiled(path, text, &below, found)?;
    }
    if let Some((begun, _)) = open {
        return Err(format!(
            "{}: an attribute begun here is never closed",
            at(begun)
        ));
    }
    found.push((file, source));
    Ok(())
}

/// The attributes `text` begins with, each whole, and what follows them,
/// or `None` when the last of them is not closed in `text`.
fn attributes(text: &str) -> Option<(Vec<&str>, &str)> {
    let mut found = Vec::new();
    let mut rest = text;
    while rest.starts_with("#[") {
        let (attribute, after) = rest.split_at(attribute_end(rest)?);
        found.push(attribute);
        rest = after.trim_start();
    }
    Some((found, rest))
}

/// Where the attribute `text` begins with ends: past the bracket that
/// closes its first, brackets inside string literals not counted.
fn attribute_end(text: &str) -> Option<usize> {
    let mut depth = 0_usize;
    for (index, character) in unquoted(text) {
        match character {
            '[' => depth += 1,
            ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// What an attribute says of a module's file.
#[derive(Debug, PartialEq, Eq)]
enum PathAttribute<'a> {
    /// `#[path = "<file>"]`: the file.
    Named(&'a str),
    /// An attribute that names no path.
    Other,
    /// A path given in another form: `cfg_attr`'s, a raw string's, one
    /// with an escape.
    Unread,
}

/// What the attribute `attribute`, whole, says of a module's file.
fn path_attribute(attribute: &str) -> PathAttribute<'_> {
    if let Some(path) = attribute
        .strip_prefix("#[path = \"")
        .and_then(|rest| rest.strip_suffix("\"]"))
        .filter(|path| !path.contains(['"', '\\']))
    {
        return PathAttribute::Named(path);
    }
    // The word `path` before an `=`, outside every string literal.
    let mut word = String::new();
    let mut after_path = false;
    for (_, character) in unquoted(attribute) {
        if character.is_ascii_alphanumeric() || character == '_' {
            word.push(character);
            continue;
        }
        if !word.is_empty() {
            after_path = word == "path";
            word.clear();
        }
        match character {
            '=' if after_path => return PathAttribute::Unread,
            character if character.is_whitespace() => {}
            _ => after_path = false,
        }
    }
    PathAttribute::Other
}

/// The characters of `text` outside its string literals, each with its
/// place; a literal stands as its opening quote alone.
fn unquoted(text: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut quoted = false;
    let mut escaped = false;
    text.char_indices().filter(move |&(_, character)| {
        if !quoted {
            quoted = character == '"';
            return true;
        }
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = false;
        }
        false
    })
}

/// What a line of Rust source that begins a module item, of any
/// visibility, holds.
#[derive(Debug, PartialEq, Eq)]
enum ModuleItem<'a> {
    /// `mod <name>;`, its file elsewhere: the name, as the file is named.
    Declared(&'a str),
    /// `mod <name> {`, its items in the same file.
    Inline,
    /// A module item in another form.
    Unread,
}

/// The module item `line` begins, if it begins one.
fn module_item(line: &str) -> Option<ModuleItem<'_>> {
    let item = line.trim_start();
    let item = match item.strip_prefix("pub") {
        Some(rest) if rest.starts_with('(') => rest.split_once(')')?.1.trim_start(),
        Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
        Some(_) => return None,
        None => item,
    };
    let rest = item
        .strip_prefix("mod")
        .filter(|rest| rest.starts_with(char::is_whitespace))?
        .trim_start();
    let code = rest
        .split_once("//")
        .map_or(rest, |(code, _)| code)
        .trim_end();
    if code.ends_with('{') || code.ends_with('}') {
        return Some(ModuleItem::Inline);
    }
    let name = code
        .strip_suffix(';')
        .map(|name| name.strip_prefix("r#").unwrap_or(name))
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
        });
    Some(name.map_or(ModuleItem::Unread, ModuleItem::Declared))
}

/// The Rust files the booting tests of the crates in `crate_directories`
/// compile, sorted, and every line among them that holds a configuration,
/// as `<file>:<line>`.
fn booting_configurations(
    crate_directories: &[PathBuf],
) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let mut found = Vec::new();
    for crate_directory in crate_directories {
        booting(&crate_directory.join("tests"), &mut found)?;
    }
    found.sort();
    found.dedup();
    let inline = found
        .iter()
        .flat_map(|(path, source)| {
            source
                .lines()
                .enumerate()
                .filter(|(_, line)| holds_a_configuration(line))
                .map(|(number, _)| format!("{}:{}", path.display(), number + 1))
                .collect::<Vec<_>>()
        })
        .collect();
    let read = found.into_iter().map(|(path, _)| path).collect();
    Ok((read, inline))
}

/// Each directory in `crates`: a test's crates, side by side.
fn side_by_side(crates: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(crates)
        .expect("the crates are there")
        .flatten()
        .map(|entry| entry.path())
        .collect()
}

/// Whether a line of Rust source holds a configuration's `target:` line: at
/// the start of a line of a string written over several, or after an
/// escaped line break or a quote in one written on one.
fn holds_a_configuration(line: &str) -> bool {
    line.starts_with("target: ") || line.contains("\\ntarget: ") || line.contains("\"target: ")
}

#[test]
fn every_configuration_a_booting_test_builds_is_a_file_the_check_reads() {
    // A configuration written inside a test that boots machines is out of
    // the check's reach above: refused by coherence, it is found only when
    // the slowest tier builds it. So every one is a file of a crate's
    // `data/`, which the check reads, and a booting test includes it.
    let (read, inline) = booting_configurations(&common::crate_directories())
        .unwrap_or_else(|why| panic!("a booting test's module is out of reach: {why}"));
    println!("the booting tests compile {} files, all read", read.len());
    // The targets' own files, a module by its bare name, and modules a
    // `#[path]` names, the files the QEMU tests were split into, in both
    // crates.
    for file in [
        "atomos-cli/tests/qemu.rs",
        "atomos-cli/tests/acceptance/vm.rs",
        "atomos-cli/tests/qemu/floor.rs",
        "atomos-testkit/tests/qemu.rs",
        "atomos-testkit/tests/qemu/installer.rs",
    ] {
        assert!(
            read.iter().any(|path| path.ends_with(file)),
            "{file} is among the {} files read: {read:?}",
            read.len()
        );
    }
    assert!(
        inline.is_empty(),
        "a configuration written in a booting test, not a file of `data/`:\n{}",
        inline.join("\n")
    );
}

#[test]
fn a_configuration_s_target_line_is_found_however_a_string_is_written() {
    assert!(holds_a_configuration("target: vm"));
    assert!(holds_a_configuration(
        "const A: &str = \"name: a\\ntarget: vm\\n\";"
    ));
    assert!(holds_a_configuration("    \"target: vm\","));
    // A test that reads a target's name, or names a target's variant, holds
    // no configuration.
    assert!(!holds_a_configuration("    let target: Target = read();"));
    assert!(!holds_a_configuration("    // the target: a VM"));
}

/// A directory of crates holding `files`, each a path below it and its text.
fn crates_holding(files: &[(&str, &str)]) -> tempfile::TempDir {
    let crates = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    for (path, text) in files {
        let path = crates.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a directory above")).expect("a directory");
        std::fs::write(path, text).expect("written");
    }
    crates
}

/// The root of a test target that boots machines, its declarations after.
const BOOTING: &str = "#![cfg(feature = \"qemu\")]\n";

#[test]
fn a_configuration_written_in_a_booting_test_s_module_a_path_names_is_found() {
    let crates = crates_holding(&[
        (
            "x/tests/qemu.rs",
            &format!("{BOOTING}// Moved.\n#[path = \"qemu/moved.rs\"]\nmod moved;\n"),
        ),
        (
            "x/tests/qemu/moved.rs",
            "const A: &str = \"name: a\\ntarget: vm\\n\";\n",
        ),
    ]);
    let (read, inline) =
        booting_configurations(&side_by_side(crates.path())).expect("every module read");
    let moved = crates.path().join("x/tests/qemu/moved.rs");
    // A directory sorts before a file whose name begins with it.
    assert_eq!(read, [moved.clone(), crates.path().join("x/tests/qemu.rs")]);
    assert_eq!(inline, [format!("{}:1", moved.display())]);
}

#[test]
fn a_configuration_in_a_module_a_path_with_a_comment_names_is_found() {
    // The `#[path]` read as written, a comment after it: the module's file
    // is the one it names, never the target of the module's bare name.
    let crates = crates_holding(&[
        (
            "x/tests/qemu.rs",
            &format!("{BOOTING}#[path = \"qemu/vault.rs\"] // Split from qemu.rs.\nmod vault;\n"),
        ),
        ("x/tests/vault.rs", ""),
        (
            "x/tests/qemu/vault.rs",
            "const A: &str = \"name: a\\ntarget: vm\\n\";\n",
        ),
    ]);
    let (read, inline) =
        booting_configurations(&side_by_side(crates.path())).expect("every module read");
    let vault = crates.path().join("x/tests/qemu/vault.rs");
    assert_eq!(read, [vault.clone(), crates.path().join("x/tests/qemu.rs")]);
    assert_eq!(inline, [format!("{}:1", vault.display())]);
}

#[test]
fn a_booting_test_s_modules_are_found_where_rustc_finds_them() {
    let crates = crates_holding(&[
        (
            "x/tests/qemu.rs",
            &format!(
                "{BOOTING}mod plain; // Its own name.\nmod common;\n#[path = \"qemu/moved.rs\"]\n#[expect(dead_code)]\npub(crate) mod moved;\n#[path = \"qemu/inline\"]\nmod inline {{}}\nmod after;\nmod r#type;\n#[expect(\n    dead_code,\n    reason = \"a [bracket] in a string\"\n)]\n#[path = \"qemu/kept.rs\"]\nmod kept;\n#[cfg(feature = \"qemu\")] mod same;\npub(crate)mod tight;\n"
            ),
        ),
        // A file of its own name: its modules lie in the directory so
        // named, and those a `#[path]` names relative to its own.
        (
            "x/tests/plain.rs",
            "pub mod inner;\n#[path = \"elsewhere.rs\"]\nmod elsewhere;\n",
        ),
        ("x/tests/plain/inner.rs", ""),
        ("x/tests/elsewhere.rs", ""),
        // A `mod.rs`: its modules lie beside it.
        ("x/tests/common/mod.rs", "pub(crate) mod part;\n"),
        ("x/tests/common/part.rs", ""),
        // A file a `#[path]` names counts as a `mod.rs`: beside it too.
        ("x/tests/qemu/moved.rs", "mod sibling;\n"),
        ("x/tests/qemu/sibling.rs", ""),
        // A `#[path]` on an inline module ends with it, and a raw name is
        // the file's.
        ("x/tests/after.rs", ""),
        ("x/tests/type.rs", ""),
        // An attribute over several lines, one on the item's own line, and
        // a visibility without a space.
        ("x/tests/qemu/kept.rs", ""),
        ("x/tests/same.rs", ""),
        ("x/tests/tight.rs", ""),
        // A target in a directory of its own, as Cargo finds one.
        ("x/tests/suite/main.rs", &format!("{BOOTING}mod part;\n")),
        ("x/tests/suite/part.rs", ""),
        // A target that boots nothing is not read, nor are files no
        // module names.
        ("x/tests/unit.rs", "mod unit_only;\n"),
        ("x/tests/unit_suite/main.rs", "mod unit_only;\n"),
        ("x/tests/qemu/stray.rs", ""),
        ("y/src/lib.rs", ""),
    ]);
    let (read, inline) =
        booting_configurations(&side_by_side(crates.path())).expect("every module read");
    let expected: Vec<PathBuf> = [
        "x/tests/after.rs",
        "x/tests/common/mod.rs",
        "x/tests/common/part.rs",
        "x/tests/elsewhere.rs",
        "x/tests/plain/inner.rs",
        "x/tests/plain.rs",
        "x/tests/qemu/kept.rs",
        "x/tests/qemu/moved.rs",
        "x/tests/qemu/sibling.rs",
        "x/tests/qemu.rs",
        "x/tests/same.rs",
        "x/tests/suite/main.rs",
        "x/tests/suite/part.rs",
        "x/tests/tight.rs",
        "x/tests/type.rs",
    ]
    .iter()
    .map(|path| crates.path().join(path))
    .collect();
    assert_eq!(read, expected);
    assert!(inline.is_empty(), "{inline:?}");
}

#[test]
fn a_module_a_booting_test_names_and_no_file_holds_is_an_error_at_its_line() {
    let crates = crates_holding(&[(
        "x/tests/qemu.rs",
        &format!("{BOOTING}#[path = \"qemu/gone.rs\"]\nmod gone;\n"),
    )]);
    let why = booting_configurations(&side_by_side(crates.path())).expect_err("an unread module");
    let gone = crates.path().join("x/tests/qemu/gone.rs");
    assert!(
        why.starts_with(&format!(
            "{}:3: `mod gone;` names {}, which cannot be read: ",
            crates.path().join("x/tests/qemu.rs").display(),
            gone.display()
        )),
        "{why}"
    );

    // By its bare name, the last place rustc looks is the one named.
    let crates = crates_holding(&[("x/tests/qemu.rs", &format!("{BOOTING}mod gone;\n"))]);
    let why = booting_configurations(&side_by_side(crates.path())).expect_err("an unread module");
    assert!(
        why.starts_with(&format!(
            "{}:2: `mod gone;` names {}, which cannot be read: ",
            crates.path().join("x/tests/qemu.rs").display(),
            crates.path().join("x/tests/gone/mod.rs").display()
        )),
        "{why}"
    );
}

#[test]
fn a_module_item_of_a_booting_test_in_a_form_not_read_is_an_error_at_its_line() {
    let crates = crates_holding(&[
        (
            "x/tests/qemu.rs",
            &format!("{BOOTING}pub mod floor /* the floor */;\n"),
        ),
        ("x/tests/floor.rs", "target: vm\n"),
    ]);
    let why = booting_configurations(&side_by_side(crates.path())).expect_err("a module not read");
    assert_eq!(
        why,
        format!(
            "{}:2: `pub mod floor /* the floor */;` declares a module in a form the check does not read: `mod <name>;`",
            crates.path().join("x/tests/qemu.rs").display()
        )
    );
}

#[test]
fn a_path_attribute_of_a_booting_test_in_a_form_not_read_is_an_error_at_its_line() {
    for attribute in [
        "#[cfg_attr(feature = \"qemu\", path = \"qemu/x.rs\")]",
        "#[path = r\"qemu/x.rs\"]",
        "#[path=\"qemu/x.rs\"]",
    ] {
        let crates = crates_holding(&[
            (
                "x/tests/qemu.rs",
                &format!("{BOOTING}{attribute}\nmod x;\n"),
            ),
            ("x/tests/qemu/x.rs", "target: vm\n"),
            ("x/tests/x.rs", ""),
        ]);
        let why =
            booting_configurations(&side_by_side(crates.path())).expect_err("a path not read");
        assert_eq!(
            why,
            format!(
                "{}:2: `{attribute}` names a module's file in a form the check does not read: `#[path = \"<file>\"]`",
                crates.path().join("x/tests/qemu.rs").display()
            )
        );
    }
}

#[test]
fn a_path_attribute_of_a_booting_test_on_no_module_is_an_error_at_its_item() {
    let crates = crates_holding(&[(
        "x/tests/qemu.rs",
        &format!("{BOOTING}#[path = \"qemu/x.rs\"]\nfn x() {{}}\n"),
    )]);
    let why =
        booting_configurations(&side_by_side(crates.path())).expect_err("a path on no module");
    assert_eq!(
        why,
        format!(
            "{}:3: a `#[path]` stands on `fn x() {{}}`, which is no module item",
            crates.path().join("x/tests/qemu.rs").display()
        )
    );
}

#[test]
fn an_attribute_of_a_booting_test_left_open_is_an_error_at_its_line() {
    // A module item where the attribute is still open.
    let crates = crates_holding(&[
        ("x/tests/qemu.rs", &format!("{BOOTING}#[expect(\nmod a;\n")),
        ("x/tests/a.rs", ""),
    ]);
    let why = booting_configurations(&side_by_side(crates.path())).expect_err("an open attribute");
    assert_eq!(
        why,
        format!(
            "{}:3: `mod a;` lies inside the attribute begun at line 2, which is not closed",
            crates.path().join("x/tests/qemu.rs").display()
        )
    );

    // The file's end where the attribute is still open.
    let crates = crates_holding(&[(
        "x/tests/qemu.rs",
        &format!("{BOOTING}#[expect(\n    dead_code,\n"),
    )]);
    let why = booting_configurations(&side_by_side(crates.path())).expect_err("an open attribute");
    assert_eq!(
        why,
        format!(
            "{}:2: an attribute begun here is never closed",
            crates.path().join("x/tests/qemu.rs").display()
        )
    );
}

#[test]
fn a_line_s_attributes_are_told_from_what_follows_them() {
    assert_eq!(
        attributes("#[a] #[b(\"]\")] mod x;"),
        Some((vec!["#[a]", "#[b(\"]\")]"], "mod x;"))
    );
    assert_eq!(
        attributes("#[cfg(all(a, b))] // A comment."),
        Some((vec!["#[cfg(all(a, b))]"], "// A comment."))
    );
    assert_eq!(
        attributes("#[doc = \"[x\\\"]\"]"),
        Some((vec!["#[doc = \"[x\\\"]\"]"], ""))
    );
    assert_eq!(attributes("mod x;"), Some((Vec::new(), "mod x;")));
    // Not closed on the line.
    assert_eq!(attributes("#[expect("), None);
    assert_eq!(attributes("#[a] #[b = \"]"), None);
}

#[test]
fn a_path_attribute_is_told_from_other_attributes() {
    use PathAttribute::{Named, Other, Unread};
    assert_eq!(
        path_attribute("#[path = \"qemu/x.rs\"]"),
        Named("qemu/x.rs")
    );
    assert_eq!(path_attribute("#[cfg(test)]"), Other);
    assert_eq!(path_attribute("#[serde(rename = \"path\")]"), Other);
    assert_eq!(
        path_attribute("#[expect(dead_code, reason = \"the path = of a file\")]"),
        Other
    );
    assert_eq!(path_attribute("#[doc(alias = \"xpath\")]"), Other);
    assert_eq!(path_attribute("#[route(subpath = \"x\")]"), Other);
    assert_eq!(
        path_attribute("#[cfg_attr(feature = \"qemu\", path = \"x.rs\")]"),
        Unread
    );
    assert_eq!(path_attribute("#[path = r\"x.rs\"]"), Unread);
    assert_eq!(path_attribute("#[path=\"x.rs\"]"), Unread);
    assert_eq!(path_attribute("#[path = \"a\\\"b.rs\"]"), Unread);
    assert_eq!(
        path_attribute("#[cfg_attr(\n    x,\n    path = \"x.rs\"\n)]"),
        Unread
    );
}

#[test]
fn a_module_declared_inside_a_block_of_a_booting_test_is_an_error_at_its_line() {
    let crates = crates_holding(&[
        (
            "x/tests/qemu.rs",
            &format!("{BOOTING}mod tests {{\n    mod inner;\n}}\n"),
        ),
        ("x/tests/tests/inner.rs", "target: vm\n"),
    ]);
    let why =
        booting_configurations(&side_by_side(crates.path())).expect_err("a module not followed");
    assert_eq!(
        why,
        format!(
            "{}:3: `mod inner;` is declared inside a block, whose module files the check does not follow",
            crates.path().join("x/tests/qemu.rs").display()
        )
    );
}

#[test]
fn a_module_item_is_told_from_other_lines() {
    use ModuleItem::{Declared, Inline, Unread};
    assert_eq!(module_item("mod a;"), Some(Declared("a")));
    assert_eq!(module_item("pub mod a_1;"), Some(Declared("a_1")));
    assert_eq!(module_item("pub(crate) mod a;"), Some(Declared("a")));
    assert_eq!(module_item("pub(in crate::b) mod a;"), Some(Declared("a")));
    assert_eq!(module_item("    mod a;"), Some(Declared("a")));
    assert_eq!(module_item("mod a; // A comment."), Some(Declared("a")));
    assert_eq!(module_item("mod r#type;"), Some(Declared("type")));
    assert_eq!(module_item("pub(crate)mod a;"), Some(Declared("a")));
    assert_eq!(module_item("pub  mod\ta;"), Some(Declared("a")));
    assert_eq!(module_item("mod tests {"), Some(Inline));
    assert_eq!(module_item("pub mod a {}"), Some(Inline));
    assert_eq!(module_item("mod a {} // Empty."), Some(Inline));
    assert_eq!(module_item("mod ;"), Some(Unread));
    assert_eq!(module_item("mod a::b;"), Some(Unread));
    assert_eq!(module_item("mod a /* A comment. */;"), Some(Unread));
    // Another item, a comment, and words that only begin alike.
    assert_eq!(module_item("pub fn mod_a();"), None);
    assert_eq!(module_item("public mod a;"), None);

    assert_eq!(module_item("// mod a;"), None);
    assert_eq!(module_item("module a;"), None);
    assert_eq!(module_item("pub(crate) fn mod_a();"), None);
}

/// What a machine is, as its files say it: whether it provides a network
/// (`role: provider`), keeps its domain (`dyndns`), has a desktop session
/// (`desktop`), and where it asks about names (Q-053).
#[derive(Debug, PartialEq, Eq)]
struct Facts {
    provides_a_network: bool,
    keeps_its_domain: bool,
    has_a_desktop: bool,
    asks: &'static str,
}

/// Where a machine asks about names, as a word of the table below.
fn asks(config: &atomos_config::schema::Config) -> &'static str {
    use atomos_config::schema::dns::{Forwarding, Resolution};
    match config.resolution() {
        Resolution::Local(Forwarding::Upstream(_)) => "itself, forwarding",
        Resolution::Local(Forwarding::Alone) => "itself, alone",
        Resolution::Local(Forwarding::Project) => "itself, of the project's",
        Resolution::Assigned => "what its networks name",
        Resolution::Absent => "nobody",
    }
}

#[test]
fn each_machine_s_derived_facts_are_what_its_files_say() {
    // A table over the fixture machines, chosen so that each fact is true of
    // one and false of another, and each way of asking about names is some
    // machine's. The oracle is each machine's files, read by a person: the
    // schema's definition of each fact -- never what the code answers.
    let table = [
        (
            "office/gw01.atomos.yaml",
            true,
            false,
            false,
            "itself, forwarding",
        ),
        (
            "office/files.atomos.yaml",
            false,
            false,
            false,
            "itself, of the project's",
        ),
        (
            "studio/router.atomos.yaml",
            true,
            true,
            false,
            "itself, forwarding",
        ),
        (
            "studio/files.atomos.yaml",
            false,
            false,
            false,
            "itself, of the project's",
        ),
        (
            "lobby/kiosk01.atomos.yaml",
            false,
            false,
            false,
            "what its networks name",
        ),
        (
            "laptop-desktop/kq7zvx.atomos.yaml",
            false,
            false,
            true,
            "what its networks name",
        ),
        ("ci/runner.atomos.yaml", false, false, false, "nobody"),
        (
            "vaulted/vaulted.atomos.yaml",
            true,
            true,
            false,
            "itself, forwarding",
        ),
    ];
    let every = common::configurations();
    for (name, provides_a_network, keeps_its_domain, has_a_desktop, asked) in table {
        let Some((_, config)) = every.iter().find(|(shown, _)| shown == name) else {
            panic!("no fixture machine {name}");
        };
        assert_eq!(
            Facts {
                provides_a_network: config.provides_a_network(),
                keeps_its_domain: config.keeps_its_domain(),
                has_a_desktop: config.has_a_desktop(),
                asks: asks(config),
            },
            Facts {
                provides_a_network,
                keeps_its_domain,
                has_a_desktop,
                asks: asked,
            },
            "{name}"
        );
    }
    // A machine that serves networks and has no way out asks nobody beyond
    // itself (Q-268).
    let alone = common::projects::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 20\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    )
    .expect("the machine assembles");
    assert_eq!(asks(&alone), "itself, alone");
}
