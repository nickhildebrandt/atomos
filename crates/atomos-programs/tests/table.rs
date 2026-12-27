// SPDX-License-Identifier: Apache-2.0

//! The one table of atomos's programs, derived from the workspace's
//! manifests and held equal to `src/table.rs` -- written again under
//! `ATOMOS_BLESS=1` (CONTRIBUTING §5d rule 32) -- and the facts of every
//! program held to the rules they are declared under.
//!
//! The derivation: every member of the workspace that builds a binary
//! target -- a `[[bin]]`, or Cargo's discovery of `src/main.rs` -- declares
//! in `[package.metadata.atomos]` either `host`, a program of the build
//! host (`command-line`, the `atomos` a release installs, or `tool`, the
//! workspace's own tasks and the manual's builder, never installed), or
//! `role`, a program of atomos's an image may carry, with its facts. A
//! tool may declare beside `host` that a machine's test runs it
//! (`tested_on_machines = true`): it is listed apart, as a tool the effect
//! stage builds, and is no program of any image. A binary that declares
//! neither, a fact of no known key or form and a need
//! on no program are refused, each said with its package. Whether a
//! program answers `--version` by `atomos-version` (decision 0068) has one
//! judge, the repository's rule C-MANIFEST-1, which reads a desktop
//! program's start to the kit's application as well; the table does not
//! ask it again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_cargo::manifest::{self, Fact, Manifest};
use atomos_programs::{
    Datum, PROGRAMS, Role, Set, TESTED_TOOLS, beside, closure, desktop, every_image, program,
    tested_tool,
};

/// The workspace's crates, whose manifests declare the programs.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// The workspace's root: where its manifest names the crates.
fn root() -> PathBuf {
    Path::new(CRATES)
        .parent()
        .expect("the checkout the crates are in")
        .to_owned()
}

/// The table, as this crate holds it.
const TABLE: &str = "crates/atomos-programs/src/table.rs";

/// The table as the release's shell steps read it (`ci/release-flags.sh`),
/// a program a line.
const LINES: &str = "crates/atomos-programs/programs.tsv";

/// A manifest of the workspace, read.
fn read(path: &Path) -> Manifest {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    manifest::read(&text)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// What a package declares of its one program.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declared {
    name: String,
    package: String,
    /// Its crate's directory from the workspace's root, as the workspace's
    /// `members` names it.
    directory: String,
    role: Role,
    identifier: Option<String>,
    data: Vec<Datum>,
    desktop: bool,
    set: Option<Set>,
    needs: Vec<String>,
    packages: Vec<String>,
    opens: Vec<String>,
    carried: bool,
    tested_on_machines: bool,
    profile: String,
}

/// What a tool's crate declares of its one program, where a machine's
/// test runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tested {
    name: String,
    package: String,
    profile: String,
}

/// The facts a program's crate may declare. `serves` and `waits` -- the
/// names in atomos's namespace it serves beside its identifier, and the
/// programs no image carries yet that it does without, each with the
/// roadmap row that lays it -- are the rule of
/// §5's "Shipping"'s (`atomos-conformance`'s provision), which reads them
/// with the code; the table carries neither.
const FACTS: [&str; 14] = [
    "role",
    "host",
    "identifier",
    "desktop",
    "set",
    "needs",
    "packages",
    "data",
    "carried",
    "tested_on_machines",
    "profile",
    "licence",
    "serves",
    "waits",
];

/// The program `package` declares, of its one binary `name`, or none for a
/// program of the build host; or why its declaration is refused.
fn declared(
    package: &str,
    directory: &str,
    name: &str,
    manifest: &Manifest,
) -> Result<Option<Declared>, String> {
    let facts = &manifest.program;
    if let Some(key) = facts.keys().find(|key| !FACTS.contains(&key.as_str())) {
        return Err(format!("{package} declares `{key}`, no fact of a program"));
    }
    let text = |key: &str| match facts.get(key) {
        None => Ok(None),
        Some(Fact::Text(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{package} declares `{key}`, which is a string")),
    };
    let truth = |key: &str, otherwise: bool| match facts.get(key) {
        None => Ok(otherwise),
        Some(Fact::Truth(truth)) => Ok(*truth),
        Some(_) => Err(format!(
            "{package} declares `{key}`, which is true or false"
        )),
    };
    // A program may say, beside `host` or among a role's facts, the licence
    // it is conveyed under, which the deps stage holds (CONTRIBUTING §11);
    // the table does not carry it until the bill of materials reads it.
    let licence = text("licence")?;
    // A tool may say beside `host` that a machine's test runs it.
    let on_machines =
        text("host")?.as_deref() == Some("tool") && facts.contains_key("tested_on_machines");
    if on_machines {
        truth("tested_on_machines", false)?;
    }
    let alone = facts.len() - usize::from(licence.is_some()) - usize::from(on_machines) == 1;
    match (text("host")?.as_deref(), text("role")?) {
        (Some("tool" | "command-line"), None) if alone => return Ok(None),
        (Some(_), _) => {
            return Err(format!(
                "{package} declares `host`, which is `command-line` or `tool` and alone"
            ));
        }
        (None, None) => {
            return Err(format!(
                "{package} builds {name} and declares neither `role` nor `host` in \
                 [package.metadata.atomos]"
            ));
        }
        (None, Some(_)) => {}
    }
    let role = text("role")?.unwrap_or_default();
    let role = Role::ALL
        .into_iter()
        .find(|known| known.word() == role)
        .ok_or_else(|| format!("{package} declares the role `{role}`, of none known"))?;
    let texts = |key: &str| match facts.get(key) {
        None => Ok(Vec::new()),
        Some(Fact::Texts(texts)) => Ok(texts.clone()),
        Some(_) => Err(format!("{package} declares `{key}`, which is strings")),
    };
    let needs = texts("needs")?;
    texts("serves")?;
    if !matches!(facts.get("waits"), None | Some(Fact::Pairs(_))) {
        return Err(format!(
            "{package} declares `waits`, which is a table of programs' rows"
        ));
    }
    let named = texts("data")?;
    if let Some(word) = named
        .iter()
        .find(|word| !Datum::ALL.iter().any(|kind| kind.word() == word.as_str()))
    {
        return Err(format!(
            "{package} declares the data `{word}`, of no kind known"
        ));
    }
    let data: Vec<Datum> = Datum::ALL
        .into_iter()
        .filter(|kind| named.iter().any(|word| word == kind.word()))
        .collect();
    if named
        .iter()
        .map(String::as_str)
        .ne(data.iter().map(|kind| kind.word()))
    {
        return Err(format!(
            "{package} declares `data` out of its order or twice: {}",
            Datum::ALL.map(Datum::word).join(", ")
        ));
    }
    let set = set_of(package, text("set")?)?;
    let declared = Declared {
        name: name.to_owned(),
        package: package.to_owned(),
        directory: directory.to_owned(),
        role,
        identifier: text("identifier")?,
        data,
        desktop: truth("desktop", false)?,
        set,
        needs,
        packages: texts("packages")?,
        opens: Vec::new(),
        carried: truth("carried", true)?,
        tested_on_machines: truth("tested_on_machines", false)?,
        profile: text("profile")?.unwrap_or_else(|| "release".to_owned()),
    };
    held_to_its_set(package, held_together(declared)?)
}

/// `declared`, where its facts hold together; or why they do not: a
/// program an image carries is built for every machine's test already, so
/// declaring it tested on machines is refused.
fn held_together(declared: Declared) -> Result<Declared, String> {
    if declared.carried && declared.tested_on_machines {
        return Err(format!(
            "{} declares `tested_on_machines` and is carried: a program an image carries is \
             built for every machine's test already",
            declared.package
        ));
    }
    Ok(declared)
}

/// The set `word` names, as `package` declares it, or why it is refused.
fn set_of(package: &str, word: Option<String>) -> Result<Option<Set>, String> {
    word.map(|word| {
        Set::ALL
            .into_iter()
            .find(|set| set.word() == word)
            .ok_or_else(|| format!("{package} declares the set `{word}`, of none known"))
    })
    .transpose()
}

/// `declared`, where an application outside the session declares its set
/// and nothing else does; or why `package` is refused.
fn held_to_its_set(package: &str, declared: Declared) -> Result<Option<Declared>, String> {
    match (
        declared.role == Role::App && !declared.desktop,
        declared.set,
    ) {
        (true, None) => Err(format!(
            "{package} builds an application, which declares its `set`: {}",
            Set::ALL.map(Set::word).join(", ")
        )),
        (false, Some(_)) => Err(format!(
            "{package} declares a `set`, which only an application outside the session has"
        )),
        _ => Ok(Some(declared)),
    }
}

/// Every program the workspace at `root` builds, by name, or the first
/// refusal.
fn derived(root: &Path) -> Result<BTreeMap<String, Declared>, String> {
    derivation(root).map(|(programs, _)| programs)
}

/// The tool of the build host's `package` builds as its one binary `name`,
/// where its `manifest` declares that a machine's test runs it.
fn tested(package: &str, name: &str, manifest: &Manifest) -> Option<Tested> {
    let facts = &manifest.program;
    let tool = matches!(facts.get("host"), Some(Fact::Text(host)) if host == "tool");
    let tested = matches!(facts.get("tested_on_machines"), Some(Fact::Truth(true)));
    (tool && tested).then(|| Tested {
        name: name.to_owned(),
        package: package.to_owned(),
        profile: "release".to_owned(),
    })
}

/// Every program the workspace builds, by name, and every tool a machine's
/// test runs, by name.
type Derivation = (BTreeMap<String, Declared>, BTreeMap<String, Tested>);

/// Every program the workspace at `root` builds, by name, and every tool a
/// machine's test runs, by name; or the first refusal.
fn derivation(root: &Path) -> Result<Derivation, String> {
    let workspace = read(&root.join("Cargo.toml"));
    let members = atomos_cargo::members::found(root, &workspace)
        .map_err(|why| format!("the members: {}", atomos_error::said(&why)))?;
    let mut programs = BTreeMap::new();
    let mut tools = BTreeMap::new();
    for member in &members {
        let directory = root.join(member);
        let manifest = read(&directory.join("Cargo.toml"));
        let package = manifest
            .name
            .clone()
            .ok_or_else(|| format!("{} names no package", member.display()))?;
        if directory.join("src/bin").exists() {
            return Err(format!(
                "{package} has src/bin, whose programs Cargo finds without a [[bin]]"
            ));
        }
        let mut binaries = manifest.binaries.clone();
        if binaries.is_empty() && directory.join("src/main.rs").is_file() {
            binaries.push(package.clone());
        }
        match binaries.as_slice() {
            [] if manifest.program.is_empty() => {}
            [] => return Err(format!("{package} declares a program and builds none")),
            [name] => {
                let member = member.to_string_lossy();
                if let Some(mut declared) = declared(&package, &member, name, &manifest)? {
                    declared.opens = opened(&directory, &declared)?;
                    programs.insert(name.clone(), declared);
                } else if let Some(tool) = tested(&package, name, &manifest) {
                    tools.insert(name.clone(), tool);
                }
            }
            _ => return Err(format!("{package} builds more programs than one")),
        }
    }
    let names: Vec<String> = programs.keys().cloned().collect();
    for declared in programs.values() {
        if let Some(need) = declared.needs.iter().find(|need| !names.contains(need)) {
            return Err(format!(
                "{} needs {need}, no program of atomos's",
                declared.name
            ));
        }
    }
    Ok((programs, tools))
}

/// The media types the desktop entry of `declared`, in the crate at
/// `directory`, opens: its `MimeType` key of the `[Desktop Entry]` group,
/// each type once, in its order (the Desktop Entry Specification); none
/// for a program with no entry. An entry declared and not there is said.
fn opened(directory: &Path, declared: &Declared) -> Result<Vec<String>, String> {
    let Some(identifier) = declared
        .identifier
        .as_ref()
        .filter(|_| declared.data.contains(&Datum::Entry))
    else {
        return Ok(Vec::new());
    };
    let path = directory.join(format!("data/{identifier}.desktop.in"));
    let entry = std::fs::read_to_string(&path).map_err(|error| {
        format!(
            "{} declares an entry, and {}: {}",
            declared.package,
            path.display(),
            atomos_error::said(&error)
        )
    })?;
    let mut group = "";
    let mut opens: Vec<String> = Vec::new();
    for line in entry.lines().map(str::trim) {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            group = name;
        } else if let Some(types) = line.strip_prefix("MimeType=")
            && group == "Desktop Entry"
        {
            for media_type in types
                .split(';')
                .map(str::trim)
                .filter(|kind| !kind.is_empty())
            {
                if !opens.iter().any(|known| known == media_type) {
                    opens.push(media_type.to_owned());
                }
            }
        }
    }
    Ok(opens)
}

/// The name of a program's constant: its name without `atomos-`, in
/// capitals, `-` as `_`.
fn constant(name: &str) -> String {
    name.strip_prefix("atomos-")
        .unwrap_or(name)
        .to_uppercase()
        .replace('-', "_")
}

/// The table's text, of `programs` and the `tools` a machine's test runs.
fn written(programs: &BTreeMap<String, Declared>, tools: &BTreeMap<String, Tested>) -> String {
    let mut text = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! The table, derived from every workspace member's\n\
         //! `[package.metadata.atomos]` and @generated by `tests/table.rs`,\n\
         //! written again by it under `ATOMOS_BLESS=1`: never edited by hand.\n\n\
         use crate::{Datum, Program, Role, Set, Tool};\n",
    );
    for declared in programs.values() {
        let role = match declared.role {
            Role::Service => "Service",
            Role::Helper => "Helper",
            Role::App => "App",
        };
        let identifier = declared.identifier.as_ref().map_or_else(
            || "None".to_owned(),
            |identifier| format!("Some({identifier:?})"),
        );
        let needs: Vec<String> = declared
            .needs
            .iter()
            .map(|need| format!("&{}", constant(need)))
            .collect();
        let data: Vec<String> = declared
            .data
            .iter()
            .map(|kind| format!("Datum::{kind:?}"))
            .collect();
        let packages: Vec<String> = declared
            .packages
            .iter()
            .map(|package| format!("{package:?}"))
            .collect();
        let opens: Vec<String> = declared
            .opens
            .iter()
            .map(|media_type| format!("{media_type:?}"))
            .collect();
        let _ = write!(
            text,
            "\n/// `{name}`, built by `{directory}`.\n\
             pub const {constant}: Program = Program {{\n    \
             name: {name:?},\n    package: {package:?},\n    role: Role::{role},\n    \
             path: {path:?},\n    identifier: {identifier},\n    \
             data: &[{data}],\n    \
             desktop: {desktop},
    set: {set},
    needs: &[{needs}],
    packages: &[{packages}],
    \
             opens: &[{opens}],
    carried: {carried},
    \
             tested_on_machines: {tested_on_machines},
    profile: {profile:?},
}};
",
            name = declared.name,
            package = declared.package,
            directory = declared.directory,
            constant = constant(&declared.name),
            path = declared.role.path(&declared.name),
            desktop = declared.desktop,
            set = declared
                .set
                .map_or_else(|| "None".to_owned(), |set| format!("Some(Set::{set:?})")),
            needs = needs.join(", "),
            packages = packages.join(", "),
            opens = opens.join(", "),
            data = data.join(", "),
            carried = declared.carried,
            tested_on_machines = declared.tested_on_machines,
            profile = declared.profile,
        );
    }
    text.push_str(
        "\n/// Every program of atomos's an image may carry, by name.\n\
         pub const PROGRAMS: &[Program] = &[\n",
    );
    for declared in programs.values() {
        let _ = writeln!(text, "    {},", constant(&declared.name));
    }
    text.push_str("];\n");
    text.push_str(
        "\n/// The build host's tools a machine's test runs, by name: no image's\n\
         /// program.\n\
         pub const TESTED_TOOLS: &[Tool] = &[\n",
    );
    for tool in tools.values() {
        let _ = writeln!(
            text,
            "    Tool {{ name: {:?}, package: {:?}, profile: {:?} }},",
            tool.name, tool.package, tool.profile
        );
    }
    text.push_str("];\n");
    text
}

/// The set each program is in, by the roots that reach it, computed here
/// from the declarations: `desktop` for the Desktop root's closure -- the
/// services it takes (`desktop`) and its apps, with what each needs --
/// but what every image's base carries -- the library's [`every_image`],
/// which the power service's module tests hold equal to what the modules run on a
/// machine of no declaration --, `beside` for
/// every other program an image carries, which a release ships beside the
/// command line, `tested` for one no root reaches yet that a machine's test
/// runs, which the effect stage builds as it would ship, and `none` for
/// every other one no root reaches yet.
fn sets(programs: &BTreeMap<String, Declared>) -> BTreeMap<&str, &'static str> {
    let base: Vec<&str> = every_image().iter().map(|program| program.name).collect();
    let mut open: Vec<&str> = programs
        .values()
        .filter(|declared| declared.carried && (declared.desktop || declared.role == Role::App))
        .map(|declared| declared.name.as_str())
        .collect();
    let mut desktop = Vec::new();
    while let Some(name) = open.pop() {
        if !desktop.contains(&name) {
            desktop.push(name);
            open.extend(programs[name].needs.iter().map(String::as_str));
        }
    }
    programs
        .values()
        .map(|declared| {
            let name = declared.name.as_str();
            let set = match (
                desktop.contains(&name) && !base.contains(&name),
                declared.carried,
            ) {
                (true, _) => "desktop",
                (false, true) => "beside",
                (false, false) if declared.tested_on_machines => "tested",
                (false, false) => "none",
            };
            (name, set)
        })
        .collect()
}

/// The lines the release's shell steps read, of `programs` and of the
/// `tools` a machine's test runs: a tool's line has no directory on a
/// machine (`-`) and is in the set `tested`, which the effect stage builds.
fn lines(programs: &BTreeMap<String, Declared>, tools: &BTreeMap<String, Tested>) -> String {
    let mut text = String::from(
        "# atomos's programs, derived from every workspace member's\n\
         # [package.metadata.atomos] and @generated by\n\
         # crates/atomos-programs/tests/table.rs, written again by it under\n\
         # ATOMOS_BLESS=1: never edited by hand.\n\
         # <program>\t<package>\t<directory>\t<profile>\t<set: desktop, beside, tested, none>\n",
    );
    let sets = sets(programs);
    for declared in programs.values() {
        let _ = writeln!(
            text,
            "{}\t{}\t{}\t{}\t{}",
            declared.name,
            declared.package,
            declared.role.directory().trim_start_matches('/'),
            declared.profile,
            sets[declared.name.as_str()]
        );
    }
    for tool in tools.values() {
        let _ = writeln!(
            text,
            "{}\t{}\t-\t{}\ttested",
            tool.name, tool.package, tool.profile
        );
    }
    text
}

/// Requirement: one table of atomos's programs, derived from what each
/// crate declares and never typed by hand (the owner's "no static lists",
/// decision 0264 point 2). Technique: golden file. Oracle: the
/// derivation over the workspace's manifests as they are.
#[test]
fn the_table_is_what_the_workspace_s_manifests_declare() {
    let root = root();
    let (programs, tools) = derivation(&root).unwrap_or_else(|why| panic!("{why}"));
    atomos_testkit::golden::held(root.join(TABLE), written(&programs, &tools));
    atomos_testkit::golden::held(root.join(LINES), lines(&programs, &tools));
}

/// Requirement: the release's shell steps read the same sets the programs
/// do -- one derivation, two forms. Technique: equivalence of the two
/// computations, the declarations' here and the library's. Oracle: the
/// library's `desktop`, `beside` and the programs tested on machines,
/// against this file's own closure.
#[test]
fn the_sets_the_shell_reads_are_the_library_s() {
    let programs = derived(&root()).unwrap_or_else(|why| panic!("{why}"));
    let sets = sets(&programs);
    let named = |set: &str| -> Vec<&str> {
        sets.iter()
            .filter(|(_, held)| **held == set)
            .map(|(name, _)| *name)
            .collect()
    };
    let of_the_library = |programs: Vec<&atomos_programs::Program>| -> Vec<&str> {
        programs.into_iter().map(|program| program.name).collect()
    };
    assert_eq!(named("desktop"), of_the_library(desktop()));
    assert_eq!(named("beside"), of_the_library(beside()));
    assert_eq!(
        named("tested"),
        of_the_library(
            PROGRAMS
                .iter()
                .filter(|program| program.tested_on_machines)
                .collect()
        )
    );
}

/// Requirement: every binary target is in the table but the host's own,
/// each once (decision 0264: the program set derived). Technique:
/// equivalence -- the table against the derivation, name by name and fact
/// by fact. Oracle: the manifests.
#[test]
fn every_program_of_the_table_is_one_a_manifest_declares_as_it_declares_it() {
    let programs = derived(&root()).unwrap_or_else(|why| panic!("{why}"));
    let named: Vec<&str> = PROGRAMS.iter().map(|program| program.name).collect();
    assert_eq!(
        named,
        programs.keys().map(String::as_str).collect::<Vec<_>>()
    );
    for program in PROGRAMS {
        let declared = &programs[program.name];
        assert_eq!(program.package, declared.package);
        assert_eq!(program.role, declared.role);
        assert_eq!(program.identifier, declared.identifier.as_deref());
        assert_eq!(
            program
                .needs
                .iter()
                .map(|need| need.name)
                .collect::<Vec<_>>(),
            declared.needs
        );
        assert_eq!(program.packages, declared.packages.as_slice());
        assert_eq!(program.set, declared.set);
        assert_eq!(program.opens, declared.opens.as_slice());
    }
}

/// Requirement: a program lives where its role puts it (the coordinator's
/// ruling of 2026-12-22; decision 0247 for a helper). Technique: an
/// invariant over every row. Oracle: the rule, as `Role`'s documentation
/// states it -- written here as the three directories, not the code under
/// test.
#[test]
fn every_program_lives_in_its_role_s_directory_under_its_name() {
    for program in PROGRAMS {
        let directory = match program.role {
            Role::Service => "/usr/lib/atomos",
            Role::Helper => "/usr/libexec/atomos",
            Role::App => "/usr/bin",
        };
        assert_eq!(program.path, format!("{directory}/{}", program.name));
        assert_eq!(program.path, program.role.path(program.name));
    }
}

/// Requirement: the facts of every row hold together -- an app has its
/// identifier and its entry; data named by an identifier has one; a
/// service the Desktop root takes, and whatever a carried program needs, is
/// carried; a
/// carried helper is started by a carried program. Technique: invariants
/// over every row. Oracle: the Desktop Entry Specification (an entry is
/// named by the identifier) and the definitions of the roles.
#[test]
fn the_facts_of_every_program_hold_together() {
    for program in PROGRAMS {
        if program.role == Role::App {
            assert!(
                program.identifier.is_some() && program.carries(Datum::Entry),
                "{program:?}"
            );
        }
        let named = program.data.iter().any(|kind| kind.named_by_identifier());
        assert!(!named || program.identifier.is_some(), "{program:?}");
        if program.desktop {
            assert!(program.carried, "{program:?}");
        }
        if program.carried {
            assert!(program.needs.iter().all(|need| need.carried), "{program:?}");
        }
        assert!(
            !(program.carried && program.tested_on_machines),
            "{program:?}"
        );
        if program.carried && program.role == Role::Helper {
            assert!(
                PROGRAMS.iter().any(|other| other.carried
                    && other.needs.iter().any(|need| need.name == program.name)),
                "{program:?}"
            );
        }
    }
}

/// One breaker per refusal of a crate's declaration: what its
/// `[package.metadata.atomos]` holds, whether it builds a binary, and a
/// part of what the refusal says.
const REFUSALS: [(&str, bool, &str); 21] = [
    ("", true, "declares neither `role` nor `host`"),
    (
        "role = \"daemon\"\n",
        true,
        "the role `daemon`, of none known",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\nsurname = \"x\"\n",
        true,
        "`surname`, no fact of a program",
    ),
    (
        "host = \"server\"\n",
        true,
        "`host`, which is `command-line` or `tool`",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\nneeds = \"atomos-b\"\n",
        true,
        "`needs`, which is strings",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\nneeds = [\"atomos-b\"]\n",
        true,
        "needs atomos-b, no program",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\npackages = \"libgtk-4-1\"\n",
        true,
        "`packages`, which is strings",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ndata = \"entry\"\n",
        true,
        "`data`, which is strings",
    ),
    (
        "role = \"service\"\nserves = \"Beta\"\n",
        true,
        "`serves`, which is strings",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\nwaits = [\"atomos-b\"]\n",
        true,
        "`waits`, which is a table of programs' rows",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ndata = [\"menu\"]\n",
        true,
        "the data `menu`, of no kind known",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ndata = [\"icons\", \"entry\"]\n",
        true,
        "`data` out of its order or twice",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ndesktop = \"yes\"\n",
        true,
        "`desktop`, which is true or false",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\nidentifier = true\n",
        true,
        "`identifier`, which is a string",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ntested_on_machines = \"yes\"\n",
        true,
        "`tested_on_machines`, which is true or false",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ntested_on_machines = true\n",
        true,
        "declares `tested_on_machines` and is carried",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\nlicence = [\"GPL-3.0-or-later\"]\n",
        true,
        "`licence`, which is a string",
    ),
    (
        "host = \"tool\"\nlicence = \"GPL-3.0-or-later\"\nprofile = \"release\"\n",
        true,
        "`host`, which is `command-line` or `tool` and alone",
    ),
    (
        "host = \"command-line\"\ntested_on_machines = true\n",
        true,
        "`host`, which is `command-line` or `tool` and alone",
    ),
    (
        "host = \"tool\"\ntested_on_machines = \"yes\"\n",
        true,
        "`tested_on_machines`, which is true or false",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\n",
        false,
        "declares a program and builds none",
    ),
];

/// Requirement: what a crate declares is refused where it cannot be a
/// program's facts (the reading never passes over a fact). Technique: one
/// breaker per refusal, on a workspace of one member. Oracle: the
/// derivation's contract, as this file's documentation states it.
#[test]
fn a_declaration_that_cannot_be_a_program_s_is_refused_naming_its_package() {
    for (declared, binary, refused) in REFUSALS {
        let workspace = tempfile_workspace(declared, binary);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    for host in ["tool", "command-line"] {
        let build_host = tempfile_workspace(&format!("host = \"{host}\"\n"), true);
        assert_eq!(derived(build_host.path()), Ok(BTreeMap::new()), "{host}");
    }
    // The members are found as Cargo finds them: a glob that finds a
    // directory without a manifest is refused as Cargo refuses it.
    let globbed = tempfile_workspace("host = \"tool\"\n", true);
    std::fs::write(
        globbed.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(derived(globbed.path()), Ok(BTreeMap::new()));
    std::fs::create_dir(globbed.path().join("crates/empty"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        derived(globbed.path()),
        Err(
            "the members: crates/empty is a member, by \"crates/*\", and holds no Cargo.toml"
                .to_owned()
        )
    );
}

/// Requirement: the licence a program is conveyed under, where it is not
/// its crate's own, is declared beside `host` or among a role's facts, and
/// the table, which no reader of it needs yet, does not carry it
/// (CONTRIBUTING §11). Technique: one example of each. Oracle: the
/// declaration, and the table written without it.
#[test]
fn a_program_s_licence_is_declared_beside_its_other_facts_and_not_carried() {
    let conveyed = tempfile_workspace(
        "host = \"command-line\"\nlicence = \"GPL-3.0-or-later\"\n",
        true,
    );
    assert_eq!(derived(conveyed.path()), Ok(BTreeMap::new()));
    let app = tempfile_workspace(
        "licence = \"GPL-3.0-or-later\"\nrole = \"app\"\nset = \"utilities\"\n",
        true,
    );
    let table = derived(app.path()).expect("an app conveyed under the GPL");
    assert!(table.contains_key("atomos-a"));
    assert!(!written(&table, &BTreeMap::new()).contains("licence"));
}

/// Requirement: an application outside the session declares the set of
/// applications it is one of, a known one, and nothing else declares one
/// (roadmap M22.298: the Utilities a named group in the apps' facts).
/// Technique: one breaker per refusal. Oracle: `Set::ALL`.
#[test]
fn a_set_is_an_application_s_and_one_known() {
    for (declared, refused) in [
        (
            "role = \"app\"\n",
            "builds an application, which declares its `set`: utilities",
        ),
        (
            "role = \"app\"\nset = \"games\"\n",
            "the set `games`, of none known",
        ),
        (
            "role = \"helper\"\nset = \"utilities\"\n",
            "declares a `set`, which only an application outside the session has",
        ),
        (
            "role = \"app\"\ndesktop = true\nset = \"utilities\"\n",
            "declares a `set`, which only an application outside the session has",
        ),
    ] {
        let workspace = tempfile_workspace(declared, true);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    let utilities = tempfile_workspace("role = \"app\"\nset = \"utilities\"\n", true);
    let programs = derived(utilities.path()).expect("an application of the Utilities");
    assert_eq!(
        programs
            .values()
            .map(|declared| declared.set)
            .collect::<Vec<_>>(),
        [Some(Set::Utilities)]
    );
}

/// Requirement: a tool of the build host's that a machine's test runs is
/// built for it as a program tested on machines is, and never enters an
/// image's set because of it (the coordinator's ruling of 2026-12-27 on
/// the hardware harness). Technique: equivalence classes of a tool's
/// declaration -- tested on machines, not, said false -- and an invariant
/// over every tool listed. Oracle: the release's shell steps' set
/// `tested`, and the library's sets of an image, which hold programs alone.
#[test]
fn a_tool_a_machine_s_test_runs_is_built_for_it_and_in_no_image_s_set() {
    let declaring = tempfile_workspace("host = \"tool\"\ntested_on_machines = true\n", true);
    let (programs, tools) = derivation(declaring.path()).expect("a tool tested on machines");
    assert_eq!(programs, BTreeMap::new());
    assert_eq!(
        tools.values().cloned().collect::<Vec<_>>(),
        [Tested {
            name: "atomos-a".to_owned(),
            package: "atomos-a".to_owned(),
            profile: "release".to_owned(),
        }]
    );
    assert!(
        lines(&programs, &tools).ends_with("\natomos-a\tatomos-a\t-\trelease\ttested\n"),
        "{}",
        lines(&programs, &tools)
    );
    for declared in [
        "host = \"tool\"\n",
        "host = \"tool\"\ntested_on_machines = false\n",
    ] {
        let untested = tempfile_workspace(declared, true);
        assert_eq!(
            derivation(untested.path()),
            Ok((BTreeMap::new(), BTreeMap::new())),
            "{declared}"
        );
    }
    let every_set: Vec<&str> = every_image()
        .into_iter()
        .chain(desktop())
        .chain(beside())
        .chain(closure(PROGRAMS))
        .map(|program| program.name)
        .collect();
    assert!(
        TESTED_TOOLS
            .iter()
            .any(|tool| tool.name == "atomos-hardware-harness"),
        "{TESTED_TOOLS:?}"
    );
    for tool in TESTED_TOOLS {
        assert_eq!(tested_tool(tool.name), Some(tool));
        assert_eq!(
            program(tool.name),
            None,
            "{tool:?} is a program of atomos's"
        );
        assert!(
            !every_set.contains(&tool.name),
            "{tool:?} is in an image's set"
        );
    }
}

/// A workspace of one member, `atomos-a`, declaring `declared` in
/// `[package.metadata.atomos]`, and building `src/main.rs` where `binary`
/// says so.
fn tempfile_workspace(declared: &str, binary: bool) -> Scratch {
    let scratch = Scratch::new();
    let member = scratch.path().join("crates/atomos-a");
    std::fs::create_dir_all(member.join("src"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(
        scratch.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/atomos-a\"]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(
        member.join("Cargo.toml"),
        format!("[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n{declared}\n"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if binary {
        std::fs::write(member.join("src/main.rs"), "fn main() {}\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    scratch
}

/// A directory of a test's own, taken away when it ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let at = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "programs-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self(at)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Requirement: a program is found by its name, and only a program of the
/// table is. Technique: equivalence classes. Oracle: the table.
#[test]
fn a_program_is_found_by_its_name() {
    for listed in PROGRAMS {
        assert_eq!(program(listed.name), Some(listed));
    }
    assert_eq!(program("atomos"), None, "the command line is the host's");
    assert_eq!(program("atomos-xtask"), None, "a tool is the host's");
    assert_eq!(
        tested_tool("atomos-xtask"),
        None,
        "no machine's test runs it"
    );
}

/// Requirement: a program carries the data its crate declares, each kind
/// from the place the release gathers it from (`atomos-manual-build`'s
/// desktop). Technique: an invariant over every row. Oracle: the crate's
/// own files.
#[test]
fn every_kind_of_data_a_program_declares_is_in_its_crate() {
    // Each program's crate's directory, as the table is derived from the
    // workspace: flat, or under its place after the repository's move
    // (roadmap M3.82).
    let root = root();
    let declared = derived(&root).unwrap_or_else(|why| panic!("{why}"));
    for program in PROGRAMS {
        let crate_directory = root.join(
            &declared
                .get(program.name)
                .unwrap_or_else(|| panic!("{} is a program the workspace declares", program.name))
                .directory,
        );
        let data = crate_directory.join("data");
        let identifier = program.identifier.unwrap_or_default();
        for kind in program.data {
            let source = match kind {
                Datum::Entry => data.join(format!("{identifier}.desktop.in")),
                Datum::Icons => data.join("icons/hicolor"),
                Datum::Schema => data.join(format!("{identifier}.gschema.xml")),
                Datum::Catalogue => crate_directory.join("po/LINGUAS"),
                Datum::Activation => data.join(format!("{identifier}.service")),
            };
            assert!(
                source.exists(),
                "{} declares {}, which is not there",
                program.name,
                source.display()
            );
        }
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: an image's program set is the closure of its roots
    /// along the need edges (decision 0264 point 2). Technique: property
    /// test over any subset of the table as roots. Oracle: the definition
    /// of a closure -- it holds its roots, everything a member needs, and
    /// is its own closure.
    #[test]
    fn the_closure_of_any_roots_holds_them_and_whatever_its_members_need(
        chosen in proptest::collection::vec(proptest::bool::ANY, PROGRAMS.len()),
    ) {
        let roots: Vec<&atomos_programs::Program> = PROGRAMS
            .iter()
            .zip(&chosen)
            .filter_map(|(program, chosen)| chosen.then_some(program))
            .collect();
        let reached = closure(roots.iter().copied());
        for root in &roots {
            proptest::prop_assert!(reached.contains(root));
        }
        for member in &reached {
            for need in member.needs {
                proptest::prop_assert!(reached.contains(need));
            }
        }
        proptest::prop_assert_eq!(closure(reached.iter().copied()), reached);
    }
}
