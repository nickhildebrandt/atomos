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
//! binary that declares neither, a fact of no known key or form, a need on
//! no program, and an installed program that does not link
//! `atomos-version` (decision 0068: every program names its commit) are
//! refused, each said with its package.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_cargo::manifest::{self, Fact, Manifest};
use atomos_programs::{COMMAND_LINES, Datum, PROGRAMS, Role, beside, closure, desktop, program};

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
    role: Role,
    identifier: Option<String>,
    data: Vec<Datum>,
    desktop: bool,
    needs: Vec<String>,
    carried: bool,
    tested_on_machines: bool,
    profile: String,
    size_budget: Option<u64>,
}

/// What a package declares of its one binary.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declaration {
    /// A program of atomos's an image may carry.
    Program(Declared),
    /// The command line a release installs, `host = "command-line"`, with
    /// its size budget in bytes.
    CommandLine(u64),
    /// A tool of the build host's, `host = "tool"`, never installed.
    Tool,
}

/// Every program the workspace builds that a release may ship.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Derived {
    /// The programs an image may carry, by name.
    programs: BTreeMap<String, Declared>,
    /// The command lines a release installs, by name: each its package and
    /// its size budget in bytes.
    command_lines: BTreeMap<String, (String, u64)>,
}

/// The facts a program's crate may declare.
const FACTS: [&str; 10] = [
    "role",
    "host",
    "identifier",
    "desktop",
    "needs",
    "data",
    "carried",
    "tested_on_machines",
    "profile",
    "size_budget",
];

/// A size budget as a manifest writes it, in bytes: a whole number of
/// kibibytes or mebibytes, more than none -- `704 KiB`, `22 MiB` (the
/// binary prefixes of IEC 80000-13); or why `text` is none.
fn budget(package: &str, text: &str) -> Result<u64, String> {
    let refused = || {
        format!(
            "{package} declares the size budget `{text}`, which is no whole number of KiB or \
             MiB above none"
        )
    };
    let (number, unit) = text.split_once(' ').ok_or_else(refused)?;
    let unit: u64 = match unit {
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        _ => return Err(refused()),
    };
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused());
    }
    number
        .parse::<u64>()
        .ok()
        .filter(|count| *count > 0)
        .and_then(|count| count.checked_mul(unit))
        .ok_or_else(refused)
}

/// Whether `package`'s identifier `identifier` is a name within atomos's
/// namespace, which the table builds it from (decision 0319); if not, why.
fn within_the_namespace(package: &str, identifier: &str) -> Result<(), String> {
    if atomos_namespace::is_within(identifier, atomos_namespace::REVERSE_DOMAIN) {
        return Ok(());
    }
    Err(format!(
        "{package} declares the identifier {identifier}, not a name within {} (decision 0319)",
        atomos_namespace::REVERSE_DOMAIN
    ))
}

/// What `package` declares of its one binary `name`; or why its
/// declaration is refused.
fn declared(package: &str, name: &str, manifest: &Manifest) -> Result<Declaration, String> {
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
    let linked = manifest
        .linked
        .iter()
        .any(|linked| linked == "atomos-version");
    let size_budget = text("size_budget")?
        .map(|text| budget(package, &text))
        .transpose()?;
    // A host's program declares `host` alone, and the command line a
    // release installs its size budget beside it.
    let alone = facts.len() - usize::from(size_budget.is_some()) == 1;
    match (text("host")?.as_deref(), text("role")?) {
        (Some("tool"), None) if facts.len() == 1 => return Ok(Declaration::Tool),
        (Some("command-line"), None) if alone && linked => {
            return size_budget.map(Declaration::CommandLine).ok_or_else(|| {
                format!(
                    "{package} builds {name}, which a release installs, and declares no \
                     `size_budget` (roadmap M0.298)"
                )
            });
        }
        (Some("command-line"), None) if alone => {
            return Err(format!(
                "{package} builds {name}, installed, which does not link atomos-version \
                 (decision 0068)"
            ));
        }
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
        (None, Some(_)) if !linked => {
            return Err(format!(
                "{package} builds {name}, which an image may carry, and does not link \
                 atomos-version (decision 0068)"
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
    let data = kinds(package, &texts("data")?)?;
    let identifier = text("identifier")?;
    if let Some(identifier) = &identifier {
        within_the_namespace(package, identifier)?;
    }
    held_together(Declared {
        name: name.to_owned(),
        package: package.to_owned(),
        role,
        identifier,
        data,
        desktop: truth("desktop", false)?,
        needs,
        carried: truth("carried", true)?,
        tested_on_machines: truth("tested_on_machines", false)?,
        profile: text("profile")?.unwrap_or_else(|| "release".to_owned()),
        size_budget,
    })
    .map(Declaration::Program)
}

/// The kinds of data `named` names, as `package` declares them; or why
/// they are none: a word of no kind, or the kinds out of [`Datum::ALL`]'s
/// order or named twice.
fn kinds(package: &str, named: &[String]) -> Result<Vec<Datum>, String> {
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
    Ok(data)
}

/// `declared`, where its facts hold together; or why they do not: a
/// program an image carries is built for every machine's test already, so
/// declaring it tested on machines is refused; and a program an image
/// carries has a size budget, one no release ships none (roadmap M0.298).
fn held_together(declared: Declared) -> Result<Declared, String> {
    if declared.carried && declared.tested_on_machines {
        return Err(format!(
            "{} declares `tested_on_machines` and is carried: a program an image carries is \
             built for every machine's test already",
            declared.package
        ));
    }
    match (declared.carried, declared.size_budget) {
        (true, None) => Err(format!(
            "{} builds {}, which an image carries, and declares no `size_budget` (roadmap \
             M0.298)",
            declared.package, declared.name
        )),
        (false, Some(_)) => Err(format!(
            "{} declares `size_budget` and no image carries {}: only what a release ships has \
             a budget",
            declared.package, declared.name
        )),
        _ => Ok(declared),
    }
}

/// Every program the workspace at `root` builds that a release may ship,
/// by name, or the first refusal.
fn derived(root: &Path) -> Result<Derived, String> {
    let workspace = read(&root.join("Cargo.toml"));
    let mut programs = BTreeMap::new();
    let mut command_lines = BTreeMap::new();
    for member in &workspace.members {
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
            [name] => match declared(&package, name, &manifest)? {
                Declaration::Program(declared) => {
                    programs.insert(name.clone(), declared);
                }
                Declaration::CommandLine(size_budget) => {
                    command_lines.insert(name.clone(), (package.clone(), size_budget));
                }
                Declaration::Tool => {}
            },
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
    Ok(Derived {
        programs,
        command_lines,
    })
}

/// The name of a program's constant: its name without `atomos-`, in
/// capitals, `-` as `_`.
fn constant(name: &str) -> String {
    name.strip_prefix("atomos-")
        .unwrap_or(name)
        .to_uppercase()
        .replace('-', "_")
}

/// The table's text, of `programs`.
fn written(derived: &Derived) -> String {
    let programs = &derived.programs;
    let mut text = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! The table, derived from every workspace member's\n\
         //! `[package.metadata.atomos]` and @generated by `tests/table.rs`,\n\
         //! written again by it under `ATOMOS_BLESS=1`: never edited by hand.\n\n\
         use crate::{CommandLine, Datum, Program, Role};\n",
    );
    for declared in programs.values() {
        let role = match declared.role {
            Role::Service => "Service",
            Role::Helper => "Helper",
            Role::App => "App",
        };
        // Built from the namespace, as every name of atomos's own is
        // (decision 0319): its parts after the reverse domain.
        let identifier = declared.identifier.as_ref().map_or_else(
            || "None".to_owned(),
            |identifier| {
                let parts: Vec<String> = identifier
                    .split('.')
                    .skip(atomos_namespace::REVERSE_DOMAIN.split('.').count())
                    .map(|part| format!("{part:?}"))
                    .collect();
                format!("Some(atomos_namespace::name!({}))", parts.join(", "))
            },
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
        let _ = write!(
            text,
            "\n/// `{name}`, built by `crates/{package}`.\n\
             pub const {constant}: Program = Program {{\n    \
             name: {name:?},\n    package: {package:?},\n    role: Role::{role},\n    \
             path: {path:?},\n    identifier: {identifier},\n    \
             data: &[{data}],\n    \
             desktop: {desktop},\n    needs: &[{needs}],\n    carried: {carried},\n    \
             tested_on_machines: {tested_on_machines},\n    profile: {profile:?},\n    \
             size_budget: {size_budget},\n}};\n",
            name = declared.name,
            package = declared.package,
            constant = constant(&declared.name),
            path = declared.role.path(&declared.name),
            desktop = declared.desktop,
            needs = needs.join(", "),
            data = data.join(", "),
            carried = declared.carried,
            tested_on_machines = declared.tested_on_machines,
            profile = declared.profile,
            size_budget = declared.size_budget.map_or_else(
                || "None".to_owned(),
                |bytes| format!("Some({} * 1024)", bytes >> 10)
            ),
        );
    }
    text.push_str(
        "\n/// Every program of atomos's an image may carry, by name.\n\
         pub const PROGRAMS: &[Program] = &[\n",
    );
    for declared in programs.values() {
        let _ = writeln!(text, "    {},", constant(&declared.name));
    }
    text.push_str(
        "];\n\n/// Every command line a release installs, by name.\n\
         pub const COMMAND_LINES: &[CommandLine] = &[\n",
    );
    for (name, (package, size_budget)) in &derived.command_lines {
        let _ = writeln!(
            text,
            "    CommandLine {{\n        name: {name:?},\n        package: {package:?},\n        \
             size_budget: {} * 1024,\n    }},",
            size_budget >> 10
        );
    }
    text.push_str("];\n");
    text
}

/// The set each program is in, by the roots that reach it, computed here
/// from the declarations: `desktop` for the Desktop root's closure -- the
/// services it takes (`desktop`) and its apps, with what each needs --,
/// `beside` for
/// every other program an image carries, which a release ships beside the
/// command line, `tested` for one no root reaches yet that a machine's test
/// runs, which the effect stage builds as it would ship, and `none` for
/// every other one no root reaches yet.
fn sets(programs: &BTreeMap<String, Declared>) -> BTreeMap<&str, &'static str> {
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
            let set = match (desktop.contains(&name), declared.carried) {
                (true, _) => "desktop",
                (false, true) => "beside",
                (false, false) if declared.tested_on_machines => "tested",
                (false, false) => "none",
            };
            (name, set)
        })
        .collect()
}

/// The lines the release's shell steps read, of `programs`.
fn lines(programs: &BTreeMap<String, Declared>) -> String {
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
    text
}

/// Requirement: one table of atomos's programs, derived from what each
/// crate declares and never typed by hand (the owner's "no static lists",
/// decision 0264 point 2). Technique: golden file. Oracle: the
/// derivation over the workspace's manifests as they are.
#[test]
fn the_table_is_what_the_workspace_s_manifests_declare() {
    let root = root();
    let derived = derived(&root).unwrap_or_else(|why| panic!("{why}"));
    atomos_testkit::golden::held(root.join(TABLE), written(&derived));
    atomos_testkit::golden::held(root.join(LINES), lines(&derived.programs));
}

/// Requirement: the release's shell steps read the same sets the programs
/// do -- one derivation, two forms. Technique: equivalence of the two
/// computations, the declarations' here and the library's. Oracle: the
/// library's `desktop`, `beside` and the programs tested on machines,
/// against this file's own closure.
#[test]
fn the_sets_the_shell_reads_are_the_library_s() {
    let programs = derived(&root())
        .unwrap_or_else(|why| panic!("{why}"))
        .programs;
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
    let derived = derived(&root()).unwrap_or_else(|why| panic!("{why}"));
    let programs = &derived.programs;
    let named: Vec<&str> = PROGRAMS.iter().map(|program| program.name).collect();
    assert_eq!(
        named,
        programs.keys().map(String::as_str).collect::<Vec<_>>()
    );
    for program in PROGRAMS {
        let declared = &programs[program.name];
        assert_eq!(program.package, declared.package);
        assert_eq!(program.role, declared.role);
        assert_eq!(
            program
                .identifier
                .map(atomos_namespace::ReverseDomainName::word),
            declared.identifier.as_deref()
        );
        assert_eq!(
            program
                .needs
                .iter()
                .map(|need| need.name)
                .collect::<Vec<_>>(),
            declared.needs
        );
        assert_eq!(program.size_budget, declared.size_budget);
    }
    let command_lines: Vec<(&str, &str, u64)> = COMMAND_LINES
        .iter()
        .map(|command| (command.name, command.package, command.size_budget))
        .collect();
    let declared: Vec<(&str, &str, u64)> = derived
        .command_lines
        .iter()
        .map(|(name, (package, size_budget))| (name.as_str(), package.as_str(), *size_budget))
        .collect();
    assert_eq!(command_lines, declared);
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

/// Requirement: what a crate declares is refused where it cannot be a
/// program's facts (the reading never passes over a fact). Technique: one
/// breaker per refusal, on a workspace of one member. Oracle: the
/// derivation's contract, as this file's documentation states it.
#[test]
fn a_declaration_that_cannot_be_a_program_s_is_refused_naming_its_package() {
    let version = "[dependencies]\natomos-version = { workspace = true }\n";
    for (declared, binary, refused) in [
        ("", true, "declares neither `role` nor `host`"),
        (
            "role = \"daemon\"\n",
            true,
            "the role `daemon`, of none known",
        ),
        (
            "role = \"app\"\nsurname = \"x\"\n",
            true,
            "`surname`, no fact of a program",
        ),
        (
            "host = \"server\"\n",
            true,
            "`host`, which is `command-line` or `tool`",
        ),
        (
            "role = \"app\"\nneeds = \"atomos-b\"\n",
            true,
            "`needs`, which is strings",
        ),
        (
            "role = \"app\"\nneeds = [\"atomos-b\"]\nsize_budget = \"1 MiB\"\n",
            true,
            "needs atomos-b, no program",
        ),
        (
            "role = \"app\"\ndata = \"entry\"\n",
            true,
            "`data`, which is strings",
        ),
        (
            "role = \"app\"\ndata = [\"menu\"]\n",
            true,
            "the data `menu`, of no kind known",
        ),
        (
            "role = \"app\"\ndata = [\"icons\", \"entry\"]\n",
            true,
            "`data` out of its order or twice",
        ),
        (
            "role = \"app\"\ndesktop = \"yes\"\n",
            true,
            "`desktop`, which is true or false",
        ),
        (
            "role = \"app\"\nidentifier = true\n",
            true,
            "`identifier`, which is a string",
        ),
        (
            "role = \"app\"\ntested_on_machines = \"yes\"\n",
            true,
            "`tested_on_machines`, which is true or false",
        ),
        (
            "role = \"app\"\ntested_on_machines = true\n",
            true,
            "declares `tested_on_machines` and is carried",
        ),
        (
            "role = \"app\"\nidentifier = \"org.gnome.Calculator\"\n",
            true,
            "declares the identifier org.gnome.Calculator, not a name within de.ts13.atomos \
             (decision 0319)",
        ),
        (
            "role = \"app\"\n",
            false,
            "declares a program and builds none",
        ),
    ] {
        let workspace = tempfile_workspace(declared, version, binary);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    let unversioned = tempfile_workspace("role = \"helper\"\n", "", true);
    let why = derived(unversioned.path()).expect_err("unversioned");
    assert!(
        why.contains("does not link atomos-version (decision 0068)"),
        "{why}"
    );
    let command = tempfile_workspace("host = \"command-line\"\n", "", true);
    let why = derived(command.path()).expect_err("unversioned command line");
    assert!(
        why.contains("does not link atomos-version (decision 0068)"),
        "{why}"
    );
    let tool = tempfile_workspace("host = \"tool\"\n", "", true);
    assert_eq!(derived(tool.path()), Ok(Derived::default()));
}

/// Verifies: REQ-CI-6095. Technique: decision table over what a binary is
/// -- carried, not carried, the command line a release installs, a tool --
/// and whether it declares a budget. Oracle: the derivation's contract, as
/// this file's documentation states it: what a release ships declares its
/// size budget, and nothing else does (roadmap M0.298).
#[test]
fn a_size_budget_is_declared_by_what_a_release_ships_and_only_by_it() {
    let version = "[dependencies]\natomos-version = { workspace = true }\n";
    for (declared, refused) in [
        (
            "role = \"app\"\n",
            "builds atomos-a, which an image carries, and declares no `size_budget`",
        ),
        (
            "role = \"app\"\ncarried = false\nsize_budget = \"1 MiB\"\n",
            "declares `size_budget` and no image carries atomos-a",
        ),
        (
            "host = \"command-line\"\n",
            "builds atomos-a, which a release installs, and declares no `size_budget`",
        ),
        (
            "host = \"tool\"\nsize_budget = \"1 MiB\"\n",
            "`host`, which is `command-line` or `tool`",
        ),
        (
            "role = \"app\"\nsize_budget = \"1 MB\"\n",
            "declares the size budget `1 MB`, which is no whole number of KiB or MiB above none",
        ),
    ] {
        let workspace = tempfile_workspace(declared, version, true);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    let carried = tempfile_workspace("role = \"app\"\nsize_budget = \"704 KiB\"\n", version, true);
    assert_eq!(
        derived(carried.path()).map(|derived| derived.programs["atomos-a"].size_budget),
        Ok(Some(704 << 10))
    );
    let installed = tempfile_workspace(
        "host = \"command-line\"\nsize_budget = \"3 MiB\"\n",
        version,
        true,
    );
    assert_eq!(
        derived(installed.path()).map(|derived| derived.command_lines),
        Ok(BTreeMap::from([(
            "atomos-a".to_owned(),
            ("atomos-a".to_owned(), 3 << 20)
        )]))
    );
}

/// Verifies: REQ-CI-6095. Technique: equivalence partitioning and boundary
/// values -- each unit, none, the largest a byte count holds and one past
/// it, a unit unknown, a number not whole. Oracle: IEC 80000-13's binary
/// prefixes: a size budget is a whole number of kibibytes or mebibytes,
/// more than none (roadmap M0.298).
#[test]
fn a_size_budget_is_a_whole_number_of_kibibytes_or_mebibytes() {
    assert_eq!(budget("atomos-a", "704 KiB"), Ok(704 << 10));
    assert_eq!(budget("atomos-a", "22 MiB"), Ok(22 << 20));
    assert_eq!(budget("atomos-a", "1 KiB"), Ok(1024));
    let largest = u64::MAX >> 20;
    assert_eq!(
        budget("atomos-a", &format!("{largest} MiB")),
        Ok(largest << 20)
    );
    for refused in [
        "0 KiB",
        "704",
        "704 kB",
        "704 KB",
        "704  KiB",
        "-1 KiB",
        "+1 KiB",
        "1.5 MiB",
        " KiB",
        &format!("{} MiB", largest + 1),
        "99999999999999999999 KiB",
    ] {
        let why = budget("atomos-a", refused).expect_err(refused);
        assert!(
            why.contains("declares the size budget")
                && why.contains("which is no whole number of KiB or MiB above none"),
            "{why}"
        );
    }
}

/// A workspace of one member, `atomos-a`, declaring `declared` in
/// `[package.metadata.atomos]` with `dependencies` after it, and building
/// `src/main.rs` where `binary` says so.
fn tempfile_workspace(declared: &str, dependencies: &str, binary: bool) -> Scratch {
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
        format!(
            "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n{declared}\n\
             {dependencies}"
        ),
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
}

/// Requirement: a program carries the data its crate declares, each kind
/// from the place the release gathers it from (`atomos-manual-build`'s
/// desktop). Technique: an invariant over every row. Oracle: the crate's
/// own files.
#[test]
fn every_kind_of_data_a_program_declares_is_in_its_crate() {
    let crates = root().join("crates");
    for program in PROGRAMS {
        let data = crates.join(program.package).join("data");
        let identifier = program
            .identifier
            .map_or("", |identifier| identifier.word());
        for kind in program.data {
            let source = match kind {
                Datum::Entry => data.join(format!("{identifier}.desktop.in")),
                Datum::Icons => data.join("icons/hicolor"),
                Datum::Schema => data.join(format!("{identifier}.gschema.xml")),
                Datum::Catalogue => crates.join(program.package).join("po/LINGUAS"),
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
