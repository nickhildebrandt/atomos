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
//! `role`, a program of atomos's an image may carry, with its facts. Every
//! program a release ships -- the command line, and every program an image
//! carries -- declares `libraries` too, the shared objects the release's
//! build of it needs, and no other program does: nothing would hold them
//! to a build. A binary that declares neither, a fact of no known key or
//! form, a need on no program, a shipped program without its `libraries`
//! and another with them are refused, each said with its package. Whether
//! a program answers `--version` by `atomos-version` (decision 0068) has
//! one judge, the repository's rule C-MANIFEST-1, which reads a desktop
//! program's start to the kit's application as well; the table does not
//! ask it again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_cargo::manifest::{self, Fact, Manifest};
use atomos_programs::{
    Datum, LINKAGE, PROGRAMS, Role, Set, beside, closure, desktop, every_image, linkage, program,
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
    /// The shared objects the release's build needs, where a release ships
    /// it; none where it does not.
    libraries: Vec<String>,
    /// What it is, as its desktop entry says, where a project names it
    /// ([`nameable`]); none for every other program.
    help: Option<String>,
}

/// What a package declares of its one binary.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declaration {
    /// A program of atomos's an image may carry: boxed, as it is many times
    /// the size of the other kinds.
    Image(Box<Declared>),
    /// The command line a release installs on the build host, and the
    /// shared objects it needs.
    CommandLine(Vec<String>),
    /// A tool of the workspace's, never installed.
    Tool,
}

/// Every program the workspace declares: those an image may carry, by
/// name, and every program a release ships with the shared objects it
/// needs, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Derived {
    programs: BTreeMap<String, Declared>,
    linkage: BTreeMap<String, Vec<String>>,
}

/// The facts a program's crate may declare. `serves` and `waits` -- the
/// names in atomos's namespace it serves beside its identifier, and the
/// programs no image carries yet that it does without, each with the
/// roadmap row that lays it -- are the rule of
/// §5's "Shipping"'s (`atomos-conformance`'s provision), which reads them
/// with the code; the table carries neither.
const FACTS: [&str; 15] = [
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
    "libraries",
];

/// The prefix of every shared object of the TPM Software Stack.
const TPM_SOFTWARE_STACK: &str = "libtss2-";

/// The one program that links the TPM Software Stack (decision 0074 as
/// amended 2026-12-23, REQ-TPM-11).
const DEVICE_SIGNER: &str = "atomos-device-signer";

/// The shared objects `package` declares its program `name` needs, where it
/// declares them; or why they are refused. A program a release ships
/// (`shipped`) declares them, and no other: strings, each a shared object's
/// name as its soname says it -- no path --, in byte order, each once.
fn libraries(
    package: &str,
    name: &str,
    shipped: bool,
    facts: &BTreeMap<String, Fact>,
) -> Result<Vec<String>, String> {
    let libraries = match (facts.get("libraries"), shipped) {
        (None, false) => return Ok(Vec::new()),
        (None, true) => {
            return Err(format!(
                "{package} builds {name}, which a release ships, and declares no `libraries`: \
                 the shared objects its build needs (decision 0039)"
            ));
        }
        (Some(_), false) => {
            return Err(format!(
                "{package} declares `libraries` of {name}, which no release ships: nothing \
                 would hold them to a build"
            ));
        }
        (Some(Fact::Texts(libraries)), true) => libraries,
        (Some(_), true) => {
            return Err(format!("{package} declares `libraries`, which is strings"));
        }
    };
    if let Some(library) = libraries
        .iter()
        .find(|library| library.contains('/') || !library.contains(".so"))
    {
        return Err(format!(
            "{package} declares the library `{library}`, which is no shared object's name as \
             its soname says it, such as libc.so.6"
        ));
    }
    if !libraries.is_sorted_by(|first, second| first < second) {
        return Err(format!(
            "{package} declares `libraries` out of byte order or twice"
        ));
    }
    if let Some(library) = libraries
        .iter()
        .find(|library| library.starts_with(TPM_SOFTWARE_STACK))
        .filter(|_| package != DEVICE_SIGNER)
    {
        return Err(format!(
            "{package} declares the library `{library}`, of the TPM Software Stack, which \
             {DEVICE_SIGNER} alone links (REQ-TPM-11)"
        ));
    }
    Ok(libraries.clone())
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

/// The kinds of data `package` declares its program carries, `named` in
/// [`Datum::ALL`]'s order, each once; or why they are refused.
fn data(package: &str, named: &[String]) -> Result<Vec<Datum>, String> {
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

/// What `package`, in the crate `directory`, declares of its one binary
/// `name`, or why its declaration is refused.
fn declared(
    package: &str,
    directory: &str,
    name: &str,
    manifest: &Manifest,
) -> Result<Declaration, String> {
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
    let alone = facts.len() - usize::from(licence.is_some()) == 1;
    match (text("host")?.as_deref(), text("role")?) {
        (Some("tool"), None) if alone => return Ok(Declaration::Tool),
        (Some("command-line"), None)
            if facts
                .keys()
                .all(|key| ["host", "libraries", "licence"].contains(&key.as_str())) =>
        {
            return libraries(package, name, true, facts).map(Declaration::CommandLine);
        }
        (Some(_), _) => {
            return Err(format!(
                "{package} declares `host`, which is `command-line` or `tool` and alone, but \
                 for its `licence` and the command line's `libraries`"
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
    let data = data(package, &texts("data")?)?;
    let identifier = text("identifier")?;
    if let Some(identifier) = &identifier {
        within_the_namespace(package, identifier)?;
    }
    let carried = truth("carried", true)?;
    let set = set_of(package, text("set")?)?;
    let declared = Declared {
        name: name.to_owned(),
        package: package.to_owned(),
        directory: directory.to_owned(),
        role,
        identifier,
        data,
        desktop: truth("desktop", false)?,
        set,
        needs,
        packages: texts("packages")?,
        opens: Vec::new(),
        carried,
        tested_on_machines: truth("tested_on_machines", false)?,
        profile: text("profile")?.unwrap_or_else(|| "release".to_owned()),
        libraries: libraries(package, name, carried, facts)?,
        help: None,
    };
    held_to_its_set(package, held_together(declared)?)
        .map(|held| Declaration::Image(Box::new(held)))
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
fn held_to_its_set(package: &str, declared: Declared) -> Result<Declared, String> {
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
        _ => Ok(declared),
    }
}

/// Every program the workspace at `root` builds, or the first refusal.
fn derived(root: &Path) -> Result<Derived, String> {
    let workspace = read(&root.join("Cargo.toml"));
    let members = atomos_cargo::members::found(root, &workspace)
        .map_err(|why| format!("the members: {}", atomos_error::said(&why)))?;
    let mut programs = BTreeMap::new();
    let mut linkage = BTreeMap::new();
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
            [name] => match declared(&package, &member.to_string_lossy(), name, &manifest)? {
                Declaration::Image(declared) => {
                    let mut declared = *declared;
                    declared.opens = opened(&directory, &declared)?;
                    declared.help = helped(&directory, &declared)?;
                    if declared.carried {
                        linkage.insert(name.clone(), declared.libraries.clone());
                    }
                    programs.insert(name.clone(), declared);
                }
                Declaration::CommandLine(libraries) => {
                    linkage.insert(name.clone(), libraries);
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
    Ok(Derived { programs, linkage })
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

/// Whether a project names `declared` among a desktop's applications: an
/// app an image carries whose manifest puts it in the atomos Desktop
/// Utilities. The session's own programs come with every desktop, and one
/// no image carries yet is no word a project writes (the owner,
/// 2026-12-22).
fn nameable(declared: &Declared) -> bool {
    declared.carried && declared.set == Some(Set::Utilities)
}

/// The word a project names `declared` by: its name without `atomos-`, in
/// `snake_case`, as [`atomos_programs::Program::word`] says it.
fn word(declared: &Declared) -> String {
    declared
        .name
        .strip_prefix("atomos-")
        .unwrap_or(&declared.name)
        .replace('-', "_")
}

/// What `declared`, in the crate at `directory`, is, as its desktop entry
/// says -- its `Name` and its `Comment` of the `[Desktop Entry]` group --,
/// where a project names it ([`nameable`]); none for every other program.
/// An application a project names without both is refused.
fn helped(directory: &Path, declared: &Declared) -> Result<Option<String>, String> {
    if !nameable(declared) {
        return Ok(None);
    }
    let entry = declared
        .identifier
        .as_ref()
        .filter(|_| declared.data.contains(&Datum::Entry))
        .map(|identifier| directory.join(format!("data/{identifier}.desktop.in")))
        .and_then(|path| std::fs::read_to_string(path).ok())
        .ok_or_else(|| {
            format!(
                "{} is an application a project names, and carries no desktop entry to say \
                 what it is",
                declared.package
            )
        })?;
    let mut group = "";
    let (mut name, mut comment) = (None, None);
    for line in entry.lines().map(str::trim) {
        if let Some(named) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            group = named;
        } else if group == "Desktop Entry" {
            if let Some(value) = line.strip_prefix("Name=") {
                name = Some(value);
            } else if let Some(value) = line.strip_prefix("Comment=") {
                comment = Some(value);
            }
        }
    }
    match (name, comment) {
        (Some(name), Some(comment)) => {
            Ok(Some(format!("{name}: {}.", comment.trim_end_matches('.'))))
        }
        _ => Err(format!(
            "{} is an application a project names, and its desktop entry says no `Name` and \
             `Comment` of what it is",
            declared.package
        )),
    }
}

/// The name of a program's constant: its name without `atomos-`, in
/// capitals, `-` as `_`.
fn constant(name: &str) -> String {
    name.strip_prefix("atomos-")
        .unwrap_or(name)
        .to_uppercase()
        .replace('-', "_")
}

/// A program's `identifier` as the table writes it: built from the
/// namespace, as every name of atomos's own is (decision 0319), by its
/// parts after the reverse domain.
fn identifier_written(identifier: Option<&str>) -> String {
    identifier.map_or_else(
        || "None".to_owned(),
        |identifier| {
            let parts: Vec<String> = identifier
                .split('.')
                .skip(atomos_namespace::REVERSE_DOMAIN.split('.').count())
                .map(|part| format!("{part:?}"))
                .collect();
            format!("Some(atomos_namespace::name!({}))", parts.join(", "))
        },
    )
}

/// The table's text, of what is `derived`.
fn written(derived: &Derived) -> String {
    let mut text = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! The table, derived from every workspace member's\n\
         //! `[package.metadata.atomos]` and @generated by `tests/table.rs`,\n\
         //! written again by it under `ATOMOS_BLESS=1`: never edited by hand.\n\n\
         use crate::{Application, Datum, Linkage, Program, Role, Set};\n",
    );
    let programs = &derived.programs;
    for declared in programs.values() {
        let role = match declared.role {
            Role::Service => "Service",
            Role::Helper => "Helper",
            Role::App => "App",
        };
        let identifier = identifier_written(declared.identifier.as_deref());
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
    applications_written(&mut text, programs);
    text.push_str(
        "];\n\n\
         /// Every program a release ships -- the command line, and every\n\
         /// program an image carries -- with the shared objects its crate\n\
         /// declares the release's build of it needs, by name.\n\
         pub const LINKAGE: &[Linkage] = &[\n",
    );
    for (program, libraries) in &derived.linkage {
        let _ = writeln!(
            text,
            "    Linkage {{\n        program: {program:?},\n        libraries: &["
        );
        for library in libraries {
            let _ = writeln!(text, "            {library:?},");
        }
        text.push_str("        ],\n    },\n");
    }
    text.push_str("];\n");
    text
}

/// The list of the applications a desktop's configuration names, after
/// `text`'s list of every program: each of `programs` a project names
/// ([`nameable`]), by its word and with its help.
fn applications_written(text: &mut String, programs: &BTreeMap<String, Declared>) {
    text.push_str(
        "];\n\n\
         /// The applications a desktop's configuration names, in the table's\n\
         /// order: every app an image carries in the atomos Desktop Utilities,\n\
         /// by its word and with its help -- the one list of them.\n\
         pub const APPLICATIONS: &[Application] = &[\n",
    );
    for declared in programs.values().filter(|declared| nameable(declared)) {
        let _ = writeln!(
            text,
            "    Application {{\n        word: {:?},\n        help: {:?},\n        \
             program: &{},\n    }},",
            word(declared),
            declared.help.as_deref().unwrap_or_default(),
            constant(&declared.name)
        );
    }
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
    let programs = derived(&root())
        .unwrap_or_else(|why| panic!("{why}"))
        .programs;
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
const REFUSALS: [(&str, bool, &str); 20] = [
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
        "role = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\nneeds = [\"atomos-b\"]\nlibraries = [\"libc.so.6\"]\n",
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
        "role = \"app\"\nset = \"utilities\"\nlibraries = [\"libc.so.6\"]\ntested_on_machines = true\n",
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
    let tool = tempfile_workspace("host = \"tool\"\n", true);
    assert_eq!(
        derived(tool.path()),
        Ok(Derived {
            programs: BTreeMap::new(),
            linkage: BTreeMap::new()
        })
    );
    // The members are found as Cargo finds them: a glob that finds a
    // directory without a manifest is refused as Cargo refuses it.
    let globbed = tempfile_workspace("host = \"tool\"\n", true);
    std::fs::write(
        globbed.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        derived(globbed.path()),
        Ok(Derived {
            programs: BTreeMap::new(),
            linkage: BTreeMap::new()
        })
    );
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

/// Verifies: REQ-BUILD-15. Technique: partition. Oracle: specification.
///
/// Every program a release ships -- one an image carries, and the command
/// line -- declares the shared objects its build needs, as their sonames,
/// in byte order, each once; a program no release ships, and a tool,
/// declare none, since nothing would hold them to a build. Each invalid
/// class refused naming its package, each valid one derived.
#[test]
fn a_shipped_program_declares_its_libraries_and_no_other_program_does() {
    for (declared, refused) in [
        (
            "role = \"app\"\n",
            "atomos-a builds atomos-a, which a release ships, and declares no `libraries`",
        ),
        (
            "host = \"command-line\"\n",
            "atomos-a builds atomos-a, which a release ships, and declares no `libraries`",
        ),
        (
            "role = \"app\"\ncarried = false\nlibraries = [\"libc.so.6\"]\n",
            "atomos-a declares `libraries` of atomos-a, which no release ships",
        ),
        (
            "host = \"tool\"\nlibraries = [\"libc.so.6\"]\n",
            "atomos-a declares `host`, which is `command-line` or `tool` and alone",
        ),
        (
            "role = \"app\"\nlibraries = \"libc.so.6\"\n",
            "atomos-a declares `libraries`, which is strings",
        ),
        (
            "role = \"app\"\nlibraries = [\"/usr/lib/x86_64-linux-gnu/libc.so.6\"]\n",
            "atomos-a declares the library `/usr/lib/x86_64-linux-gnu/libc.so.6`, which is no \
             shared object's name",
        ),
        (
            "role = \"app\"\nlibraries = [\"c\"]\n",
            "atomos-a declares the library `c`, which is no shared object's name",
        ),
        (
            "role = \"app\"\nlibraries = [\"libz.so.1\", \"libc.so.6\"]\n",
            "atomos-a declares `libraries` out of byte order or twice",
        ),
        (
            "role = \"app\"\nlibraries = [\"libc.so.6\", \"libc.so.6\"]\n",
            "atomos-a declares `libraries` out of byte order or twice",
        ),
    ] {
        let workspace = tempfile_workspace(declared, true);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    let libraries = vec!["libc.so.6".to_owned(), "libgcc_s.so.1".to_owned()];
    // Written over lines, as the manifests write it.
    let app = tempfile_workspace(
        "role = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\nlibraries = [\n    \"libc.so.6\",\n    \"libgcc_s.so.1\",\n]\n",
        true,
    );
    let derived_app = derived(app.path()).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        derived_app.linkage,
        BTreeMap::from([("atomos-a".to_owned(), libraries.clone())])
    );
    assert_eq!(derived_app.programs["atomos-a"].libraries, libraries);
    let command = tempfile_workspace(
        "host = \"command-line\"\nlibraries = [\"libc.so.6\", \"libgcc_s.so.1\"]\n",
        true,
    );
    assert_eq!(
        derived(command.path()),
        Ok(Derived {
            programs: BTreeMap::new(),
            linkage: BTreeMap::from([("atomos-a".to_owned(), libraries)])
        })
    );
    let uncarried = tempfile_workspace(
        "role = \"app\"\ncarried = false\nset = \"utilities\"\n",
        true,
    );
    let derived_uncarried = derived(uncarried.path()).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(derived_uncarried.linkage, BTreeMap::new());
    assert!(!derived_uncarried.programs["atomos-a"].carried);
}

/// Verifies: REQ-BUILD-15. Technique: partition. Oracle: the release's own
/// sets.
///
/// Verifies: REQ-TPM-11. Technique: partition. Oracle: specification.
///
/// The half of the requirement a declaration holds while the device signer
/// ships in no image: no program a release ships but the signer declares a
/// shared object of the TPM Software Stack -- the breaker, a shipped row
/// that names one, refused naming its package; and no row of the table
/// names one. The signer's own linkage is held by the release's bytes
/// (`tests/qemu/linked.rs` of atomos-cli) once an image carries it, since a
/// carried program without `libraries` is refused.
#[test]
fn no_program_but_the_device_signer_declares_the_tpm_software_stack() {
    let breaker = tempfile_workspace(
        "role = \"service\"\nlibraries = [\"libc.so.6\", \"libtss2-esys.so.0\"]\n",
        true,
    );
    let why = derived(breaker.path()).expect_err("a shipped row naming the TSS");
    assert!(
        why.contains(
            "atomos-a declares the library `libtss2-esys.so.0`, of the TPM Software Stack, which \
             atomos-device-signer alone links"
        ),
        "{why}"
    );
    let named: Vec<(&str, &str)> = LINKAGE
        .iter()
        .flat_map(|row| {
            row.libraries
                .iter()
                .map(move |library| (row.program, *library))
        })
        .filter(|(program, library)| {
            library.starts_with(TPM_SOFTWARE_STACK) && *program != DEVICE_SIGNER
        })
        .collect();
    assert_eq!(named, Vec::<(&str, &str)>::new());
}

/// The table holds the linkage of exactly the programs a release ships:
/// those the Debian package puts beside the command line, those the atomos
/// Desktop's tree gathers, and the command line itself -- each once, in
/// byte order.
#[test]
fn the_linkage_is_of_every_program_a_release_ships_and_of_no_other() {
    let shipped: std::collections::BTreeSet<&str> = beside()
        .into_iter()
        .chain(desktop())
        .map(|program| program.name)
        .chain(std::iter::once("atomos"))
        .collect();
    let held: Vec<&str> = LINKAGE.iter().map(|row| row.program).collect();
    assert_eq!(held, shipped.into_iter().collect::<Vec<_>>());
    for row in LINKAGE {
        assert_eq!(linkage(row.program), Some(row));
        assert!(
            row.libraries.is_sorted_by(|first, second| first < second),
            "{row:?}"
        );
    }
}

/// Requirement: the licence a program is conveyed under, where it is not
/// its crate's own, is declared beside `host` or among a role's facts, and
/// the table, which no reader of it needs yet, does not carry it
/// (CONTRIBUTING §11). Technique: one example of each. Oracle: the
/// declaration, and the table written without it.
#[test]
fn a_program_s_licence_is_declared_beside_its_other_facts_and_not_carried() {
    let conveyed = tempfile_workspace(
        "host = \"command-line\"\nlibraries = [\"libc.so.6\"]\nlicence = \"GPL-3.0-or-later\"\n",
        true,
    );
    assert_eq!(
        derived(conveyed.path()),
        Ok(Derived {
            programs: BTreeMap::new(),
            linkage: BTreeMap::from([("atomos-a".to_owned(), vec!["libc.so.6".to_owned()])])
        })
    );
    let app = tempfile_workspace(
        "libraries = [\"libc.so.6\"]\nlicence = \"GPL-3.0-or-later\"\nrole = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\n",
        true,
    );
    let table = derived(app.path()).expect("an app conveyed under the GPL");
    assert!(table.programs.contains_key("atomos-a"));
    assert!(!written(&table).contains("licence"));
}

/// Requirement: an application outside the session declares the set of
/// applications it is one of, a known one, and nothing else declares one
/// (roadmap M22.298: the Utilities a named group in the apps' facts).
/// Technique: one breaker per refusal. Oracle: `Set::ALL`.
#[test]
fn a_set_is_an_application_s_and_one_known() {
    for (declared, refused) in [
        (
            "role = \"app\"\nlibraries = [\"libc.so.6\"]\n",
            "builds an application, which declares its `set`: utilities",
        ),
        (
            "role = \"app\"\nset = \"games\"\n",
            "the set `games`, of none known",
        ),
        (
            "role = \"helper\"\nset = \"utilities\"\nlibraries = [\"libc.so.6\"]\n",
            "declares a `set`, which only an application outside the session has",
        ),
        (
            "role = \"app\"\ndesktop = true\nset = \"utilities\"\nlibraries = [\"libc.so.6\"]\n",
            "declares a `set`, which only an application outside the session has",
        ),
    ] {
        let workspace = tempfile_workspace(declared, true);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    let utilities = tempfile_workspace(
        "role = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\nlibraries = [\"libc.so.6\"]\n",
        true,
    );
    let programs = derived(utilities.path())
        .expect("an application of the Utilities")
        .programs;
    assert_eq!(
        programs
            .values()
            .map(|declared| declared.set)
            .collect::<Vec<_>>(),
        [Some(Set::Utilities)]
    );
}

/// Requirement: a project names only an application an image carries in
/// the atomos Desktop Utilities -- never one of the session's own programs,
/// nor one no image carries yet --, by the word and with the help of the
/// one list the manifests make (the owner, 2026-12-22; the coordinator,
/// 2026-12-27, ruling on Application's closed list). Technique:
/// equivalence classes, a workspace each. Oracle: the manifest's `set`,
/// `desktop` and `carried`, and the entry's `Name` and `Comment`.
#[test]
fn an_application_a_project_cannot_name_is_left_out_by_its_manifest() {
    for declared in [
        "role = \"app\"\nset = \"utilities\"\ncarried = false\n",
        "role = \"app\"\ndesktop = true\nlibraries = [\"libc.so.6\"]\n",
    ] {
        let workspace = tempfile_workspace(declared, true);
        let made = derived(workspace.path()).unwrap_or_else(|why| panic!("{why}"));
        assert!(
            written(&made).contains("pub const APPLICATIONS: &[Application] = &[\n];\n"),
            "{declared}"
        );
    }
    let named = tempfile_workspace(
        "role = \"app\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\n\
         set = \"utilities\"\nlibraries = [\"libc.so.6\"]\n",
        true,
    );
    let made = derived(named.path()).unwrap_or_else(|why| panic!("{why}"));
    let text = written(&made);
    assert!(
        text.contains(
            "pub const APPLICATIONS: &[Application] = &[\n    Application {\n        \
             word: \"a\",\n        help: \"A: Do a thing.\",\n        program: &A,\n    },\n];\n"
        ),
        "{text}"
    );
    let unsaid = tempfile_workspace(
        "role = \"app\"\nset = \"utilities\"\nlibraries = [\"libc.so.6\"]\n",
        true,
    );
    let why = derived(unsaid.path()).expect_err("an application with no entry");
    assert!(why.contains("carries no desktop entry"), "{why}");
}

/// A workspace of one member, `atomos-a`, declaring `declared` in
/// `[package.metadata.atomos]`, with the desktop entry of
/// `de.ts13.atomos.A`, and building `src/main.rs` where `binary` says so.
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
    // The desktop entry an application a project names says what it is by:
    // read where the manifest declares the identifier and the entry.
    std::fs::create_dir_all(member.join("data"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(
        member.join("data/de.ts13.atomos.A.desktop.in"),
        "[Desktop Entry]\nName=A\nComment=Do a thing\n\n[Desktop Action new]\nName=New\n",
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
        // Ordering: Relaxed -- a sequence that only makes the directories' names unique;
        // nothing else is published through it.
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
    // Each program's crate's directory, as the table is derived from the
    // workspace: flat, or under its place after the repository's move
    // (roadmap M3.82).
    let root = root();
    let declared = derived(&root)
        .unwrap_or_else(|why| panic!("{why}"))
        .programs;
    for program in PROGRAMS {
        let crate_directory = root.join(
            &declared
                .get(program.name)
                .unwrap_or_else(|| panic!("{} is a program the workspace declares", program.name))
                .directory,
        );
        let data = crate_directory.join("data");
        let identifier = program
            .identifier
            .map_or("", |identifier| identifier.word());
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
