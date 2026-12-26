// SPDX-License-Identifier: Apache-2.0

//! The one table of atomos's programs, derived from the workspace's
//! manifests and held equal to `src/table.rs` -- written again under
//! `ATOMOS_BLESS=1` (CONTRIBUTING §5d rule 32) -- and the facts of every
//! program held to the rules they are declared under.
//!
//! The derivation: every member of the workspace that builds a binary
//! target -- a `[[bin]]`, or Cargo's discovery of `src/main.rs` -- declares
//! in `[package.metadata.atomos]` either `host`, a program of the build
//! host (`command-line`, the `atomos` a release installs; `release-tool`,
//! one the release builds with its programs and runs to make itself, the
//! manual's builder, never installed; or `tool`, the workspace's own tasks,
//! which the release never builds), or
//! `role`, a program of atomos's an image may carry, with its facts. A tool
//! a machine's test runs declares `tested_on_machines = true` beside its
//! `host`, and is in the table apart from the programs, with no role. Every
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

use atomos_cargo_workspace::manifest::{self, Fact, Manifest};
use atomos_programs::{
    Datum, LINKAGE, PROGRAMS, Reach, Role, Set, TESTED_TOOLS, beside, closure, desktop,
    every_image, linkage, program, tested_tool,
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
    reach: Reach,
    plane: bool,
    preview: Option<String>,
    profile: String,
    undumpable: bool,
    /// The shared objects the release's build needs, where a release ships
    /// it; none where it does not.
    libraries: Vec<String>,
    /// What it is, as its desktop entry says, where a project names it
    /// ([`nameable`]); none for every other program.
    help: Option<String>,
}

/// What a package declares of its one tool a machine's test runs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeclaredTool {
    name: String,
    package: String,
    /// Its crate's directory from the workspace's root, as the workspace's
    /// `members` names it.
    directory: String,
}

/// What a package's one binary is, as it declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declaration {
    /// A program of atomos's an image may carry: boxed, as it is many times
    /// the size of the other kinds.
    Image(Box<Declared>),
    /// The command line a release installs on the build host, and the
    /// shared objects it needs.
    CommandLine(Vec<String>),
    /// A tool of the host's a machine's test runs.
    TestedTool(DeclaredTool),
    /// A tool of the workspace's or the release's, never installed and in
    /// no table.
    Tool,
}

/// What the workspace's manifests declare: its programs an image may
/// carry, by name; every program a release ships with the shared objects it
/// needs, by name; and its tools a machine's test runs, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Derived {
    programs: BTreeMap<String, Declared>,
    linkage: BTreeMap<String, Vec<String>>,
    tools: BTreeMap<String, DeclaredTool>,
}

/// The cargo profile a program declares none of is built with, and every
/// tool a machine's test runs.
const RELEASE: &str = "release";

/// The facts a program's crate may declare. `serves` and `waits` -- the
/// names in atomos's namespace it serves beside its identifier, and the
/// programs no image carries yet that it does without, each with the
/// roadmap row that lays it -- are the rule of
/// §5's "Shipping"'s (`atomos-conformance`'s provision), which reads them
/// with the code; the table carries neither.
const FACTS: [&str; 18] = [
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
    "plane",
    "preview",
    "profile",
    "licence",
    "serves",
    "waits",
    "undumpable",
    "libraries",
];

/// The prefix of every shared object of the TPM Software Stack.
const TPM_SOFTWARE_STACK: &str = "libtss2-";

/// The programs of a machine's image that link the TPM Software Stack:
/// those alone that ask the TPM themselves (decision 0074 as amended
/// 2026-12-28, REQ-TPM-11), a closed list.
const TPM_LINKERS: [&str; 3] = [
    // The device signer signs with the device's anchor key, which the TPM
    // holds (decision 0074).
    "atomos-device-signer",
    // The keyring opens the vault's seal itself, in its own units before
    // `sysinit.target` (decision 0258 as amended 2026-12-23,
    // D-20261223-0242).
    "atomos-keyring",
    // The update reads, counts and writes the minimum version's counter,
    // the record of the last version marked good and the brake ledger's
    // anchor through `atomos-tpm` itself, where a shell with tpm2-tools
    // did (decision 0078 as amended 2026-12-26, roadmap M18.4).
    "atomos-update",
];

/// `atomos test`'s stand-in for atomos Setup, which seals a test machine's
/// vault through `atomos-tpm`'s one seal function (decision 0258 as amended
/// 2026-12-23): it links the TPM Software Stack, but is no program of a
/// machine's image -- the test lays it in a test's layer alone, and no
/// module runs it (atomos-modules' `tests/contract.rs`,
/// `the_programs_beside_the_command_line_are_the_modules_and_the_init_and_the_test_layer`).
const TPM_TEST_STAND_IN: &str = "atomos-test-setup";

/// Whether `program` may link the TPM Software Stack: one that asks the
/// TPM itself, or the test's stand-in for Setup.
fn links_the_tpm(program: &str) -> bool {
    TPM_LINKERS.contains(&program) || program == TPM_TEST_STAND_IN
}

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
        .filter(|_| !links_the_tpm(package))
    {
        return Err(format!(
            "{package} declares the library `{library}`, of the TPM Software Stack, which the \
             programs that ask the TPM alone link, {} (REQ-TPM-11)",
            TPM_LINKERS.join(", ")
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

/// What `package`, of the crate at `directory`, declares its one binary
/// `name` is; or why its declaration is refused.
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
    text("licence")?;
    if let Some(host) = text("host")? {
        let keys: Vec<&str> = facts
            .keys()
            .map(String::as_str)
            .filter(|key| *key != "licence")
            .collect();
        let tested = truth("tested_on_machines", false)?;
        return hosted(package, directory, name, &host, &keys, tested, facts);
    }
    let Some(role) = text("role")? else {
        return Err(format!(
            "{package} builds {name} and declares neither `role` nor `host` in \
             [package.metadata.atomos]"
        ));
    };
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
    let set = set_of(package, text("set")?)?;
    let (carried, tested) = (truth("carried", true)?, truth("tested_on_machines", false)?);
    let preview = preview_of(package, carried, facts.get("preview"))?;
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
        reach: reach(package, carried, tested)?,
        plane: truth("plane", false)?,
        preview,
        profile: text("profile")?.unwrap_or_else(|| RELEASE.to_owned()),
        undumpable: truth("undumpable", false)?,
        libraries: libraries(package, name, carried, facts)?,
        help: None,
    };
    held_to_its_set(package, declared).map(|held| Declaration::Image(Box::new(held)))
}

/// What `package`, of the crate at `directory`, declares its one binary
/// `name` is where it declares the `host` it is a program of, its facts
/// named by `keys` (a `licence` beside it apart) and read from `facts`: a
/// tool the release is made with, alone; the command line, with the shared
/// objects it needs; or a tool, alone or with `tested_on_machines`, and a
/// tool a machine's test runs where `tested` says so. Or why the
/// declaration is refused, with the way out.
fn hosted(
    package: &str,
    directory: &str,
    name: &str,
    host: &str,
    keys: &[&str],
    tested: bool,
    facts: &BTreeMap<String, Fact>,
) -> Result<Declaration, String> {
    match host {
        "tool"
            if keys
                .iter()
                .all(|key| *key == "host" || *key == "tested_on_machines") =>
        {
            Ok(if tested {
                Declaration::TestedTool(DeclaredTool {
                    name: name.to_owned(),
                    package: package.to_owned(),
                    directory: directory.to_owned(),
                })
            } else {
                Declaration::Tool
            })
        }
        "release-tool" if keys == ["host"] => Ok(Declaration::Tool),
        "command-line" if keys.iter().all(|key| *key == "host" || *key == "libraries") => {
            libraries(package, name, true, facts).map(Declaration::CommandLine)
        }
        _ => Err(format!(
            "{package} declares `host`, which is `command-line`, `release-tool` or `tool` and \
             alone but for the command line's `libraries`; a tool a machine's test runs \
             declares `tested_on_machines = true` beside it, and a program an image may carry \
             declares `role` instead"
        )),
    }
}

/// The reach a package's two facts declare, `carried` and
/// `tested_on_machines`; or why they do not hold together: a program an
/// image carries is built for every machine's test already, so declaring it
/// tested on machines is refused.
fn reach(package: &str, carried: bool, tested_on_machines: bool) -> Result<Reach, String> {
    match (carried, tested_on_machines) {
        (true, true) => Err(format!(
            "{package} declares `tested_on_machines` and is carried: a program an image carries \
             is built for every machine's test already"
        )),
        (true, false) => Ok(Reach::Carried),
        (false, true) => Ok(Reach::TestedOnMachines),
        (false, false) => Ok(Reach::BuiltOnly),
    }
}

/// The roadmap row until which only a test image's preview carries
/// `package`'s program, as its `preview` declares it with the decision that
/// makes the preview (`preview = { decision = "0338", until = "M21.27" }`);
/// or why it is refused: a test image's preview lays a program a release
/// ships beside the command line, so a preview of a program no image
/// carries is refused. Whether the decision and the row are there, and
/// what may ask the program, is §5 shipping's rule's (C-SHIPPING-1).
fn preview_of(package: &str, carried: bool, fact: Option<&Fact>) -> Result<Option<String>, String> {
    match fact {
        None => Ok(None),
        Some(Fact::Pairs(pairs))
            if pairs.len() == 2
                && pairs.contains_key("decision")
                && pairs.contains_key("until") =>
        {
            if carried {
                Ok(pairs.get("until").cloned())
            } else {
                Err(format!(
                    "{package} declares `preview` and is not carried: a test image's preview \
                     lays a program a release ships beside the command line"
                ))
            }
        }
        Some(_) => Err(format!(
            "{package} declares `preview`, which is a table of the `decision` that makes the \
             preview and the roadmap row it lasts `until`"
        )),
    }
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

/// Every program and tested tool the workspace at `root` builds, by name,
/// and the shared objects of every program a release ships, or the first
/// refusal.
fn derived(root: &Path) -> Result<Derived, String> {
    let workspace = read(&root.join("Cargo.toml"));
    let members = atomos_cargo_workspace::members::found(root, &workspace)
        .map_err(|why| format!("the members: {}", atomos_error::said(&why)))?;
    let mut programs = BTreeMap::new();
    let mut tools = BTreeMap::new();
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
                    if declared.reach == Reach::Carried {
                        linkage.insert(name.clone(), declared.libraries.clone());
                    }
                    programs.insert(name.clone(), declared);
                }
                Declaration::TestedTool(declared) => {
                    tools.insert(name.clone(), declared);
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
    Ok(Derived {
        programs,
        linkage,
        tools,
    })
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
    declared.reach == Reach::Carried && declared.set == Some(Set::Utilities)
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
         use crate::{Application, Datum, Linkage, Program, Reach, Role, Set, Tool};\n",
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
             desktop: {desktop},\n    set: {set},\n    needs: &[{needs}],\n    \
             packages: &[{packages}],\n    opens: &[{opens}],\n    reach: Reach::{reach:?},\n    \
             plane: {plane},\n    preview: {preview},\n    profile: {profile:?},\n    \
             undumpable: {undumpable},\n}};\n",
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
            reach = declared.reach,
            plane = declared.plane,
            preview = declared
                .preview
                .as_ref()
                .map_or_else(|| "None".to_owned(), |row| format!("Some({row:?})")),
            profile = declared.profile,
            undumpable = declared.undumpable,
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
    written_tools(&mut text, &derived.tools);
    text
}

/// The table's part of the tools a machine's test runs, `tools`, written
/// after the programs' to `text`.
fn written_tools(text: &mut String, tools: &BTreeMap<String, DeclaredTool>) {
    for declared in tools.values() {
        let _ = write!(
            text,
            "\n/// `{name}`, built by `{directory}`.\n\
             pub const {constant}: Tool = Tool {{\n    \
             name: {name:?},\n    package: {package:?},\n    profile: {RELEASE:?},\n}};\n",
            name = declared.name,
            package = declared.package,
            directory = declared.directory,
            constant = constant(&declared.name),
        );
    }
    text.push_str(
        "\n/// Every tool of the build host's a machine's test runs, by name.\n\
         pub const TESTED_TOOLS: &[Tool] = &[\n",
    );
    for declared in tools.values() {
        let _ = writeln!(text, "    {},", constant(&declared.name));
    }
    text.push_str("];\n");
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
/// machine of no declaration --, `preview` for a program only a test
/// image's preview carries until its roadmap row (decision 0338), which a
/// release ships beside the command line and no other root reaches,
/// `beside` for every other program an image carries, which a release
/// ships beside the command line, `tested` for one no root reaches yet that
/// a machine's test runs and for every tool a machine's test runs, which
/// the effect stage builds as they would ship, and `none` for every other
/// program no root reaches yet.
fn sets(derived: &Derived) -> BTreeMap<&str, &'static str> {
    let Derived {
        programs, tools, ..
    } = derived;
    let base: Vec<&str> = every_image().iter().map(|program| program.name).collect();
    let mut open: Vec<&str> = programs
        .values()
        .filter(|declared| {
            declared.reach == Reach::Carried && (declared.desktop || declared.role == Role::App)
        })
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
                declared.reach,
            ) {
                (true, _) => "desktop",
                (false, Reach::Carried) if declared.preview.is_some() => "preview",
                (false, Reach::Carried) => "beside",
                (false, Reach::TestedOnMachines) => "tested",
                (false, Reach::BuiltOnly) => "none",
            };
            (name, set)
        })
        .chain(tools.keys().map(|name| (name.as_str(), "tested")))
        .collect()
}

/// The lines the release's shell steps read, of what the workspace
/// declares: a program or a tested tool a line, by name.
fn lines(derived: &Derived) -> String {
    let mut text = String::from(
        "# atomos's programs and the tools a machine's test runs, derived from\n\
         # every workspace member's [package.metadata.atomos] and @generated by\n\
         # crates/atomos-programs/tests/table.rs, written again by it under\n\
         # ATOMOS_BLESS=1: never edited by hand. A tool has no directory (-).\n\
         # <program>\t<package>\t<directory>\t<profile>\t<set: desktop, preview, beside, tested, none>\n",
    );
    let sets = sets(derived);
    let rows = derived
        .programs
        .values()
        .map(|declared| {
            (
                declared.name.as_str(),
                (
                    declared.package.as_str(),
                    declared.role.directory().trim_start_matches('/'),
                    declared.profile.as_str(),
                ),
            )
        })
        .chain(derived.tools.values().map(|declared| {
            (
                declared.name.as_str(),
                (declared.package.as_str(), "-", RELEASE),
            )
        }))
        .collect::<BTreeMap<_, _>>();
    for (name, (package, directory, profile)) in rows {
        let _ = writeln!(
            text,
            "{name}\t{package}\t{directory}\t{profile}\t{}",
            sets[name]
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
    atomos_testkit::golden::held(root.join(LINES), lines(&derived));
}

/// Requirement: the release's shell steps read the same sets the programs
/// do -- one derivation, two forms. Technique: equivalence of the two
/// computations, the declarations' here and the library's. Oracle: the
/// library's `desktop`, `beside` -- the previewed among them -- and the
/// programs and tools tested on machines, against this file's own closure.
#[test]
fn the_sets_the_shell_reads_are_the_library_s() {
    let derived = derived(&root()).unwrap_or_else(|why| panic!("{why}"));
    let sets = sets(&derived);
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
    let (previewed, shipped): (Vec<_>, Vec<_>) = beside()
        .into_iter()
        .partition(|program| program.preview.is_some());
    assert_eq!(named("beside"), of_the_library(shipped));
    assert_eq!(named("preview"), of_the_library(previewed));
    let mut tested: Vec<&str> = PROGRAMS
        .iter()
        .filter(|program| program.reach == Reach::TestedOnMachines)
        .map(|program| program.name)
        .chain(TESTED_TOOLS.iter().map(|tool| tool.name))
        .collect();
    tested.sort_unstable();
    assert_eq!(named("tested"), tested);
}

/// Requirement: every binary target is in the table but the host's own,
/// each once (decision 0264: the program set derived). Technique:
/// equivalence -- the table against the derivation, name by name and fact
/// by fact. Oracle: the manifests.
#[test]
fn every_program_of_the_table_is_one_a_manifest_declares_as_it_declares_it() {
    let Derived {
        programs, tools, ..
    } = derived(&root()).unwrap_or_else(|why| panic!("{why}"));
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
        assert_eq!(program.undumpable, declared.undumpable);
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
    assert_eq!(
        TESTED_TOOLS
            .iter()
            .map(|tool| (tool.name, tool.package, tool.profile))
            .collect::<Vec<_>>(),
        tools
            .values()
            .map(|tool| (tool.name.as_str(), tool.package.as_str(), RELEASE))
            .collect::<Vec<_>>()
    );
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
/// carried helper is started by a carried program; a program only a test
/// image's preview carries is shipped, and no ordinary image's set takes
/// it -- neither the Desktop root, nor every image's base, nor a program
/// that needs it (decision 0338). Technique: invariants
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
            assert!(program.carried(), "{program:?}");
        }
        if program.carried() {
            assert!(
                program.needs.iter().all(|need| need.carried()),
                "{program:?}"
            );
        }
        if program.preview.is_some() {
            assert!(program.carried(), "{program:?}");
            assert!(!desktop().contains(&program), "{program:?}");
            assert!(!every_image().contains(&program), "{program:?}");
            assert!(
                PROGRAMS.iter().all(|other| other.preview.is_some()
                    || !other.needs.iter().any(|need| need.name == program.name)),
                "{program:?}"
            );
        }
        if program.carried() && program.role == Role::Helper {
            assert!(
                PROGRAMS.iter().any(|other| other.carried()
                    && other.needs.iter().any(|need| need.name == program.name)),
                "{program:?}"
            );
        }
        // A component of the Management Plane is laid on the plane's
        // machine alone, by the module that runs it there (Q-511, roadmap
        // M9.61): never by the Desktop root, which a consumer's desktop
        // takes whole, nor needed by a program of another machine's.
        if program.plane {
            assert!(!desktop().contains(&program), "{program:?}");
        } else {
            assert!(program.needs.iter().all(|need| !need.plane), "{program:?}");
        }
    }
}

/// Verifies: REQ-PLANE-29.
///
/// Requirement: a crate declares its program a component of the
/// Management Plane, and the table says so of it, so that the build lays
/// it on the plane's machine alone (Q-511, roadmap M9.61); a program that
/// declares nothing is no part of the plane. Technique: equivalence
/// partitioning -- declared `true`, `false`, and not at all. Oracle: the
/// derivation's contract, as this file's documentation states it.
#[test]
fn a_program_declared_the_plane_s_is_written_so_and_none_else_is() {
    for (declared, plane) in [
        (
            "role = \"service\"\nplane = true\nlibraries = [\"libc.so.6\"]\n",
            true,
        ),
        (
            "role = \"service\"\nplane = false\nlibraries = [\"libc.so.6\"]\n",
            false,
        ),
        ("role = \"service\"\nlibraries = [\"libc.so.6\"]\n", false),
    ] {
        let workspace = tempfile_workspace(declared, true);
        let programs = derived(workspace.path()).expect(declared);
        let program = &programs.programs["atomos-a"];
        assert_eq!(program.plane, plane, "{declared}");
        assert!(
            written(&programs).contains(&format!(
                "\n    reach: Reach::Carried,\n    plane: {plane},\n    preview: None,\n    profile: \"release\",\n"
            )),
            "{declared}"
        );
    }
}

/// One breaker per refusal of a crate's declaration: what its
/// `[package.metadata.atomos]` holds, whether it builds a binary, and a
/// part of what the refusal says.
const REFUSALS: [(&str, bool, &str); 24] = [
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
        "`host`, which is `command-line`, `release-tool` or `tool`",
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
        "role = \"service\"\nundumpable = \"yes\"\n",
        true,
        "`undumpable`, which is true or false",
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
        "role = \"service\"\npreview = \"M21.27\"\n",
        true,
        "`preview`, which is a table of the `decision`",
    ),
    (
        "carried = false\nrole = \"service\"\n\
         preview = { decision = \"0338\", until = \"M21.27\" }\n",
        true,
        "declares `preview` and is not carried",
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
        "`host`, which is `command-line`, `release-tool` or `tool` and alone",
    ),
    (
        "role = \"service\"\nplane = \"yes\"\n",
        true,
        "`plane`, which is true or false",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\n",
        false,
        "declares a program and builds none",
    ),
];

/// Requirement: a program declared undumpable is laid executable and not
/// readable by those who run it, so that the kernel starts it undumpable
/// from its `execve(2)` on (`prctl(2)`, `PR_SET_DUMPABLE`: a program that is
/// not readable); every other is readable and executable by all; the
/// compositor, handed the lock's record at its start, is undumpable (lane
/// lockrecord's decision). Technique: partition of the two declarations.
/// Oracle: the permission bits as `chmod(1)` writes them -- the owner's,
/// root's, whole; the others' read bit clear exactly where undumpable.
#[test]
fn an_undumpable_program_is_laid_executable_and_unreadable_to_those_who_run_it() {
    for program in PROGRAMS {
        let mode = program.mode();
        assert_eq!(mode & 0o700, 0o700, "{program:?}");
        assert_eq!(mode & 0o011, 0o011, "{program:?}");
        assert_eq!(mode & 0o044 == 0, program.undumpable, "{program:?}");
        assert_eq!(mode & 0o7022, 0, "{program:?}");
    }
    assert_eq!(atomos_programs::COMPOSITOR.mode(), 0o711);
    assert_eq!(atomos_programs::CALCULATOR.mode(), 0o755);
}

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
    // The members are found as Cargo finds them: a glob that finds a
    // directory without a manifest is refused as Cargo refuses it.
    let globbed = tempfile_workspace("host = \"tool\"\n", true);
    std::fs::write(
        globbed.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(derived(globbed.path()), Ok(Derived::default()));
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

/// The refusal of a `host` declared with what cannot stand beside it, and
/// its way out.
const WAY_OUT: &str = "`host`, which is `command-line`, `release-tool` or `tool` and alone but \
                       for the command line's `libraries`; a tool a machine's test runs \
                       declares `tested_on_machines = true` beside it, and a program an image \
                       may carry declares `role` instead";

/// Requirement: a program of the build host declares `host` alone -- a tool
/// a machine's test runs `tested_on_machines` beside it -- and any other
/// combination is refused naming its package and the way out. Technique:
/// one breaker per refusal, on a workspace of one member, and the two forms
/// it takes. Oracle: the derivation's contract, as this file's
/// documentation states it.
#[test]
fn a_program_of_the_host_declared_otherwise_is_refused_with_the_way_out() {
    for (declared, binary, refused) in [
        ("host = \"server\"\n", true, WAY_OUT),
        (
            "host = \"tool\"\ntested_on_machines = true\ncarried = false\n",
            true,
            WAY_OUT,
        ),
        (
            "host = \"command-line\"\ntested_on_machines = true\n",
            true,
            WAY_OUT,
        ),
        (
            "host = \"release-tool\"\ntested_on_machines = true\n",
            true,
            WAY_OUT,
        ),
        ("host = \"tool\"\nrole = \"service\"\n", true, WAY_OUT),
        (
            "host = \"tool\"\ntested_on_machines = \"yes\"\n",
            true,
            "`tested_on_machines`, which is true or false",
        ),
        (
            "host = \"tool\"\ntested_on_machines = true\n",
            false,
            "declares a program and builds none",
        ),
    ] {
        let workspace = tempfile_workspace(declared, binary);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
        assert!(why.starts_with("atomos-a "), "{why}");
    }
    for host in ["tool", "release-tool"] {
        let build_host = tempfile_workspace(&format!("host = \"{host}\"\n"), true);
        assert_eq!(derived(build_host.path()), Ok(Derived::default()), "{host}");
    }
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
        ("host = \"tool\"\nlibraries = [\"libc.so.6\"]\n", WAY_OUT),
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
            linkage: BTreeMap::from([("atomos-a".to_owned(), libraries)]),
            ..Derived::default()
        })
    );
    let uncarried = tempfile_workspace(
        "role = \"app\"\ncarried = false\nset = \"utilities\"\n",
        true,
    );
    let derived_uncarried = derived(uncarried.path()).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(derived_uncarried.linkage, BTreeMap::new());
    assert_eq!(
        derived_uncarried.programs["atomos-a"].reach,
        Reach::BuiltOnly
    );
}

/// Verifies: REQ-BUILD-15. Technique: partition. Oracle: the release's own
/// sets.
///
/// Verifies: REQ-TPM-11. Technique: partition. Oracle: specification.
///
/// The half of the requirement a declaration holds: no program a release
/// ships but those that ask the TPM themselves -- the device signer, the
/// keyring, which opens the vault's seal through it (D-20261223-0242), and
/// the update, which keeps its floor and its brake's anchor there
/// (decision 0078 as amended 2026-12-26) -- and the test's stand-in for
/// Setup, which no machine's image carries, declares a shared object of
/// the TPM Software Stack -- the breaker, a shipped row that names one,
/// refused naming its package and the three; no other row of the table
/// names one, and the keyring's and the update's do. Each one's own
/// linkage is held by the release's bytes (`tests/qemu/linked.rs` of
/// atomos-cli) once an image carries it, since a carried program without
/// `libraries` is refused.
#[test]
fn no_program_but_those_that_ask_the_tpm_declares_the_tpm_software_stack() {
    let breaker = tempfile_workspace(
        "role = \"service\"\nlibraries = [\"libc.so.6\", \"libtss2-esys.so.0\"]\n",
        true,
    );
    let why = derived(breaker.path()).expect_err("a shipped row naming the TSS");
    assert!(
        why.contains(
            "atomos-a declares the library `libtss2-esys.so.0`, of the TPM Software Stack, which \
             the programs that ask the TPM alone link, atomos-device-signer, atomos-keyring, \
             atomos-update (REQ-TPM-11)"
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
            library.starts_with(TPM_SOFTWARE_STACK) && !links_the_tpm(program)
        })
        .collect();
    assert_eq!(named, Vec::<(&str, &str)>::new());
    for asking in ["atomos-keyring", "atomos-update"] {
        let row = linkage(asking).unwrap_or_else(|| panic!("{asking} ships"));
        assert!(
            row.libraries
                .iter()
                .any(|library| library.starts_with(TPM_SOFTWARE_STACK)),
            "{row:?}"
        );
    }
}

/// Verifies: REQ-OBSERVE-6. Technique: partition. Oracle: specification.
///
/// The health watch declares Debian's C library and `libgcc_s` alone, no
/// TLS library, which the agent's shipper, `atomos-node`, declares; the
/// release's bytes are held to each row (`tests/qemu/linked.rs` of
/// atomos-cli).
#[test]
fn the_health_watch_declares_the_c_library_and_libgcc_s_alone() {
    let watch = linkage("atomos-node-health").expect("the health watch ships");
    assert_eq!(watch.libraries, ["libc.so.6", "libgcc_s.so.1"]);
    let shipper = linkage("atomos-node").expect("the shipper ships");
    assert!(shipper.libraries.contains(&"libssl.so.3"), "{shipper:?}");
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
            linkage: BTreeMap::from([("atomos-a".to_owned(), vec!["libc.so.6".to_owned()])]),
            ..Derived::default()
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
    let table = derived(utilities.path()).expect("an application of the Utilities");
    assert_eq!(
        table
            .programs
            .values()
            .map(|declared| declared.set)
            .collect::<Vec<_>>(),
        [Some(Set::Utilities)]
    );
}

/// Requirement: a tool of the host's is in the table, apart from the
/// programs and with no role, where its crate declares that a machine's test
/// runs it, and only there -- so that the effect stage builds it, and builds
/// no other tool (the coordinator's brief testedtools, 2026-12-26).
/// Technique: decision table over `tested_on_machines` -- declared true,
/// declared false, not declared -- on a workspace of one member. Oracle: the
/// derivation's contract, as this file's documentation states it, and the
/// shell's line of a tool, which names no directory.
#[test]
fn a_tool_is_in_the_table_where_a_machine_s_test_runs_it_and_only_there() {
    let tested = tempfile_workspace("host = \"tool\"\ntested_on_machines = true\n", true);
    let derived_tested = derived(tested.path());
    let tool = DeclaredTool {
        name: "atomos-a".to_owned(),
        package: "atomos-a".to_owned(),
        directory: "crates/atomos-a".to_owned(),
    };
    assert_eq!(
        derived_tested,
        Ok(Derived {
            tools: BTreeMap::from([("atomos-a".to_owned(), tool)]),
            ..Derived::default()
        })
    );
    let derived_tested = derived_tested.unwrap_or_default();
    assert_eq!(
        lines(&derived_tested).lines().last(),
        Some("atomos-a\tatomos-a\t-\trelease\ttested")
    );
    assert!(
        written(&derived_tested).contains(
            "pub const A: Tool = Tool {\n    name: \"atomos-a\",\n    package: \"atomos-a\",\n    \
             profile: \"release\",\n};\n\n/// Every tool of the build host's a machine's test \
             runs, by name.\npub const TESTED_TOOLS: &[Tool] = &[\n    A,\n];\n"
        ),
        "{}",
        written(&derived_tested)
    );
    for declared in [
        "host = \"tool\"\ntested_on_machines = false\n",
        "host = \"tool\"\n",
    ] {
        let untested = tempfile_workspace(declared, true);
        let derived_untested = derived(untested.path());
        assert_eq!(derived_untested, Ok(Derived::default()), "{declared}");
        let derived_untested = derived_untested.unwrap_or_default();
        assert!(
            written(&derived_untested).ends_with("pub const TESTED_TOOLS: &[Tool] = &[\n];\n"),
            "{declared}"
        );
        assert!(
            lines(&derived_untested)
                .lines()
                .all(|line| line.starts_with('#')),
            "{declared}"
        );
    }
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
/// table is; a tool a machine's test runs likewise, among the tools alone.
/// Technique: equivalence classes. Oracle: the table.
#[test]
fn a_program_and_a_tested_tool_are_found_by_their_names() {
    for listed in PROGRAMS {
        assert_eq!(program(listed.name), Some(listed));
    }
    assert_eq!(program("atomos"), None, "the command line is the host's");
    assert_eq!(program("atomos-xtask"), None, "a tool is the host's");
    for listed in TESTED_TOOLS {
        assert_eq!(tested_tool(listed.name), Some(listed));
        assert_eq!(program(listed.name), None, "a tool is no program");
    }
    assert_eq!(
        tested_tool("atomos-hardware-harness").map(|tool| tool.package),
        Some("atomos-hardware-harness"),
        "the hardware harness, which a machine's test puts on its machine"
    );
    assert_eq!(
        tested_tool("atomos-xtask"),
        None,
        "a tool no machine's test runs"
    );
    assert_eq!(
        tested_tool("atomos-device-signer"),
        None,
        "a program is no tool"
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
                .programs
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
