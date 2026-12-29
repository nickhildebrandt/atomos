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
//! `role`, a program of atomos's an image may carry, with its facts. The
//! command line is in the table too, as a release ships it beside the
//! programs an image carries (roadmap M0.298). A tool
//! a machine's test runs declares `tested_on_machines = true` beside its
//! `host`, and is in the table apart from the programs, with no role. A
//! binary that declares neither, a fact of no known key or form and a need
//! on no program are refused, each said with its package. Whether a
//! program answers `--version` by `atomos-version` (decision 0068) has one
//! judge, the repository's rule C-MANIFEST-1, which reads a desktop
//! program's start to the kit's application as well; the table does not
//! ask it again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_cargo_workspace::manifest::{self, Fact, Manifest};
use atomos_programs::{
    Act, Area, COMMAND_LINES, COMPONENTS, Change, Datum, PROGRAMS, Reach, Role, Session, Set,
    TESTED_TOOLS, beside, closure, commands_of, constant, desktop, every_image, program,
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
#[expect(
    clippy::struct_excessive_bools,
    reason = "a program's declared facts, each said in its manifest or not: the desktop's, the Management Plane's, undumpable, opening beneath its root"
)]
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
    recommends: Vec<String>,
    command: Option<DeclaredCommand>,
    packages: Vec<String>,
    opens: Vec<String>,
    reach: Reach,
    preview: Option<String>,
    plane: bool,
    profile: String,
    undumpable: bool,
    opens_beneath: bool,
    session: Option<Session>,
    /// What it is, as its desktop entry says, where a project names it
    /// ([`nameable`]); none for every other program.
    help: Option<String>,
    acts: Vec<Act>,
    changes: Vec<Change>,
}

/// What a command declares of itself to the command line
/// ([`atomos_programs::Command`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DeclaredCommand {
    noun: Option<(String, Area)>,
    summary: String,
    names: Vec<String>,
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

/// What a package's one binary is, as it declares it: a program an image
/// may carry, a tool of the host's a machine's test runs, the command line
/// a release installs, or a program of the host's alone, in no table.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Declaration {
    Program(Box<Declared>),
    TestedTool(DeclaredTool),
    CommandLine,
    Host,
}

/// What the workspace's manifests declare: its programs an image may
/// carry, its tools a machine's test runs and the command lines a release
/// installs -- each its package --, each by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Derived {
    programs: BTreeMap<String, Declared>,
    tools: BTreeMap<String, DeclaredTool>,
    command_lines: BTreeMap<String, String>,
}

/// The cargo profile a program declares none of is built with, and every
/// tool a machine's test runs.
const RELEASE: &str = "release";

/// The facts a program's crate may declare. `serves` and `waits` -- the
/// names within atomos's namespace or a standard's it serves beside its
/// identifier, each written whole, and the programs no image carries yet
/// that it does without, each with the roadmap row that lays it -- are the
/// rule of §5's "Shipping"'s (`atomos-conformance`'s provision), which
/// reads them with the code; the table carries neither.
const FACTS: [&str; 26] = [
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
    "preview",
    "plane",
    "profile",
    "licence",
    "opens_beneath",
    "serves",
    "waits",
    "undumpable",
    "session",
    "acts",
    "changes",
    "recommends",
    "noun",
    "area",
    "summary",
    "names",
];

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
        return hosted(package, directory, name, &host, &keys, tested);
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
    let recommends = texts("recommends")?;
    let command = command_of(
        package,
        role,
        (text("noun")?, text("area")?, text("summary")?),
        texts("names")?,
    )?;
    texts("serves")?;
    if !matches!(facts.get("waits"), None | Some(Fact::Pairs(_))) {
        return Err(format!(
            "{package} declares `waits`, which is a table of programs' rows"
        ));
    }
    let data = words(package, "data", &texts("data")?, &Datum::ALL, Datum::word)?;
    let acts = words(package, "acts", &texts("acts")?, &Act::ALL, Act::word)?;
    let changes = words(
        package,
        "changes",
        &texts("changes")?,
        &Change::ALL,
        Change::word,
    )?;
    let identifier = text("identifier")?;
    if let Some(identifier) = &identifier {
        within_the_namespace(package, identifier)?;
    }
    let set = set_of(package, text("set")?)?;
    let session = session_of(package, role, text("session")?)?;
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
        recommends,
        command,
        packages: texts("packages")?,
        opens: Vec::new(),
        reach: reach(package, carried, tested)?,
        preview,
        plane: truth("plane", false)?,
        profile: text("profile")?.unwrap_or_else(|| RELEASE.to_owned()),
        undumpable: truth("undumpable", false)?,
        opens_beneath: truth("opens_beneath", false)?,
        session,
        help: None,
        acts,
        changes,
    };
    held_to_its_set(package, declared)
        .and_then(|declared| held_to_its_command(package, declared))
        .map(|declared| Declaration::Program(Box::new(declared)))
}

/// What `package`, of the role `role`, declares of itself to the command
/// line -- its noun, its area and its summary, and the names it answers
/// to -- where it is a command; or why it is refused: a command says what
/// it does and is reached by a noun with its area, by names, or by both,
/// and no other program declares any of it.
fn command_of(
    package: &str,
    role: Role,
    (noun, area, summary): (Option<String>, Option<String>, Option<String>),
    names: Vec<String>,
) -> Result<Option<DeclaredCommand>, String> {
    if role != Role::Command {
        return match [
            noun.is_some(),
            area.is_some(),
            summary.is_some(),
            !names.is_empty(),
        ] {
            [false, false, false, false] => Ok(None),
            _ => Err(format!(
                "{package} declares `noun`, `area`, `summary` or `names`, which only a command has"
            )),
        };
    }
    let summary = summary.filter(|summary| phrase(summary)).ok_or_else(|| {
        format!(
            "{package} builds a command, which declares its `summary`: one phrase, \
                 capitalised, with no full stop"
        )
    })?;
    let noun = match (noun, area) {
        (None, None) => None,
        (Some(noun), Some(area)) => {
            if !noun_word(&noun) {
                return Err(format!(
                    "{package} declares the noun `{noun}`, which is lower-case words joined by \
                     single hyphens"
                ));
            }
            let area = Area::ALL
                .into_iter()
                .find(|known| known.word() == area)
                .ok_or_else(|| {
                    format!(
                        "{package} declares the area `{area}`, of none known: {}",
                        Area::ALL.map(Area::word).join(", ")
                    )
                })?;
            Some((noun, area))
        }
        _ => {
            return Err(format!(
                "{package} declares a `noun` and an `area` together, or neither"
            ));
        }
    };
    if let Some(name) = names.iter().find(|name| !path_component(name)) {
        return Err(format!(
            "{package} declares the name `{name}`, which is one part of a path"
        ));
    }
    if let Some((at, name)) = names
        .iter()
        .enumerate()
        .find(|(at, name)| names[..*at].contains(name))
    {
        return Err(format!(
            "{package} declares the name `{name}` twice, the second at {}",
            at + 1
        ));
    }
    if noun.is_none() && names.is_empty() {
        return Err(format!(
            "{package} builds a command, which is reached by its `noun` and `area`, by its \
             `names`, or by both"
        ));
    }
    Ok(Some(DeclaredCommand {
        noun,
        summary,
        names,
    }))
}

/// Whether `text` is a phrase as an option's help is written (0409 point
/// 10): it begins with a capital and ends with no full stop.
fn phrase(text: &str) -> bool {
    text.starts_with(|character: char| character.is_ascii_uppercase()) && !text.ends_with('.')
}

/// Whether `text` is a noun of the command line: lower-case letters and
/// digits in words joined by single hyphens, the first beginning with a
/// letter, as the ruled tree's nouns are (`database-cluster`).
fn noun_word(text: &str) -> bool {
    text.starts_with(|character: char| character.is_ascii_lowercase())
        && text.split('-').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        })
}

/// Whether `text` is one part of a path, as a name in `/usr/bin` is:
/// printable ASCII, no `/`, and neither `.` nor `..`.
fn path_component(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && text
            .chars()
            .all(|character| character.is_ascii_graphic() && character != '/')
}

/// `declared`, where a command carries no data beside its binary -- no
/// desktop entry, no icons, no catalogue, no settings schema: decision
/// 0409 point 11's English command line reads none -- and is no part of
/// every desktop session, and where only an app recommends commands; or
/// why `package` is refused.
fn held_to_its_command(package: &str, declared: Declared) -> Result<Declared, String> {
    if declared.role != Role::App && !declared.recommends.is_empty() {
        return Err(format!(
            "{package} declares `recommends`, which only an app has: the commands of its \
             functions"
        ));
    }
    if declared.role == Role::Command && (!declared.data.is_empty() || declared.desktop) {
        return Err(format!(
            "{package} builds a command, which carries no `data` and is no part of every \
             `desktop`: an app recommends it, or an image will name it alone in `components`"
        ));
    }
    Ok(declared)
}

/// What `package`, of the crate at `directory`, declares its one binary
/// `name` is where it declares the `host` it is a program of, its facts
/// named by `keys` (a `licence` beside it apart): the command line, which
/// a release installs and so is in the table (roadmap M0.298), or a tool
/// the release is made with, alone; or a tool, alone or with
/// `tested_on_machines`, and a tool a machine's test runs where `tested`
/// says so. Or why the declaration is refused, with the way out.
fn hosted(
    package: &str,
    directory: &str,
    name: &str,
    host: &str,
    keys: &[&str],
    tested: bool,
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
                Declaration::Host
            })
        }
        "command-line" if keys == ["host"] => Ok(Declaration::CommandLine),
        "release-tool" if keys == ["host"] => Ok(Declaration::Host),
        _ => Err(format!(
            "{package} declares `host`, which is `command-line`, `release-tool` or `tool` and \
             alone; a tool a machine's test runs declares `tested_on_machines = true` beside \
             it, and a program an image may carry declares `role` instead"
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

/// The session `word` names, as `package` of `role` declares it, or why
/// it is refused: an application runs in a person's session.
fn session_of(package: &str, role: Role, word: Option<String>) -> Result<Option<Session>, String> {
    let Some(word) = word else {
        return Ok(None);
    };
    let session = Session::ALL
        .into_iter()
        .find(|session| session.word() == word)
        .ok_or_else(|| {
            format!("{package} declares the session `{word}`, which is `persons` or `outside`")
        })?;
    if role == Role::App && session == Session::Outside {
        return Err(format!(
            "{package} builds an application, which runs in a person's session"
        ));
    }
    Ok(Some(session))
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

/// The members of the closed list `all` that `package`'s `key` names by
/// their words, in the list's order; or why the words are refused: one of
/// no member, or out of the list's order, or twice.
fn words<T: Copy>(
    package: &str,
    key: &str,
    named: &[String],
    all: &[T],
    word: fn(T) -> &'static str,
) -> Result<Vec<T>, String> {
    if let Some(unknown) = named
        .iter()
        .find(|named| !all.iter().any(|member| word(*member) == named.as_str()))
    {
        return Err(format!(
            "{package} declares the {key} `{unknown}`, of none known"
        ));
    }
    let members: Vec<T> = all
        .iter()
        .copied()
        .filter(|member| named.iter().any(|named| named == word(*member)))
        .collect();
    if named
        .iter()
        .map(String::as_str)
        .ne(members.iter().map(|member| word(*member)))
    {
        let known: Vec<&str> = all.iter().map(|member| word(*member)).collect();
        return Err(format!(
            "{package} declares `{key}` out of its order or twice: {}",
            known.join(", ")
        ));
    }
    Ok(members)
}

/// Every program, tested tool and command line the workspace at `root`
/// builds, by name, or the first refusal.
fn derived(root: &Path) -> Result<Derived, String> {
    let workspace = read(&root.join("Cargo.toml"));
    let members = atomos_cargo_workspace::members::found(root, &workspace)
        .map_err(|why| format!("the members: {}", atomos_error::said(&why)))?;
    let mut programs = BTreeMap::new();
    let mut tools = BTreeMap::new();
    let mut command_lines = BTreeMap::new();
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
                Declaration::Program(mut declared) => {
                    declared.opens = opened(&directory, &declared)?;
                    declared.help = helped(&directory, &declared)?;
                    programs.insert(name.clone(), *declared);
                }
                Declaration::TestedTool(declared) => {
                    tools.insert(name.clone(), declared);
                }
                Declaration::CommandLine => {
                    command_lines.insert(name.clone(), package.clone());
                }
                Declaration::Host => {}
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
    held_to_the_commands(&programs)?;
    Ok(Derived {
        programs,
        tools,
        command_lines,
    })
}

/// Whether the edges into and out of the commands of `programs` hold: an
/// app recommends commands alone, and nothing needs one -- the one edge to
/// a command is an app's recommendation or an image's `components`
/// (decision 0409 point 7) --; a command needs no app, whose window it
/// never drives (point 3); and no helper a command starts is one the
/// Desktop root takes: an image without a desktop lays the command with
/// its helpers from beside the command line, where the release ships every
/// program in one place (decision 0069). Or the first that does not.
fn held_to_the_commands(programs: &BTreeMap<String, Declared>) -> Result<(), String> {
    let is_command = |name: &str| {
        programs
            .get(name)
            .is_some_and(|known| known.role == Role::Command)
    };
    for declared in programs.values() {
        if let Some(recommended) = declared.recommends.iter().find(|name| !is_command(name)) {
            return Err(format!(
                "{} recommends {recommended}, which is no command of atomos's",
                declared.name
            ));
        }
        if let Some(need) = declared.needs.iter().find(|need| is_command(need)) {
            return Err(format!(
                "{} needs {need}, a command: an app recommends a command, and an image will name \
                 one alone in `components`",
                declared.name
            ));
        }
        if declared.role == Role::Command
            && let Some(app) = declared
                .needs
                .iter()
                .find(|need| programs[need.as_str()].role == Role::App)
        {
            return Err(format!(
                "{} needs {app}, an app: a command never drives a window (decision 0409 point 3)",
                declared.name
            ));
        }
    }
    held_to_one_name(programs)?;
    let desktop = desktop_taken(programs);
    for declared in programs
        .values()
        .filter(|declared| declared.role == Role::Command)
    {
        let mut open: Vec<&str> = declared.needs.iter().map(String::as_str).collect();
        let mut walked: Vec<&str> = Vec::new();
        while let Some(name) = open.pop() {
            let need = &programs[name];
            if need.role == Role::Service || walked.contains(&name) {
                continue;
            }
            walked.push(name);
            if desktop.contains(&name) {
                return Err(format!(
                    "{} starts {name}, which the Desktop root takes: a command and what it starts \
                     are shipped beside the command line, every program in one place",
                    declared.name
                ));
            }
            open.extend(need.needs.iter().map(String::as_str));
        }
    }
    Ok(())
}

/// Whether each word `atomos` reaches a command by is one command's, and
/// each name in `/usr/bin` one program's: an app's own file or one
/// command's name -- a second would replace the first in the image.
fn held_to_one_name(programs: &BTreeMap<String, Declared>) -> Result<(), String> {
    let mut nouns: BTreeMap<&str, &str> = BTreeMap::new();
    let mut names: BTreeMap<&str, &str> = programs
        .values()
        .filter(|declared| declared.role == Role::App)
        .map(|declared| (declared.name.as_str(), declared.name.as_str()))
        .collect();
    for declared in programs.values() {
        let Some(command) = &declared.command else {
            continue;
        };
        if let Some((noun, _)) = &command.noun
            && let Some(holder) = nouns.insert(noun, &declared.name)
        {
            return Err(format!(
                "{} is `atomos {noun}`, which {holder} is already: one noun reaches one program",
                declared.name
            ));
        }
        for name in &command.names {
            if let Some(holder) = names.insert(name, &declared.name) {
                return Err(format!(
                    "{} names {name}, which is {holder}'s in /usr/bin already: one name is one \
                     program's",
                    declared.name
                ));
            }
        }
    }
    Ok(())
}

/// The programs the Desktop root takes, by name: the closure, along the
/// need edges, of the services it takes (`desktop`) and its apps.
fn desktop_taken(programs: &BTreeMap<String, Declared>) -> Vec<&str> {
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
    desktop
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
/// says -- its `Name` and its `Comment` of the `[Desktop Entry]` group, read
/// by the one reader of key files ([`atomos_desktop_entry::keyfile`]) --,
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
    let entry = atomos_desktop_entry::keyfile::read(&entry).map_err(|error| {
        format!(
            "{}'s desktop entry is no key file: {}",
            declared.package,
            atomos_error::said(&error)
        )
    })?;
    let said = |key: &str| {
        entry.string("Desktop Entry", key).map_err(|error| {
            format!(
                "{}'s desktop entry says its `{key}` malformed: {}",
                declared.package,
                atomos_error::said(&error)
            )
        })
    };
    match (said("Name")?, said("Comment")?) {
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

/// A program's identifier as the table writes it: built from the
/// namespace, as every name of atomos's own is (decision 0319), of its
/// parts after the reverse domain; `None` where it declares none.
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

/// The table's imports: the types a program's facts name, `Act` and
/// `Change` only where one names them.
fn imports(programs: &BTreeMap<String, Declared>) -> String {
    let acting = programs.values().any(|declared| !declared.acts.is_empty());
    let changing = programs
        .values()
        .any(|declared| !declared.changes.is_empty());
    format!(
        "use crate::{{{}Application, {}CommandLine, Datum, Program, Reach, Role, Set, Tool}};\n",
        if acting { "Act, " } else { "" },
        if changing { "Change, " } else { "" },
    )
}

/// The members of one of a program's closed lists, each as its variant's
/// path below `prefix`, a comma between.
fn listed<T: std::fmt::Debug>(members: &[T], prefix: &str) -> String {
    members
        .iter()
        .map(|member| format!("{prefix}{member:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Each of `items` as `each` writes it, joined by commas: a list's
/// entries in the table's text.
fn joined<T>(items: &[T], each: impl Fn(&T) -> String) -> String {
    items.iter().map(each).collect::<Vec<_>>().join(", ")
}

/// The table's text, of what the workspace declares.
fn written(derived: &Derived) -> String {
    let Derived {
        programs,
        tools,
        command_lines,
    } = derived;
    let mut text = String::from(
        "// SPDX-License-Identifier: Apache-2.0\n\n\
         //! The table, derived from every workspace member's\n\
         //! `[package.metadata.atomos]` and @generated by `tests/table.rs`,\n\
         //! written again by it under `ATOMOS_BLESS=1`: never edited by hand.\n\n",
    );
    text.push_str(&imports(programs));
    for declared in programs.values() {
        let role = match declared.role {
            Role::Service => "Service",
            Role::Helper => "Helper",
            Role::App => "App",
            Role::Command => "Command",
        };
        let identifier = identifier_written(declared.identifier.as_deref());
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
    recommends: &[{recommends}],
    command: {command},
    packages: &[{packages}],
    \
             opens: &[{opens}],
    reach: Reach::{reach:?},
    \
             preview: {preview},
    plane: {plane},
    profile: {profile:?},
    undumpable: {undumpable},
    opens_beneath: {opens_beneath},
    session: {session},
    acts: &[{acts}],
    changes: &[{changes}],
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
            needs = joined(&declared.needs, |need| format!("&{}", constant(need))),
            recommends = joined(&declared.recommends, |command| format!(
                "&{}",
                constant(command)
            )),
            command = declared
                .command
                .as_ref()
                .map_or_else(|| "None".to_owned(), command_written),
            packages = joined(&declared.packages, |package| format!("{package:?}")),
            opens = joined(&declared.opens, |media_type| format!("{media_type:?}")),
            data = joined(&declared.data, |kind| format!("Datum::{kind:?}")),
            reach = declared.reach,
            preview = declared
                .preview
                .as_ref()
                .map_or_else(|| "None".to_owned(), |row| format!("Some({row:?})")),
            plane = declared.plane,
            profile = declared.profile,
            undumpable = declared.undumpable,
            opens_beneath = declared.opens_beneath,
            session = declared.session.map_or_else(
                || "None".to_owned(),
                |session| format!("Some(crate::Session::{session:?})")
            ),
            acts = listed(&declared.acts, "Act::"),
            changes = listed(&declared.changes, "Change::"),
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
    components_written(&mut text, programs);
    written_command_lines(&mut text, command_lines);
    written_tools(&mut text, tools);
    text
}

/// A command's row of the table, as the table writes it.
fn command_written(command: &DeclaredCommand) -> String {
    let noun = command.noun.as_ref().map_or_else(
        || "None".to_owned(),
        |(noun, area)| format!("Some(({noun:?}, crate::Area::{area:?}))"),
    );
    let names: Vec<String> = command
        .names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect();
    format!(
        "Some(crate::Command {{\n        noun: {noun},\n        summary: {:?},\n        \
         names: &[{}],\n    }})",
        command.summary,
        names.join(", ")
    )
}

/// The list of the components an image file names, after `text`'s list of
/// the applications: every command an image carries, by its word and with
/// its summary ([`atomos_programs::COMPONENTS`]).
fn components_written(text: &mut String, programs: &BTreeMap<String, Declared>) {
    text.push_str(
        "];\n\n\
         /// The components an image file will name in `components`, in the\n\
         /// table's order: every command an image carries, by its word and with\n\
         /// its summary -- the one list of them.\n\
         pub const COMPONENTS: &[crate::Component] = &[\n",
    );
    for declared in programs
        .values()
        .filter(|declared| nameable_alone(declared))
    {
        let _ = writeln!(
            text,
            "    crate::Component {{\n        word: {:?},\n        help: {:?},\n        \
             program: &{},\n    }},",
            word(declared),
            declared
                .command
                .as_ref()
                .map_or("", |command| command.summary.as_str()),
            constant(&declared.name)
        );
    }
    text.push_str("];\n");
}

/// Whether an image file names `declared` in `components`: a command an
/// image carries (decision 0409 point 7).
fn nameable_alone(declared: &Declared) -> bool {
    declared.reach == Reach::Carried && declared.role == Role::Command
}

/// The table's part of the command lines a release installs,
/// `command_lines` -- each name with its package --, written after the
/// programs' to `text`.
fn written_command_lines(text: &mut String, command_lines: &BTreeMap<String, String>) {
    text.push_str(
        "\n/// Every command line a release installs, by name.\n\
         pub const COMMAND_LINES: &[CommandLine] = &[\n",
    );
    for (name, package) in command_lines {
        let _ = writeln!(
            text,
            "    CommandLine {{\n        name: {name:?},\n        package: {package:?},\n    }},"
        );
    }
    text.push_str("];\n");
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
    let desktop = desktop_taken(programs);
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
        programs,
        tools,
        command_lines,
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
        assert_eq!(program.opens_beneath, declared.opens_beneath);
        assert_eq!(program.session, declared.session);
        assert_eq!(program.acts, declared.acts.as_slice());
        assert_eq!(program.changes, declared.changes.as_slice());
        assert_eq!(
            program
                .needs
                .iter()
                .map(|need| need.name)
                .collect::<Vec<_>>(),
            declared.needs
        );
        assert_eq!(
            program
                .recommends
                .iter()
                .map(|command| command.name)
                .collect::<Vec<_>>(),
            declared.recommends
        );
        assert_eq!(
            program.command.map(|command| (
                command.noun.map(|(noun, area)| (noun.to_owned(), area)),
                command.summary.to_owned(),
                command
                    .names
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>()
            )),
            declared
                .command
                .clone()
                .map(|command| (command.noun, command.summary, command.names))
        );
        assert_eq!(program.packages, declared.packages.as_slice());
        assert_eq!(program.set, declared.set);
        assert_eq!(program.opens, declared.opens.as_slice());
    }
    assert_eq!(
        COMMAND_LINES
            .iter()
            .map(|command| (command.name, command.package))
            .collect::<Vec<_>>(),
        command_lines
            .iter()
            .map(|(name, package)| (name.as_str(), package.as_str()))
            .collect::<Vec<_>>()
    );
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
            Role::Command => "/usr/libexec/atomos/commands",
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
        // A command is a command's row, and nothing else is; an app an
        // image carries brings only commands an image carries.
        assert_eq!(
            program.role == Role::Command,
            program.command.is_some(),
            "{program:?}"
        );
        if program.carried() {
            assert!(
                program
                    .recommends
                    .iter()
                    .all(|command| command.carried() && command.role == Role::Command),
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
        ("role = \"service\"\nplane = true\n", true),
        ("role = \"service\"\nplane = false\n", false),
        ("role = \"service\"\n", false),
    ] {
        let workspace = tempfile_workspace(declared, true);
        let programs = derived(workspace.path()).expect(declared);
        let program = &programs.programs["atomos-a"];
        assert_eq!(program.plane, plane, "{declared}");
        assert!(
            written(&programs).contains(&format!(
                "\n    reach: Reach::Carried,\n    preview: None,\n    plane: {plane},\n    profile: \"release\",\n"
            )),
            "{declared}"
        );
    }
}

/// One breaker per refusal of a crate's declaration: what its
/// `[package.metadata.atomos]` holds, whether it builds a binary, and a
/// part of what the refusal says.
const REFUSALS: [(&str, bool, &str); 44] = [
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
        "role = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\nneeds = [\"atomos-b\"]\n",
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
        "the data `menu`, of none known",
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
        "role = \"app\"\nopens_beneath = \"yes\"\n",
        true,
        "`opens_beneath`, which is true or false",
    ),
    (
        "role = \"app\"\nset = \"utilities\"\ntested_on_machines = true\n",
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
    (
        "role = \"service\"\nacts = [\"repair\"]\n",
        true,
        "the acts `repair`, of none known",
    ),
    (
        "role = \"service\"\nacts = [\"hot-spare\", \"self-healing\"]\n",
        true,
        "`acts` out of its order or twice",
    ),
    (
        "role = \"service\"\nchanges = [\"made-here\"]\n",
        true,
        "the changes `made-here`, of none known",
    ),
    (
        "role = \"service\"\nchanges = \"debt\"\n",
        true,
        "`changes`, which is strings",
    ),
    (
        "role = \"service\"\nnoun = \"pack\"\n",
        true,
        "declares `noun`, `area`, `summary` or `names`, which only a command has",
    ),
    (
        "role = \"command\"\nnoun = \"pack\"\narea = \"files\"\n",
        true,
        "builds a command, which declares its `summary`: one phrase, capitalised",
    ),
    (
        "role = \"command\"\nsummary = \"pack files\"\nnames = [\"pack\"]\n",
        true,
        "builds a command, which declares its `summary`",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files.\"\nnames = [\"pack\"]\n",
        true,
        "builds a command, which declares its `summary`",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnoun = \"pack\"\n",
        true,
        "declares a `noun` and an `area` together, or neither",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnoun = \"Pack\"\narea = \"files\"\n",
        true,
        "the noun `Pack`, which is lower-case words joined by single hyphens",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnoun = \"pack--it\"\narea = \"files\"\n",
        true,
        "the noun `pack--it`, which is lower-case words",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnoun = \"pack\"\narea = \"desk\"\n",
        true,
        "the area `desk`, of none known: project, fleet, state, this-machine, files",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnames = [\"bin/pack\"]\n",
        true,
        "the name `bin/pack`, which is one part of a path",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnames = [\"pack\", \"tar\", \"pack\"]\n",
        true,
        "the name `pack` twice, the second at 3",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\n",
        true,
        "is reached by its `noun` and `area`, by its `names`, or by both",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnames = [\"pack\"]\ndata = [\"catalogue\"]\n",
        true,
        "builds a command, which carries no `data` and is no part of every `desktop`",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnames = [\"pack\"]\ndesktop = true\n",
        true,
        "builds a command, which carries no `data` and is no part of every `desktop`",
    ),
    (
        "role = \"service\"\nrecommends = [\"atomos-b\"]\n",
        true,
        "declares `recommends`, which only an app has",
    ),
    (
        "role = \"command\"\nsummary = \"Pack files\"\nnames = \"pack\"\n",
        true,
        "`names`, which is strings",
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
const WAY_OUT: &str = "`host`, which is `command-line`, `release-tool` or `tool` and alone; a \
                       tool a machine's test runs declares `tested_on_machines = true` beside \
                       it, and a program an image may carry declares `role` instead";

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
    // The command line a release installs is in the table, by its package,
    // and is no program an image carries (roadmap M0.298).
    let installed = tempfile_workspace("host = \"command-line\"\n", true);
    assert_eq!(
        derived(installed.path()),
        Ok(Derived {
            command_lines: BTreeMap::from([("atomos-a".to_owned(), "atomos-a".to_owned())]),
            ..Derived::default()
        })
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
    assert_eq!(
        derived(conveyed.path()).map(|derived| derived.programs),
        Ok(BTreeMap::new())
    );
    let app = tempfile_workspace(
        "licence = \"GPL-3.0-or-later\"\nrole = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\n",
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
    let utilities = tempfile_workspace(
        "role = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\n",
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

/// Requirement: a program says where it runs by its manifest's `session`,
/// `persons` or `outside`, an application never outside, and the table
/// carries what it says (decision 0410 point 1). Technique: one breaker
/// per refusal, and each word. Oracle: `Session::ALL`.
#[test]
fn a_session_is_one_known_and_an_application_s_is_a_person_s() {
    for (declared, refused) in [
        (
            "role = \"service\"\nsession = \"system\"\n",
            "the session `system`, which is `persons` or `outside`",
        ),
        (
            "role = \"app\"\nset = \"utilities\"\nsession = \"outside\"\n",
            "builds an application, which runs in a person's session",
        ),
    ] {
        let workspace = tempfile_workspace(declared, true);
        let why = derived(workspace.path()).expect_err(declared);
        assert!(why.contains(refused), "{why}");
    }
    for session in Session::ALL {
        let workspace = tempfile_workspace(
            &format!("role = \"service\"\nsession = \"{}\"\n", session.word()),
            true,
        );
        let table = derived(workspace.path()).expect("a service that says where it runs");
        assert_eq!(
            table
                .programs
                .values()
                .map(|declared| declared.session)
                .collect::<Vec<_>>(),
            [Some(session)]
        );
        assert!(written(&table).contains(&format!("session: Some(crate::Session::{session:?})")));
    }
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
            programs: BTreeMap::new(),
            tools: BTreeMap::from([("atomos-a".to_owned(), tool)]),
            command_lines: BTreeMap::new(),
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
        "role = \"app\"\ndesktop = true\n",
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
         set = \"utilities\"\n",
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
    let unsaid = tempfile_workspace("role = \"app\"\nset = \"utilities\"\n", true);
    let why = derived(unsaid.path()).expect_err("an application with no entry");
    assert!(why.contains("carries no desktop entry"), "{why}");
}

/// Requirement: what an application a project names is said by its desktop
/// entry, read by the one reader of key files, or the table is not made
/// (the coordinator, 2026-12-27, ruling on Application's closed list).
/// Technique: equivalence classes of the entry. Oracle: the Desktop Entry
/// Specification's group and keys, and GLib's key file.
#[test]
fn an_application_whose_entry_says_not_what_it_is_is_refused_naming_its_package() {
    let named = tempfile_workspace(
        "role = \"app\"\nidentifier = \"de.ts13.atomos.A\"\ndata = [\"entry\"]\n\
         set = \"utilities\"\n",
        true,
    );
    let entry = named
        .path()
        .join("crates/atomos-a/data/de.ts13.atomos.A.desktop.in");
    for (text, refused) in [
        (
            "[Desktop Entry]\nName=A\n",
            "atomos-a is an application a project names, and its desktop entry says no `Name` and \
             `Comment` of what it is",
        ),
        (
            "Name=A\nComment=Do a thing\n",
            "atomos-a's desktop entry is no key file",
        ),
        (
            "[Desktop Entry]\nName=A\\q\nComment=Do a thing\n",
            "atomos-a's desktop entry says its `Name` malformed",
        ),
        (
            "[Desktop Action new]\nName=A\nComment=Do a thing\n",
            "atomos-a is an application a project names, and its desktop entry says no `Name` and \
             `Comment` of what it is",
        ),
    ] {
        std::fs::write(&entry, text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let why = derived(named.path()).expect_err(text);
        assert!(why.contains(refused), "{text:?}: {why}");
    }
}

/// A workspace of one member, `atomos-a`, declaring `declared` in
/// `[package.metadata.atomos]`, with the desktop entry of
/// `de.ts13.atomos.A`, and building `src/main.rs` where `binary` says so.
fn tempfile_workspace(declared: &str, binary: bool) -> Scratch {
    tempfile_members(&[("atomos-a", declared)], binary)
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

/// A workspace of `members`, each `(name, declared)`: a crate
/// `crates/<name>` of the package `name`, declaring `declared` in
/// `[package.metadata.atomos]` and building `src/main.rs`, with the desktop
/// entry of `de.ts13.atomos.A` an app a project names reads.
fn tempfile_members(members: &[(&str, &str)], binary: bool) -> Scratch {
    let scratch = Scratch::new();
    let listed: Vec<String> = members
        .iter()
        .map(|(name, _)| format!("\"crates/{name}\""))
        .collect();
    std::fs::write(
        scratch.path().join("Cargo.toml"),
        format!("[workspace]\nmembers = [{}]\n", listed.join(", ")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, declared) in members {
        let member = scratch.path().join("crates").join(name);
        std::fs::create_dir_all(member.join("src"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(
            member.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\n\n[package.metadata.atomos]\n{declared}\n"),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The desktop entry an application a project names says what it is
        // by: read where the manifest declares the identifier and the entry.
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
    }
    scratch
}

/// An app of the Utilities a project names, as a manifest of the cases
/// declares it, recommending `recommends` and needing `needs`.
fn app(recommends: &str, needs: &str) -> String {
    format!(
        "role = \"app\"\nset = \"utilities\"\nidentifier = \"de.ts13.atomos.A\"\n\
         data = [\"entry\"]\nrecommends = [{recommends}]\nneeds = [{needs}]\n"
    )
}

/// A command of the cases, `atomos pack`, typed as `pack` too, needing
/// `needs`.
fn command(needs: &str) -> String {
    format!(
        "role = \"command\"\nnoun = \"pack\"\narea = \"files\"\nsummary = \"Pack files into \
         an archive\"\nnames = [\"pack\"]\nneeds = [{needs}]\n"
    )
}

/// Requirement: a command is a row of the one table with its noun, its
/// area, its summary and its names; an app recommends it, which the table
/// writes as the app's edge; and an image file names it alone by the one
/// list of components the table writes (decision 0409 point 7).
/// Technique: a workspace of an app and the command it recommends, the
/// table written of it. Oracle: the manifests, as written.
#[test]
fn a_command_an_app_recommends_is_its_row_and_a_component_an_image_names() {
    let workspace = tempfile_members(
        &[
            ("atomos-a", &app("\"atomos-pack\"", "")),
            ("atomos-pack", &command("")),
        ],
        true,
    );
    let made = derived(workspace.path()).unwrap_or_else(|why| panic!("{why}"));
    let text = written(&made);
    assert!(
        text.contains("    needs: &[],\n    recommends: &[&PACK],\n    command: None,\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "    role: Role::Command,\n    path: \"/usr/libexec/atomos/commands/atomos-pack\",\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "    command: Some(crate::Command {\n        noun: Some((\"pack\", \
             crate::Area::Files)),\n        summary: \"Pack files into an archive\",\n        \
             names: &[\"pack\"],\n    }),\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "pub const COMPONENTS: &[crate::Component] = &[\n    crate::Component {\n        \
             word: \"pack\",\n        help: \"Pack files into an archive\",\n        program: \
             &PACK,\n    },\n];\n"
        ),
        "{text}"
    );
    assert!(
        lines(&made)
            .contains("atomos-pack\tatomos-pack\tusr/libexec/atomos/commands\trelease\tbeside\n"),
        "{}",
        lines(&made)
    );
    // A command no image carries yet is no component an image names.
    let uncarried = tempfile_members(
        &[("atomos-pack", &format!("carried = false\n{}", command("")))],
        true,
    );
    let made = derived(uncarried.path()).unwrap_or_else(|why| panic!("{why}"));
    assert!(
        written(&made).contains("pub const COMPONENTS: &[crate::Component] = &[\n];\n"),
        "{}",
        written(&made)
    );
}

/// Requirement: the one edge to a command is an app's recommendation, a
/// command drives no window, and what a command starts is shipped in one
/// place with it, never the Desktop root's (decision 0409 points 3 and 7,
/// decision 0069). Technique: one breaker per refusal, on a workspace of
/// the programs it relates. Oracle: the rules, as `held_to_the_commands`'
/// documentation states them.
#[test]
fn an_edge_a_command_cannot_have_is_refused_naming_both_ends() {
    for (members, refused) in [
        (
            vec![
                ("atomos-a", app("\"atomos-b\"", "")),
                ("atomos-b", "role = \"service\"\n".to_owned()),
            ],
            "atomos-a recommends atomos-b, which is no command of atomos's",
        ),
        (
            vec![
                (
                    "atomos-b",
                    "role = \"service\"\nneeds = [\"atomos-pack\"]\n".to_owned(),
                ),
                ("atomos-pack", command("")),
            ],
            "atomos-b needs atomos-pack, a command: an app recommends a command",
        ),
        (
            vec![
                ("atomos-a", app("", "")),
                ("atomos-pack", command("\"atomos-a\"")),
            ],
            "atomos-pack needs atomos-a, an app: a command never drives a window",
        ),
        (
            vec![
                ("atomos-a", app("", "\"atomos-c\"")),
                ("atomos-c", "role = \"helper\"\n".to_owned()),
                (
                    "atomos-h",
                    "role = \"helper\"\nneeds = [\"atomos-c\"]\n".to_owned(),
                ),
                ("atomos-pack", command("\"atomos-h\"")),
            ],
            "atomos-pack starts atomos-c, which the Desktop root takes",
        ),
    ] {
        let named: Vec<(&str, &str)> = members
            .iter()
            .map(|(name, declared)| (*name, declared.as_str()))
            .collect();
        let workspace = tempfile_members(&named, true);
        let why = derived(workspace.path()).expect_err(refused);
        assert!(why.contains(refused), "{why}");
    }
    // A service a command asks is the machine's or the session's, which
    // its own root lays: the Desktop root's is no refusal, nor what it
    // starts, nor a helper of the command's that is nobody else's.
    let asking = tempfile_members(
        &[
            ("atomos-c", "role = \"helper\"\n"),
            ("atomos-h", "role = \"helper\"\n"),
            (
                "atomos-s",
                "role = \"service\"\ndesktop = true\nneeds = [\"atomos-c\"]\n",
            ),
            (
                "atomos-pack",
                &command("\"atomos-s\", \"atomos-h\", \"atomos-h\""),
            ),
        ],
        true,
    );
    assert!(derived(asking.path()).is_ok());
}

/// Requirement: one noun reaches one command, and one name in `/usr/bin`
/// is one program's -- an app's own file or one command's name -- since a
/// second would replace the first in the image (decision 0409 point 7,
/// CLI-174). Technique: one breaker per collision, and a passer of two
/// commands apart. Oracle: the rules, as `held_to_one_name`'s
/// documentation states them.
#[test]
fn a_noun_or_a_name_two_programs_would_share_is_refused_naming_both() {
    let other = |noun: &str, names: &str| {
        format!(
            "role = \"command\"\nnoun = \"{noun}\"\narea = \"files\"\nsummary = \"Zip files\"\n\
             names = [{names}]\n"
        )
    };
    for (members, refused) in [
        (
            vec![
                ("atomos-pack", command("")),
                ("atomos-zip", other("pack", "")),
            ],
            "atomos-zip is `atomos pack`, which atomos-pack is already: one noun reaches one \
             program",
        ),
        (
            vec![
                ("atomos-pack", command("")),
                ("atomos-zip", other("zip", "\"pack\"")),
            ],
            "atomos-zip names pack, which is atomos-pack's in /usr/bin already",
        ),
        (
            vec![
                ("atomos-a", app("", "")),
                ("atomos-zip", other("zip", "\"atomos-a\"")),
            ],
            "atomos-zip names atomos-a, which is atomos-a's in /usr/bin already",
        ),
    ] {
        let named: Vec<(&str, &str)> = members
            .iter()
            .map(|(name, declared)| (*name, declared.as_str()))
            .collect();
        let workspace = tempfile_members(&named, true);
        let why = derived(workspace.path()).expect_err(refused);
        assert!(why.contains(refused), "{why}");
    }
    let apart = tempfile_members(
        &[
            ("atomos-pack", &command("")),
            ("atomos-zip", &other("zip", "\"zip\"")),
        ],
        true,
    );
    assert!(derived(apart.path()).is_ok());
}

/// Requirement: every component an image names is a command an image
/// carries, by its program's word, with its summary; and the commands an
/// image carries of the table's are the closure of what it names and what
/// its apps recommend (decision 0409 point 7). Technique: invariants over
/// the table's lists. Oracle: the table's rows.
#[test]
fn every_component_is_a_carried_command_by_its_word() {
    for component in COMPONENTS {
        assert_eq!(component.program.role, Role::Command, "{component:?}");
        assert!(component.program.carried(), "{component:?}");
        assert_eq!(component.word, component.program.word().replace('-', "_"));
        assert_eq!(
            Some(component.help),
            component.program.command.map(|command| command.summary)
        );
    }
    let every: Vec<&atomos_programs::Program> = COMPONENTS
        .iter()
        .map(|component| component.program)
        .collect();
    let recommending: Vec<&atomos_programs::Program> = PROGRAMS
        .iter()
        .filter(|program| !program.recommends.is_empty())
        .collect();
    for carried in commands_of(every.iter().copied(), recommending, &[]) {
        assert!(carried.carried(), "{carried:?}");
    }
}
