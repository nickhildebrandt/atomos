// SPDX-License-Identifier: Apache-2.0

//! §8: an example that goes stale fails the build. Every YAML block a
//! page of `docs/` shows that is a machine's file is validated by the
//! `atomos` just built -- built every time, so that a program left from an
//! earlier checkout never validates the examples against code that is not
//! the code being committed -- in the project of its one machine: the
//! documentation's project (`docs/project/atomos.project.yaml`) cut to
//! that machine, or the project's file the page showed just before it,
//! where that one lists the machine. A fragment is no configuration; a
//! block that is the configuration of a single file, which no machine is
//! (Q-271), and the file of a machine the project has not, fail.
//!
//! An example is checked in full, its inputs included (Q-013): the files
//! the repository's own examples ship beside them, and what the module
//! pages' examples copy (`docs/modules/fixtures/`), are placed beside it.
//! Every choice a page leaves out is pasted where the refusal says, as it
//! proposes it, and the example validated again: a page shows what it is
//! about (decision 0100); anything else refused stays refused.
//!
//! Ported from the script's `check_documented_examples`, its Python's
//! regular expressions read line by line, as they matched.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::{BUILT_WITHIN, Said, Setting};

/// How long `atomos validate` may take over one example: a hung program's,
/// never a slow one's -- it reads one project.
const VALIDATED_WITHIN: std::time::Duration = std::time::Duration::from_mins(2);

/// The documentation's project, from the root.
const PROJECT: &str = "docs/project/atomos.project.yaml";

/// The fixtures the module pages' examples copy, from the root.
const FIXTURES: &str = "docs/modules/fixtures";

/// What a block of a page is to the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A machine's file, validated in `project`: its file's `text`, the
    /// file of the machine `machine`.
    Placed {
        /// The project it is validated in.
        project: String,
        /// The machine whose file it is.
        machine: String,
        /// The block.
        text: String,
    },
    /// The file of a machine the documentation's project has not.
    Unknown {
        /// The machine it names.
        machine: String,
    },
    /// The configuration of a single file, which no machine is.
    Single,
}

/// A block of a page the check reads, as the script's index named it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Example {
    /// The page, from `docs/`.
    pub page: String,
    /// The block's number among the page's YAML blocks, from nought.
    pub block: usize,
    /// The directory of its own it is placed in, below the extraction's.
    pub slug: String,
    /// What it is.
    pub kind: Kind,
}

/// The documentation's project read as the check cuts it: what comes
/// before its networks, its networks, what comes after them and before its
/// machines, and its machines, each list by its names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// The project's lines before its networks.
    head: String,
    /// The project's lines after its networks, up to its machines.
    tail: String,
    /// Each network, by its name, in the project's order.
    networks: Vec<(String, String)>,
    /// Each machine's entry, by its name, in the project's order.
    entries: Vec<(String, String)>,
}

/// `text` split before each line that starts a list's entry,
/// `  - name: <name>`, and each part that is such an entry by its name, its
/// text without its newlines around it; a name twice keeps its first place
/// and its last text.
fn listed_by_name(section: &str) -> Vec<(String, String)> {
    let text = format!("\n{section}");
    let mut parts = Vec::new();
    let mut start = 0;
    for (at, _) in text.match_indices('\n') {
        if text[at + 1..].starts_with("  - name: ") {
            parts.push(&text[start..at]);
            start = at + 1;
        }
    }
    parts.push(&text[start..]);
    let mut found: Vec<(String, String)> = Vec::new();
    for part in parts {
        let Some(name) = part
            .trim_start()
            .strip_prefix("- name: ")
            .and_then(first_word)
        else {
            continue;
        };
        let entry = part.trim_matches('\n').to_owned();
        match found.iter_mut().find(|(seen, _)| *seen == name) {
            Some((_, text)) => *text = entry,
            None => found.push((name.to_owned(), entry)),
        }
    }
    found
}

/// The word `text` starts with, up to its first white space: none where
/// it starts with white space or is empty.
fn first_word(text: &str) -> Option<&str> {
    let word = text.split(char::is_whitespace).next().unwrap_or_default();
    (!word.is_empty()).then_some(word)
}

impl Project {
    /// The project of the documentation's file `text`.
    #[must_use]
    pub fn read(text: &str) -> Self {
        let (shared, machines) = text.split_once("\nmachines:\n").unwrap_or((text, ""));
        let entries = listed_by_name(machines);
        let (head, section, tail) = match shared.split_once("\nnetworks:\n") {
            None => (shared, "", ""),
            Some((head, rest)) => {
                // The list of networks ends where a key of the project's own
                // begins.
                let end = rest.match_indices('\n').map(|(at, _)| at).find(|at| {
                    rest[at + 1..]
                        .chars()
                        .next()
                        .is_some_and(|next| !next.is_whitespace() && next != '#')
                });
                match end {
                    Some(end) => (head, &rest[..end], &rest[end..]),
                    None => (head, rest, ""),
                }
            }
        };
        Self {
            head: head.to_owned(),
            tail: tail.to_owned(),
            networks: listed_by_name(section),
            entries,
        }
    }

    /// Whether the project has a machine called `machine`.
    #[must_use]
    pub fn has(&self, machine: &str) -> bool {
        self.entries.iter().any(|(name, _)| name == machine)
    }

    /// The project of the one machine `called`, whose file is `block`: the
    /// project's own lines, the networks that machine's file says it is on,
    /// each as the project has it beside that machine alone, and its entry.
    #[must_use]
    pub fn of(&self, called: &str, block: &str) -> String {
        let joined = joined(block);
        let names = joined.as_deref().map_or_else(Vec::new, on);
        let provides = joined.as_deref().map_or_else(Vec::new, provided_by);
        let kept: Vec<String> = self
            .networks
            .iter()
            .filter(|(name, _)| names.contains(name))
            .map(|(name, entry)| as_its_project_has_it(entry, provides.contains(name)))
            .collect();
        let lists = if kept.is_empty() {
            String::new()
        } else {
            format!("\nnetworks:\n{}", kept.join("\n"))
        };
        let entry = self
            .entries
            .iter()
            .find(|(name, _)| name == called)
            .map_or("", |(_, entry)| entry.as_str());
        format!("{}{lists}{}\nmachines:\n{entry}\n", self.head, self.tail)
    }
}

/// The lines of a machine's file `block` under its `networks:` -- the
/// first line that is `networks:` alone -- as long as each is indented,
/// a comment or blank, each with its newline: none where it has no such
/// line.
fn joined(block: &str) -> Option<String> {
    let mut lines = block.split_inclusive('\n');
    lines.by_ref().find(|line| *line == "networks:\n")?;
    let mut text = String::new();
    for line in lines {
        let Some(content) = line.strip_suffix('\n') else {
            break;
        };
        let indented = content.starts_with([' ', '\t', '#']);
        let blank = content
            .chars()
            .all(|character| character == ' ' || character == '\t');
        if !(indented || blank) {
            break;
        }
        text.push_str(line);
    }
    Some(text)
}

/// The networks the lines `joined` of a machine's `networks` name: each
/// `- network: <name>` or `- name: <name>`.
fn on(joined: &str) -> Vec<String> {
    joined
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            line.strip_prefix("- network: ")
                .or_else(|| line.strip_prefix("- name: "))
                .and_then(first_word)
                .map(str::to_owned)
        })
        .collect()
}

/// The networks the lines `joined` of a machine's `networks` say it
/// provides: an attachment, `- network: <name>` alone on its line, whose
/// indented lines after it say `role: provider`.
fn provided_by(joined: &str) -> Vec<String> {
    let lines: Vec<&str> = joined.lines().collect();
    let mut provided = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(name) = line.trim_start().strip_prefix("- network: ") else {
            continue;
        };
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let attached = lines[at + 1..].iter().take_while(|line| {
            let unindented = line.trim_start_matches([' ', '\t']);
            unindented.is_empty()
                || (unindented.len() < line.len()
                    && !unindented.starts_with('-')
                    && !unindented.starts_with(char::is_whitespace))
        });
        if attached
            .into_iter()
            .any(|line| line.contains("role: provider"))
        {
            provided.push(name.to_owned());
        }
    }
    provided
}

/// A network of the documentation's project, its `entry`, as the project
/// has it beside the one machine a page shows, which `provides` it or
/// not: one without `internet` is the office's own, run by a machine of the
/// project -- where the page's machine does not run it, another does, and
/// the internet is not on it (`none`, D5) unless that machine's file routes
/// it out. What only that other machine serves on it -- names, isolation,
/// addresses handed out -- is its own to answer for, and left out (§11b).
fn as_its_project_has_it(entry: &str, provides: bool) -> String {
    if provides {
        return entry.to_owned();
    }
    let served = |line: &str| {
        line.strip_prefix("    ").is_some_and(|key| {
            ["subdomain:", "isolation:", "dhcp:"]
                .iter()
                .any(|served| key.starts_with(served))
        })
    };
    let kept: String = entry
        .split_inclusive('\n')
        .filter(|line| !served(line))
        .collect();
    let kept = kept.trim_end_matches('\n');
    if kept.lines().any(|line| line.starts_with("    internet:")) {
        return kept.to_owned();
    }
    format!("{kept}\n    internet: none")
}

/// The YAML blocks of a page's `text`: what stands between the end of each
/// line that opens a fence of YAML -- three backticks and the word `yaml`
/// -- and the next three backticks.
fn blocks(text: &str) -> Vec<&str> {
    const OPEN: &str = "```yaml\n";
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(open) = text[from..].find(OPEN) {
        let start = from + open + OPEN.len();
        let Some(close) = text[start..].find("```") else {
            break;
        };
        found.push(&text[start..start + close]);
        from = start + close + 3;
    }
    found
}

/// The machine whose file `block` is, as its first line names it --
/// `# <machine>.atomos.yaml` -- where it names one.
fn machine_of(block: &str) -> Option<&str> {
    let (first, _) = block.split_once('\n')?;
    let name = first.strip_prefix("# ")?.strip_suffix(".atomos.yaml")?;
    let mut characters = name.chars();
    let starts = characters
        .next()
        .is_some_and(|character| character.is_ascii_lowercase() || character.is_ascii_digit());
    let rest = characters.all(|character| {
        character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
    });
    (starts && rest).then_some(name)
}

/// The examples of the page `page`, from `docs/`, whose text is `text`,
/// read in the documentation's `project`: each machine's file placed in
/// its project, each machine the project has not and each single file's
/// configuration named; a fragment and a project's file alone are none.
#[must_use]
pub fn of_page(project: &Project, page: &str, text: &str) -> Vec<Example> {
    let stem = page.strip_suffix(".md").unwrap_or(page).replace('/', "_");
    let mut examples = Vec::new();
    let mut shown: Option<&str> = None;
    for (block, body) in blocks(text).into_iter().enumerate() {
        let example = |kind| Example {
            page: page.to_owned(),
            block,
            slug: format!("{stem}.{block}"),
            kind,
        };
        // A project's file a page shows is the project of the machine whose
        // file it shows next, where it lists it; alone, it has no machine
        // to validate.
        let before = shown.take();
        if body.starts_with("# atomos.project.yaml\n") {
            shown = Some(body);
            continue;
        }
        if let Some(machine) = machine_of(body) {
            let listed = format!("  - name: {machine}\n");
            let kind = match before {
                Some(before) if before.split_inclusive('\n').any(|line| line == listed) => {
                    Kind::Placed {
                        project: before.to_owned(),
                        machine: machine.to_owned(),
                        text: body.to_owned(),
                    }
                }
                _ if !project.has(machine) => Kind::Unknown {
                    machine: machine.to_owned(),
                },
                _ => Kind::Placed {
                    project: project.of(machine, body),
                    machine: machine.to_owned(),
                    text: body.to_owned(),
                },
            };
            examples.push(example(kind));
            continue;
        }
        // A fragment is not a configuration. One that starts with a name,
        // after any comment, is a configuration of a single file: what the
        // pages showed before every machine was one of a project's (Q-271),
        // and not a file a reader can write now.
        let first = body
            .lines()
            .find(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'));
        if first.is_some_and(|line| line.starts_with("name:")) {
            examples.push(example(Kind::Single));
        }
    }
    examples
}

/// Every page of the directory `docs` -- its Markdown files, below it at
/// any depth, in the order of their paths -- each by its path from `docs`
/// and its text; a page that cannot be read as text is none.
fn pages(docs: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut directories = vec![docs.to_owned()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "md")
                && let Ok(text) = std::fs::read_to_string(&path)
                && let Ok(relative) = path.strip_prefix(docs)
            {
                found.push((relative.to_string_lossy().into_owned(), text));
            }
        }
    }
    found.sort();
    found
}

/// The refusal `atomos validate` says of a choice a file leaves out
/// (`error[choice-not-written]`): the file, the line after which the lines
/// it proposes go (nought: at its start), and those lines, a `<count>`
/// written as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The file, as the refusal names it.
    pub path: String,
    /// The line after which the proposal goes.
    pub after: usize,
    /// The lines proposed.
    pub lines: Vec<String>,
}

/// Every refusal of a choice not written in what `atomos validate` said,
/// `said`, in the order it said them.
#[must_use]
pub fn refusals(said: &str) -> Vec<Refusal> {
    let lines: Vec<&str> = said.lines().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        if !lines[at].contains("error[choice-not-written]: ") {
            at += 1;
            continue;
        }
        match refusal(&lines[at + 1..]) {
            Some((refusal, used)) => {
                found.push(refusal);
                at += 1 + used;
            }
            None => at += 1,
        }
    }
    found
}

/// The refusal whose place and proposal the lines `lines` after its error
/// line say, and how many lines it took: its place,
/// `--> <path>, after line <n>` or `--> <path>, at its start`, a line `|`,
/// and the proposal's lines, each `| <line>`; blank lines between them are
/// no end.
fn refusal(lines: &[&str]) -> Option<(Refusal, usize)> {
    let mut at = lines
        .iter()
        .take_while(|line| line.trim().is_empty())
        .count();
    let place = lines.get(at)?.trim_start().strip_prefix("--> ")?;
    let (path, after) = if let Some(path) = place.strip_suffix(", at its start") {
        (path, 0)
    } else {
        let (path, after) = place.rsplit_once(", after line ")?;
        if after.is_empty() || !after.chars().all(|digit| digit.is_ascii_digit()) {
            return None;
        }
        (path, after.parse().ok()?)
    };
    if path.is_empty() {
        return None;
    }
    at += 1;
    at += lines[at..]
        .iter()
        .take_while(|line| line.trim().is_empty())
        .count();
    if lines.get(at)?.trim() != "|" {
        return None;
    }
    at += 1;
    let mut proposed = Vec::new();
    let mut end = at;
    let mut pending = Vec::new();
    while let Some(line) = lines.get(end) {
        if let Some(text) = line.trim_start().strip_prefix("| ") {
            proposed.append(&mut pending);
            proposed.push(text.replace("<count>", "1"));
            at = end + 1;
        } else if line.trim().is_empty() {
            pending.push((*line).to_owned());
        } else {
            break;
        }
        end += 1;
    }
    if proposed.is_empty() {
        return None;
    }
    Some((
        Refusal {
            path: path.to_owned(),
            after,
            lines: proposed,
        },
        at,
    ))
}

/// The lines each of `refusals` proposes pasted into its file's `text`,
/// where it says: the last first, so that every line number is still the
/// file's, and two after one line in the order the refusals say them.
#[must_use]
pub fn pasted(text: &str, refusals: &[Proposal<'_>]) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut ordered: Vec<&Proposal<'_>> = refusals.iter().collect();
    ordered.sort_by(|one, other| other.0.cmp(&one.0).then(other.1.cmp(&one.1)));
    for (after, _, proposed) in ordered {
        let at = (*after).min(lines.len());
        lines.splice(at..at, proposed.iter().cloned());
    }
    let mut written = lines.join("\n");
    written.push('\n');
    written
}

/// A refusal's proposal as [`pasted`] takes it: the line after which it
/// goes, its place among the refusals said, and its lines.
pub type Proposal<'a> = (usize, usize, &'a [String]);

/// Every refusal of `said` pasted into its file, a path from `root` or
/// absolute: whether each file was written.
fn paste(root: &Path, said: &str) -> bool {
    let mut by_file: BTreeMap<String, Vec<Proposal<'_>>> = BTreeMap::new();
    let found = refusals(said);
    for (index, refusal) in found.iter().enumerate() {
        by_file.entry(refusal.path.clone()).or_default().push((
            refusal.after,
            index,
            &refusal.lines,
        ));
    }
    by_file.iter().all(|(path, refusals)| {
        let path = root.join(path);
        std::fs::read_to_string(&path)
            .is_ok_and(|text| std::fs::write(&path, pasted(&text, refusals)).is_ok())
    })
}

/// The inputs placed beside every example: each file of `examples/` but
/// its YAML, below it at any depth, by its name alone -- a later one of a
/// name over an earlier one, in the order of their paths -- and then what
/// `docs/modules/fixtures/` holds, as it holds it.
fn inputs(root: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut found: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut files = Vec::new();
    let mut directories = vec![root.join("examples")];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => directories.push(path),
                Ok(kind)
                    if kind.is_file()
                        && path.extension().is_none_or(|extension| extension != "yaml") =>
                {
                    files.push(path);
                }
                _ => {}
            }
        }
    }
    files.sort();
    found.extend(files.into_iter().filter_map(|path| {
        let name = PathBuf::from(path.file_name()?);
        Some((name, path))
    }));
    if let Ok(entries) = std::fs::read_dir(root.join(FIXTURES)) {
        for entry in entries.flatten() {
            found.insert(PathBuf::from(entry.file_name()), entry.path());
        }
    }
    found.into_iter().collect()
}

/// `from` copied to `to`: a file, or a directory with everything below it.
fn copied(from: &Path, to: &Path) -> Result<(), std::io::Error> {
    if from.is_dir() {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            copied(&entry.path(), &to.join(entry.file_name()))?;
        }
        Ok(())
    } else {
        std::fs::copy(from, to).map(|_| ())
    }
}

/// The file of `machine`, `text`, written with its `project` into a
/// directory of its own below `into`, named `slug`, with `inputs` beside
/// it: its file.
fn placed(
    (into, slug): (&Path, &str),
    (project, machine, text): (&str, &str, &str),
    inputs: &[(PathBuf, PathBuf)],
) -> Result<PathBuf, std::io::Error> {
    let place = into.join(slug);
    std::fs::create_dir(&place)?;
    for (name, from) in inputs {
        copied(from, &place.join(name))?;
    }
    std::fs::write(place.join("atomos.project.yaml"), project)?;
    let file = place.join(format!("{machine}.atomos.yaml"));
    std::fs::write(&file, text)?;
    Ok(file)
}

/// `atomos-cli` built, as the job builds it to read the examples by:
/// whether it built; why not, said as a failure.
pub(super) fn built(setting: &Setting, said: &mut Said) -> bool {
    let cargo = setting.cargo(["build", "--quiet", "-p", "atomos-cli"]);
    let Some(built) = said.ran("documented examples: the CLI's build", &cargo, BUILT_WITHIN) else {
        return false;
    };
    if !built.exit.success() {
        said.shown(&built);
        said.fail("documented examples: the CLI did not build");
        return false;
    }
    true
}

/// The job: `atomos-cli` built, every example of `docs/` extracted and
/// validated by it.
pub fn run(setting: &Setting, said: &mut Said) {
    let root = &setting.root;
    let Ok(project) = std::fs::read_to_string(root.join(PROJECT)) else {
        said.missing(PROJECT, "the documented examples' check");
        return;
    };
    if !built(setting, said) {
        return;
    }
    let Some(target) = super::target(setting, said, "documented examples") else {
        return;
    };
    // Extracted into a directory of its own below the build.
    let extracted = match tempfile::Builder::new()
        .prefix("documented-examples-")
        .tempdir_in(&target)
    {
        Ok(extracted) => extracted,
        Err(error) => {
            said.fail(&format!(
                "documented examples: no directory to extract them into: {}",
                atomos_error::said(&error)
            ));
            return;
        }
    };
    let project = Project::read(&project);
    let examples: Vec<Example> = pages(&root.join("docs"))
        .iter()
        .flat_map(|(page, text)| of_page(&project, page, text))
        .collect();
    validated(
        setting,
        said,
        &examples,
        (&target.join("debug/atomos"), extracted.path()),
    );
}

/// Each of `examples` validated by `validate`, placed below `into` with
/// the repository's inputs: what fails said, and how many were read.
fn validated(
    setting: &Setting,
    said: &mut Said,
    examples: &[Example],
    (validate, into): (&Path, &Path),
) {
    let inputs = inputs(&setting.root);
    for example in examples {
        if said.cancelled() {
            break;
        }
        let (page, block) = (&example.page, example.block);
        let file = match &example.kind {
            Kind::Unknown { machine } => {
                said.fail(&format!(
                    "the example in docs/{page} (block {block}) is the file of {machine}, which \
                     {PROJECT} has no machine called (\u{a7}8)"
                ));
                said.action("add the machine to the documentation's project, or name one it has");
                continue;
            }
            Kind::Single => {
                said.fail(&format!(
                    "the example in docs/{page} (block {block}) is a configuration of a single \
                     file, which no machine is (Q-271, \u{a7}8)"
                ));
                said.action(&format!(
                    "show the machine's file: its first line names it, # <machine>.atomos.yaml, \
                     a machine of {PROJECT}"
                ));
                continue;
            }
            Kind::Placed {
                project,
                machine,
                text,
            } => match placed((into, &example.slug), (project, machine, text), &inputs) {
                Ok(file) => file,
                Err(error) => {
                    said.fail(&format!(
                        "the example in docs/{page} (block {block}) could not be placed: {}",
                        atomos_error::said(&error)
                    ));
                    continue;
                }
            },
        };
        let asked = setting.program(validate).arg("validate").arg(&file);
        let what = format!("the example in docs/{page} (block {block})");
        let Some(answer) = answered(&setting.root, said, &asked, &what) else {
            continue;
        };
        if !answer.exit.success() {
            said.fail(&format!("{what} no longer validates (\u{a7}8)"));
            for line in text(&answer).lines() {
                said.note(&format!("  {line}"));
            }
            said.action(
                "fix the example or the schema; an example nobody can run is worse than no example",
            );
        }
    }
    if !examples.is_empty() && !said.cancelled() {
        said.note(&format!(
            "{} documented example(s) validated",
            examples.len()
        ));
    }
}

/// What a program said, `answer`: its output, then its errors.
fn text(answer: &atomos_syscall_process::supervision::Said) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&answer.output),
        String::from_utf8_lossy(&answer.errors)
    )
}

/// What `asked`, `atomos validate` of an example named `what`, answered;
/// where it refused a choice the example leaves out, each refusal's
/// proposal pasted into its file -- a path from `root` or absolute -- and
/// the answer of the example asked again: none where it could not be
/// asked.
fn answered(
    root: &Path,
    said: &mut Said,
    asked: &crate::process::Program,
    what: &str,
) -> Option<atomos_syscall_process::supervision::Said> {
    let answer = said.ran(what, asked, VALIDATED_WITHIN)?;
    if !answer.exit.success()
        && text(&answer).contains("choice-not-written")
        && paste(root, &text(&answer))
    {
        return said.ran(what, asked, VALIDATED_WITHIN);
    }
    Some(answer)
}

#[cfg(test)]
mod tests {
    use super::{Example, Kind, Project, of_page, pasted, refusals};

    /// The documentation's project of the tests: two networks, the office's
    /// own and one with the internet, a key after them, and two machines.
    const PROJECT: &str = "\
name: office
networks:
  - name: lan
    subdomain: office
    dhcp: on
    isolation: strict
  - name: uplink
    internet: routed
# after the networks
domain: example.org
machines:
  - name: gateway
    role: router
  - name: desk
    role: desktop
";

    mod extraction {
        use super::super::{Example, Kind, Project, as_its_project_has_it, blocks, of_page};
        use super::PROJECT;

        /// Verifies: REQ-CI-6161. Technique: partition of the blocks a page
        /// shows -- a machine's file of the project, one the project has
        /// not, a project's file before the machine it lists, a single
        /// file's configuration, a fragment. Oracle: the script's Python
        /// extraction (`check_documented_examples`), its index line by
        /// line: what each block is, its number and its directory.
        #[test]
        fn each_block_is_what_the_script_s_index_said_it_was() {
            let project = Project::read(PROJECT);
            let page = "\
Text.
```yaml
# desk.atomos.yaml
networks:
  - network: lan
```
```yaml
# printer.atomos.yaml
role: printer
```
```yaml
# atomos.project.yaml
name: own
machines:
  - name: printer
```
```yaml
# printer.atomos.yaml
role: printer
```
```yaml
# a comment
name: alone
```
```yaml
key: a fragment
```
```yaml
# atomos.project.yaml
name: own
```
```yaml
# desk.atomos.yaml
```
";
            let examples = of_page(&project, "guide/one.md", page);
            let said: Vec<(usize, &str, &Kind)> = examples
                .iter()
                .map(|example| (example.block, example.slug.as_str(), &example.kind))
                .collect();
            assert_eq!(said.len(), 5, "{said:#?}");
            assert_eq!(said[0].0, 0);
            assert_eq!(said[0].1, "guide_one.0");
            assert!(matches!(said[0].2, Kind::Placed { machine, .. } if machine == "desk"));
            assert_eq!(
                said[1],
                (
                    1,
                    "guide_one.1",
                    &Kind::Unknown {
                        machine: "printer".to_owned()
                    }
                )
            );
            assert_eq!(
                said[2],
                (
                    3,
                    "guide_one.3",
                    &Kind::Placed {
                        project: "# atomos.project.yaml\nname: own\nmachines:\n  - name: printer\n"
                            .to_owned(),
                        machine: "printer".to_owned(),
                        text: "# printer.atomos.yaml\nrole: printer\n".to_owned(),
                    }
                )
            );
            assert_eq!(said[3], (4, "guide_one.4", &Kind::Single));
            // A project's file alone has no machine: the block after it is
            // read in the documentation's project.
            assert!(
                matches!(said[4], (7, _, Kind::Placed { project, .. }) if project.starts_with("name: office"))
            );
            assert_eq!(blocks("```yaml\nopen, never closed\n"), Vec::<&str>::new());
            assert_eq!(blocks("````yaml\na\n```` ```yaml\nb\n```"), ["a\n", "b\n"]);
            assert_eq!(
                of_page(&project, "a.md", "```yaml\n#desk.atomos.yaml\n```"),
                Vec::<Example>::new()
            );
            let _: Option<Example> = None;
            // A network a machine provides is the project's as it stands.
            assert_eq!(
                as_its_project_has_it("  - name: lan\n    dhcp: on", true),
                "  - name: lan\n    dhcp: on"
            );
        }

        /// Verifies: REQ-CI-6161. Technique: partition of the networks a
        /// machine's file is on -- one it provides, one another serves,
        /// one with the internet, one it is not on. Oracle: the script's
        /// `project_of`: the project's own lines, then each network the
        /// machine is on as the project has it beside that machine alone,
        /// then the machine's entry; a comment after the networks is the
        /// last network's, as the script's expressions read it. The
        /// expected texts are the script's Python's own answers over the
        /// same project and files.
        #[test]
        fn a_machine_is_validated_in_its_project_cut_to_it() {
            let project = Project::read(PROJECT);
            let served = project.of(
                "desk",
                "# desk.atomos.yaml\nnetworks:\n  - network: lan\n    address: 10.0.0.2\n  - network: uplink\nrole: x\n",
            );
            assert_eq!(
                served,
                "name: office\nnetworks:\n  - name: lan\n    internet: none\n  - name: uplink\n    \
                 internet: routed\n# after the networks\ndomain: example.org\nmachines:\n  - name: \
                 desk\n    role: desktop\n"
            );
            let provided = project.of(
                "gateway",
                "# gateway.atomos.yaml\nnetworks:\n  - network: lan\n\n    role: provider\n",
            );
            assert_eq!(
                provided,
                "name: office\nnetworks:\n  - name: lan\n    subdomain: office\n    dhcp: on\n    \
                 isolation: strict\ndomain: example.org\nmachines:\n  - name: gateway\n    role: \
                 router\n"
            );
            let alone = project.of("desk", "# desk.atomos.yaml\nrole: x\n");
            assert_eq!(
                alone,
                "name: office\ndomain: example.org\nmachines:\n  - name: desk\n    role: \
                 desktop\n"
            );
            // A project without networks is its lines alone.
            let bare = Project::read("name: a\nmachines:\n  - name: m\n");
            assert_eq!(
                bare.of("m", "# m.atomos.yaml\n"),
                "name: a\nmachines:\n  - name: m\n"
            );
            assert!(bare.has("m"));
            assert!(!bare.has("n"));
        }

        /// Verifies: REQ-CI-6161. Technique: boundary values of the
        /// project's and a machine's text -- a machine listed twice, the
        /// networks the last key before the machines, a machine's
        /// networks ending without a newline, an attachment with no name
        /// or two words. Oracle: the script's Python's expressions over the
        /// same texts: a name twice keeps its first place and its last
        /// text; the networks run to the machines; a line without its
        /// newline ends the machine's networks; an attachment that names
        /// no one network provides none.
        #[test]
        fn the_project_s_and_a_machine_s_edges_are_read_as_the_script_read_them() {
            let project = Project::read(
                "name: a\nnetworks:\n  - name: n\nmachines:\n  - name: m\n    role: one\n  - name: \
                 o\n  - name: m\n    role: two\n",
            );
            assert_eq!(
                project.of("m", "# m.atomos.yaml\nnetworks:\n  - network: n"),
                "name: a\nmachines:\n  - name: m\n    role: two\n"
            );
            assert_eq!(
                project.of(
                    "m",
                    "# m.atomos.yaml\nnetworks:\n  - network: n\n    role: provider\n"
                ),
                "name: a\nnetworks:\n  - name: n\nmachines:\n  - name: m\n    role: two\n"
            );
            assert_eq!(
                super::super::provided_by(
                    "  - network: \n    role: provider\n  - network: a b\n    role: provider\n"
                ),
                Vec::<String>::new()
            );
        }
    }

    mod pasting {
        use super::super::{Refusal, pasted, refusals};

        /// Verifies: REQ-CI-6161. Technique: partition of the refusals --
        /// after a line, at the start, two after one line, a `<count>`,
        /// another error. Oracle: the script's Python of the refusals of a
        /// choice not written: each read, and each file's last pasted
        /// first, two after one line in the order they were said.
        #[test]
        fn each_choice_not_written_is_pasted_where_its_refusal_says() {
            let said = "\
error[choice-not-written]: the machine leaves the timezone out
  --> /x/desk.atomos.yaml, after line 2
   |
   | timezone: UTC
   | workers: <count>
error[other]: something else
error[choice-not-written]: and the keyboard
  --> /x/desk.atomos.yaml, at its start
   |
   | keyboard: us

error[choice-not-written]: and the locale
  --> /x/desk.atomos.yaml, after line 2
   |
   | locale: C
error[choice-not-written]: unplaced
  --> nowhere
";
            let found = refusals(said);
            assert_eq!(
                found,
                [
                    Refusal {
                        path: "/x/desk.atomos.yaml".to_owned(),
                        after: 2,
                        lines: vec!["timezone: UTC".to_owned(), "workers: 1".to_owned()],
                    },
                    Refusal {
                        path: "/x/desk.atomos.yaml".to_owned(),
                        after: 0,
                        lines: vec!["keyboard: us".to_owned()],
                    },
                    Refusal {
                        path: "/x/desk.atomos.yaml".to_owned(),
                        after: 2,
                        lines: vec!["locale: C".to_owned()],
                    },
                ]
            );
            let refused: Vec<(usize, usize, &[String])> = found
                .iter()
                .enumerate()
                .map(|(index, refusal)| (refusal.after, index, refusal.lines.as_slice()))
                .collect();
            assert_eq!(
                pasted("# desk.atomos.yaml\nrole: x\nend: y", &refused),
                "keyboard: us\n# desk.atomos.yaml\nrole: x\ntimezone: UTC\nworkers: 1\nlocale: C\nend: y\n"
            );
            // Past the end: at the end.
            let late = [(9, 0, found[1].lines.as_slice())];
            assert_eq!(pasted("a\n", &late), "a\nkeyboard: us\n");
            // A refusal whose place or proposal cannot be read is none.
            for unread in [
                "  --> /x/a.yaml, after line two\n   |\n   | a: b\n",
                "  --> , at its start\n   |\n   | a: b\n",
                "  --> /x/a.yaml, at its start\n   | a: b\n",
                "  --> /x/a.yaml, at its start\n   |\n",
            ] {
                assert_eq!(
                    refusals(&format!("error[choice-not-written]: x\n{unread}")),
                    Vec::<Refusal>::new(),
                    "{unread}"
                );
            }
        }
    }

    mod validation {
        use super::super::super::tests::{ended, program, ran, setting as setting_of};
        use super::super::super::{Job, Said, Setting};
        use super::super::{Project, inputs, of_page, validated};
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: partition of the job's paths
        /// -- no project, a CLI that does not build, every example
        /// validated, one refused, one whose choice left out is pasted and
        /// then validated, a machine the project has not. Oracle: the
        /// script's `check_documented_examples`: its failures, each with
        /// the example's page and block, and its count of examples read.
        #[test]
        fn each_example_validates_or_fails_with_its_page_and_block() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let cargo = root.join("cargo");
            let target = root.join("target");
            // A cargo that builds, and names its target directory.
            atomos_testkit::executable::write(
                &cargo,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = metadata ]; then echo '{{\"target_directory\":\"{}\"}}'; fi\nexit 0\n",
                    target.display()
                ),
                0o755,
            );
            let setting = setting_of(root, &cargo, &[]);
            let (outcome, _) = ran(Job::Examples, &setting);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("docs/project/atomos.project.yaml is not there")),
                "{outcome:?}"
            );
            std::fs::create_dir_all(root.join("docs/project")).expect("made");
            std::fs::create_dir_all(root.join("docs/guide")).expect("made");
            std::fs::create_dir_all(root.join("examples/office")).expect("made");
            std::fs::write(root.join("examples/office/motd"), "hello\n").expect("written");
            std::fs::write(
                root.join("docs/project/atomos.project.yaml"),
                super::PROJECT,
            )
            .expect("written");
            std::fs::write(
                root.join("docs/guide/a.md"),
                "```yaml\n# desk.atomos.yaml\nrole: good\n```\n```yaml\n# desk.atomos.yaml\nrole: \
                 bad\n```\n```yaml\n# desk.atomos.yaml\nrole: unwritten\n```\n```yaml\n# \
                 printer.atomos.yaml\n```\n",
            )
            .expect("written");
            // An atomos that refuses a bad role, and a file without its
            // choice written until the refusal's line is pasted -- and
            // that finds the input beside the example.
            std::fs::create_dir_all(target.join("debug")).expect("made");
            atomos_testkit::executable::write(
                target.join("debug/atomos"),
                "#!/bin/sh\nfile=\"$2\"\n[ -f \"$(dirname \"$file\")/motd\" ] || { echo 'no motd'; exit 1; }\n\
                 grep -q 'role: bad' \"$file\" && { echo 'error: the role is bad' >&2; exit 1; }\n\
                 if grep -q 'role: unwritten' \"$file\" && ! grep -q 'timezone' \"$file\"; then\n\
                 printf 'error[choice-not-written]: timezone\\n  --> %s, after line 1\\n   |\\n   | timezone: UTC\\n' \"$file\" >&2; exit 1; fi\nexit 0\n",
                0o755,
            );
            let (outcome, log) = ran(Job::Examples, &setting);
            assert_eq!(outcome, Outcome::Failed("2 finding(s)".to_owned()), "{log}");
            assert!(
                log.contains("  FAIL  the example in docs/guide/a.md (block 1) no longer validates (\u{a7}8)\n          error: the role is bad\n"),
                "{log}"
            );
            assert!(
                log.contains("  FAIL  the example in docs/guide/a.md (block 3) is the file of printer, which docs/project/atomos.project.yaml has no machine called (\u{a7}8)"),
                "{log}"
            );
            assert!(!log.contains("block 0) no longer"), "{log}");
            assert!(!log.contains("block 2) no longer"), "{log}");
            assert!(
                log.ends_with("        4 documented example(s) validated\n"),
                "{log}"
            );
            // A CLI that does not build fails the job before any example.
            program(&cargo, "", "error: could not compile\n", 101);
            let (outcome, _) = ran(Job::Examples, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed("documented examples: the CLI did not build".to_owned())
            );
            // No cargo; a cargo that names no target directory, and one
            // that names one that is not there.
            let (outcome, _) = ran(Job::Examples, &setting_of(root, &root.join("none"), &[]));
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("documented examples: the CLI's build: ")),
                "{outcome:?}"
            );
            program(&cargo, "", "", 0);
            assert_eq!(
                ran(Job::Examples, &setting).0,
                Outcome::Failed(
                    "documented examples: cargo metadata names no target directory".to_owned()
                )
            );
            atomos_testkit::executable::write(
                &cargo,
                format!(
                    "#!/bin/sh\necho '{{\"target_directory\":\"{}\"}}'\n",
                    root.join("missing").display()
                ),
                0o755,
            );
            let (outcome, _) = ran(Job::Examples, &setting);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("documented examples: no directory to extract them into: ")),
                "{outcome:?}"
            );
        }

        /// Verifies: REQ-CI-6161. Technique: partition of the examples'
        /// placing and asking -- a single file's configuration, two
        /// examples of one directory's name, a validator that is not
        /// there, a job asked to end, no example at all; and the inputs
        /// placed beside each: a directory of the fixtures copied whole,
        /// the examples' YAML left out. Oracle: the script's
        /// `check_documented_examples`: each failure with its page and
        /// block; an example that cannot be placed or asked a failure,
        /// never a pass; a job asked to end asks no further example and
        /// counts none; no example, no count.
        #[test]
        fn each_example_is_placed_with_its_inputs_or_fails_naming_itself() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            std::fs::create_dir_all(root.join("examples/office")).expect("made");
            std::fs::write(root.join("examples/office/motd"), "hello\n").expect("written");
            std::fs::write(root.join("examples/office/desk.yaml"), "role: x\n").expect("written");
            std::fs::create_dir_all(root.join("docs/modules/fixtures/keys")).expect("made");
            std::fs::write(root.join("docs/modules/fixtures/keys/a.pub"), "key\n")
                .expect("written");
            let inputs = inputs(root);
            assert_eq!(
                inputs
                    .iter()
                    .map(|(name, _)| name.display().to_string())
                    .collect::<Vec<_>>(),
                ["keys", "motd"]
            );
            assert_eq!(
                super::super::inputs(&root.join("nowhere")),
                Vec::<(std::path::PathBuf, std::path::PathBuf)>::new()
            );
            let project = Project::read(super::PROJECT);
            let mut examples = of_page(
                &project,
                "a_b.md",
                "```yaml\n# desk.atomos.yaml\nrole: x\n```\n```yaml\nname: alone\n```\n",
            );
            examples.extend(of_page(
                &project,
                "a/b.md",
                "```yaml\n# desk.atomos.yaml\nrole: y\n```\n",
            ));
            let into = root.join("into");
            std::fs::create_dir_all(&into).expect("made");
            let setting = setting_of(root, &root.join("cargo"), &[]);
            let log = root.join("log");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            validated(
                &setting,
                &mut said,
                &examples,
                (&root.join("no-atomos"), &into),
            );
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(
                outcome,
                Outcome::Failed("3 finding(s)".to_owned()),
                "{text}"
            );
            assert!(
                text.contains("  FAIL  the example in docs/a_b.md (block 1) is a configuration of a single file")
                    && text.contains("  FAIL  the example in docs/a_b.md (block 0): ")
                    && text.contains("  FAIL  the example in docs/a/b.md (block 0) could not be placed: ")
                    && text.ends_with("        3 documented example(s) validated\n"),
                "{text}"
            );
            assert_eq!(
                std::fs::read_to_string(into.join("a_b.0/keys/a.pub")).expect("copied"),
                "key\n"
            );
            assert!(!into.join("a_b.0/desk.yaml").exists());
            // A job asked to end asks one example, and counts none.
            let stopped = Setting {
                stop: crate::docbuild::tests::stopped(),
                ..setting.clone()
            };
            let again = root.join("again");
            std::fs::create_dir_all(&again).expect("made");
            let sleeper = root.join("sleeper");
            atomos_testkit::executable::write(&sleeper, "#!/bin/sh\nexec sleep 60\n", 0o755);
            let placed = [examples[0].clone(), examples[2].clone()];
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            validated(&stopped, &mut said, &placed, (&sleeper, &again));
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(outcome, Outcome::Cancelled, "{text}");
            assert_eq!(
                text,
                "        the example in docs/a_b.md (block 0): ended, as the job was asked to end\n"
            );
            // No example: nothing to count.
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            validated(&setting, &mut said, &[], (&sleeper, &again));
            assert_eq!(ended(said, root, &log), (Outcome::Passed, String::new()));
            assert_eq!(
                super::super::pages(&root.join("nowhere")),
                Vec::<(String, String)>::new()
            );
        }
    }

    /// The items the tests above name by their module's path.
    #[test]
    fn the_extraction_s_items_are_its_own() {
        let project = Project::read(PROJECT);
        let examples: Vec<Example> = of_page(&project, "a.md", "```yaml\nname: x\n```\n");
        assert_eq!(examples[0].kind, Kind::Single);
        assert_eq!(refusals(""), Vec::<super::Refusal>::new());
        assert_eq!(pasted("", &[]), "\n");
    }
}
