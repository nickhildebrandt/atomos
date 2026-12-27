// SPDX-License-Identifier: Apache-2.0

//! `atomos format [MACHINE]... [-p <path>] [-n] [--verify]`: a project's
//! files written in their one canonical form (decision 0282, rule
//! S-FORM-1, roadmap M3.183) -- each block's keys in the schema's order, a
//! list of single words or names in flow style, the rest in block style, a
//! value quoted only where it has to be, and every comment kept where it
//! was written -- as `gofmt`, `terraform fmt` and `cue fmt` write theirs.
//!
//! A top-level verb of the command-line standard, acting on the project as
//! its implicit object (CLI-002): the project is scope, `-p` (CLI-022), and
//! its machines are the object, `[MACHINE]...`, none meaning all (CLI-023)
//! -- then the project's file too. The form is `atomos-config`'s
//! ([`atomos_config::canonical`]): the configuration editor's writer, held
//! to read as the file did and to keep its comments. Every file whose form
//! differs is written by the editor's one writer, all of them together or
//! none ([`atomos_yaml_edit::replaced`]). `--dry-run` says what would be
//! written (CLI-060); `--verify` writes nothing either and ends with exit 4,
//! the subject not holding, where a file is not in its form, naming each
//! with the first line that differs -- the check a pipeline holds a
//! repository's configuration to.
//!
//! The files are found from the project's file alone, read by the editor,
//! not validated: a project is formatted before it validates. A machine's
//! file is the one its entry names, `<name>.atomos.yaml` where it names
//! none.

use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Error};
use atomos_config::canonical::{self, Difference};
use atomos_config::schema::registry::File;
use atomos_output::{DOES_NOT_HOLD, Output, Summary};
use atomos_yaml_edit::{self as edit, Replacement};

use crate::command_line::arguments::FormatArguments;

/// A file of the project, read, and in its form.
struct Formed {
    /// The file.
    path: PathBuf,
    /// As the command names it.
    display: String,
    /// What it holds.
    before: String,
    /// Its canonical form.
    after: String,
}

impl Formed {
    /// Where it first differs from its form, where it does.
    fn difference(&self) -> Option<Difference> {
        canonical::difference(&self.before, &self.after)
    }
}

/// `atomos format`: the files of the project, or of the machines named,
/// read and put in their form -- written where it differs, said where
/// `--dry-run` or `--verify` asks.
pub(crate) fn command(arguments: &FormatArguments, output: &Output) -> Result<ExitCode, Error> {
    let project = project_file(arguments.project.project.as_deref())?;
    let route = output.route(format!("Format {}", project.display()));
    let (files, absent): (Vec<_>, Vec<_>) = files(&project, &arguments.machines)?
        .into_iter()
        .partition(|(path, _)| path.exists());
    // The documentation's project names machines whose files its pages
    // show: a file not there is nothing to format, and `validate` refuses
    // the machine.
    for (path, _) in &absent {
        output.note(&format!(
            "{} names {}, which is not there: nothing of it is formatted",
            project.display(),
            path.display()
        ));
    }
    let steps: Vec<usize> = files
        .iter()
        .map(|(path, _)| route.add(format!("Read {}", path.display())))
        .collect();
    let writing =
        (!arguments.rehearsal.dry_run && !arguments.verify).then(|| route.add("Write the files"));
    route.plan();
    // Every file is judged, a refused one too: each is said in the summary,
    // and a refusal ends the command with its error after it.
    let mut formed = Vec::with_capacity(files.len());
    let mut refused = Vec::new();
    for ((path, file), step) in files.into_iter().zip(steps) {
        match route.run(step, || read(&path, file)) {
            Ok(file) => formed.push(Ok(file)),
            Err(error) => {
                let display = path.display().to_string();
                refused.push(format!("{display}: {}", atomos_error::said(error.as_ref())));
                formed.push(Err((display, error)));
            }
        }
    }
    let differing: Vec<&Formed> = formed
        .iter()
        .filter_map(|formed| formed.as_ref().ok())
        .filter(|formed| formed.before != formed.after)
        .collect();
    // All of them together or none: nothing is written beside a refusal.
    if let Some(step) = writing.filter(|_| refused.is_empty()) {
        route.run(step, || written(&differing))?;
    }
    output.summary(&summary(&formed, arguments));
    let out_of_form = arguments.verify && !differing.is_empty();
    if out_of_form {
        output.note(&format!(
            "{} not in {} canonical form: it exits with {}",
            files_named(differing.len()),
            if differing.len() == 1 { "its" } else { "their" },
            DOES_NOT_HOLD
        ));
    }
    anyhow::ensure!(
        refused.is_empty(),
        "{} not put in {} canonical form{}: {}",
        files_named(refused.len()),
        if refused.len() == 1 { "its" } else { "their" },
        if arguments.verify || arguments.rehearsal.dry_run {
            ""
        } else {
            ", and nothing is written"
        },
        refused.join("; ")
    );
    Ok(if out_of_form {
        ExitCode::from(DOES_NOT_HOLD)
    } else {
        ExitCode::SUCCESS
    })
}

/// The project's file the scope `named` names ([`crate::reading::scoped`]):
/// what is no project's is refused, since only a project's files are
/// formatted.
fn project_file(named: Option<&Path>) -> Result<PathBuf, Error> {
    crate::reading::scoped(named)?.map_err(|named| {
        anyhow::anyhow!(
            "{} is neither a project's directory nor its {}",
            named.display(),
            atomos_config::project::FILE
        )
    })
}

/// The files to format: the project's and every machine's where `machines`
/// names none, else the named machines' alone -- each machine's the file
/// its entry in the project's `machines` names.
fn files(project: &Path, machines: &[String]) -> Result<Vec<(PathBuf, File)>, Error> {
    let display = project.display();
    let text = crate::reading::hand_written(project)?;
    let document = edit::read(&text).with_context(|| format!("reading {display}"))?;
    let directory = crate::program::directory_of(project);
    let mut entries = Vec::new();
    let list = edit::Path::root().key("machines");
    for index in 0.. {
        let entry = list.clone().index(index);
        if !document.contains(&entry) {
            break;
        }
        let name = document
            .scalar(&entry.clone().key("name"))
            .with_context(|| format!("{display}: machines[{index}] has no name"))?
            .to_owned();
        let file = document
            .scalar(&entry.key("file"))
            .map_or_else(|| atomos_config::project::image_file(&name), str::to_owned);
        // The project's own files alone: one it names outside its
        // directory is another's, which `atomos format` never writes.
        if Path::new(&file)
            .components()
            .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
        {
            anyhow::bail!(
                "{display}: machines[{index}] names its file {file:?}, outside the project's \
                 directory: only the project's own files are formatted"
            );
        }
        entries.push((name, directory.join(file)));
    }
    if let Some(unknown) = machines
        .iter()
        .find(|machine| !entries.iter().any(|(name, _)| name == *machine))
    {
        anyhow::bail!(
            "{display} has no machine called {unknown:?}; its machines are {}",
            entries
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let mut files = Vec::new();
    if machines.is_empty() {
        files.push((project.to_owned(), File::Project));
    }
    for (name, path) in entries {
        if (machines.is_empty() || machines.contains(&name))
            && !files.iter().any(|(listed, _)| *listed == path)
        {
            files.push((path, File::Image));
        }
    }
    Ok(files)
}

/// The file at `path`, a `file` of the project, read and put in its form.
fn read(path: &Path, file: File) -> Result<Formed, Error> {
    let display = path.display().to_string();
    let before = crate::reading::hand_written(path)?;
    let after = canonical::written(file, &before)
        .map_err(|error| anyhow::anyhow!("{}", atomos_error::said(&error)))?
        .into_text();
    Ok(Formed {
        path: path.to_owned(),
        display,
        before,
        after,
    })
}

/// Every file of `differing` written in its form, together.
fn written(differing: &[&Formed]) -> Result<(), Error> {
    let replacements: Vec<Replacement> = differing
        .iter()
        .map(|formed| Replacement {
            path: formed.path.clone(),
            before: Some(formed.before.clone()),
            after: Some(formed.after.clone()),
            mode: 0o644,
        })
        .collect();
    edit::replaced(&replacements).context("writing the files in their form")
}

/// What `atomos format` says of each file: written anew or in its form
/// already, or -- under `--dry-run` and `--verify` -- to be written, with
/// the first line that differs.
fn summary(formed: &[Result<Formed, (String, Error)>], arguments: &FormatArguments) -> Summary {
    let (title, differing) = if arguments.verify {
        ("Format checked", "not in its form")
    } else if arguments.rehearsal.dry_run {
        ("Format rehearsed", "to be written anew")
    } else {
        ("Format complete", "written anew")
    };
    let mut summary = Summary::new(title);
    for file in formed {
        let file = match file {
            Ok(file) => file,
            Err((display, error)) => {
                summary.row([
                    display.clone(),
                    format!("refused: {}", atomos_error::said(error.as_ref())),
                ]);
                continue;
            }
        };
        match file.difference() {
            None => summary.row([file.display.clone(), "in its form".to_owned()]),
            Some(difference) if arguments.verify || arguments.rehearsal.dry_run => summary.row([
                file.display.clone(),
                format!("{differing}, from {}", differed(&difference)),
            ]),
            Some(_) => summary.row([file.display.clone(), differing.to_owned()]),
        };
    }
    summary
}

/// Where a file first differs from its form, said: the line, what it says
/// and what it is to say -- or, where the two differ only in white space,
/// which a summary's cell does not show, how: the line's indentation, the
/// spaces within it, or the line break the file is to end with.
fn differed(difference: &Difference) -> String {
    let line = difference.line;
    let said = |text: &Option<String>| {
        text.as_ref()
            .map_or_else(|| "nothing".to_owned(), |text| format!("`{}`", text.trim()))
    };
    let indent = |text: &str| text.len() - text.trim_start_matches(' ').len();
    match (&difference.before, &difference.after) {
        (Some(before), Some(after)) if before == after => {
            format!("line {line}: the file is to end with a line break after it")
        }
        (Some(before), Some(after))
            if before.trim() == after.trim() && indent(before) != indent(after) =>
        {
            format!(
                "line {line}: `{}` is to be indented by {} spaces, not {}",
                after.trim(),
                indent(after),
                indent(before)
            )
        }
        (Some(before), Some(after)) if before.split_whitespace().eq(after.split_whitespace()) => {
            format!("line {line}: `{}` is to be spaced otherwise", after.trim())
        }
        (before, after) => format!("line {line}: {} is to be {}", said(before), said(after)),
    }
}

/// "1 file" or "N files".
fn files_named(count: usize) -> String {
    if count == 1 {
        "1 file is".to_owned()
    } else {
        format!("{count} files are")
    }
}

#[cfg(test)]
mod tests {
    use atomos_config::canonical::Difference;

    use super::{differed, files_named};

    /// Verifies: S-FORM-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_difference_is_said_by_its_line_what_it_says_and_what_it_is_to_say() {
        assert_eq!(
            differed(&Difference {
                line: 3,
                before: Some("  - a".to_owned()),
                after: Some("s: [a, b]".to_owned()),
            }),
            "line 3: `- a` is to be `s: [a, b]`"
        );
        assert_eq!(
            differed(&Difference {
                line: 9,
                before: None,
                after: Some("b: 1".to_owned()),
            }),
            "line 9: nothing is to be `b: 1`"
        );
        assert_eq!(
            differed(&Difference {
                line: 2,
                before: Some("      b: 1".to_owned()),
                after: Some("  b: 1".to_owned()),
            }),
            "line 2: `b: 1` is to be indented by 2 spaces, not 6"
        );
        assert_eq!(
            differed(&Difference {
                line: 1,
                before: Some("a: 1 # c".to_owned()),
                after: Some("a: 1  # c".to_owned()),
            }),
            "line 1: `a: 1  # c` is to be spaced otherwise"
        );
        assert_eq!(
            differed(&Difference {
                line: 4,
                before: Some("a: 1".to_owned()),
                after: Some("a: 1".to_owned()),
            }),
            "line 4: the file is to end with a line break after it"
        );
        assert_eq!(files_named(1), "1 file is");
        assert_eq!(files_named(2), "2 files are");
    }
}
