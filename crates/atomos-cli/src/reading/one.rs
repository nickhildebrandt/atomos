// SPDX-License-Identifier: Apache-2.0

//! One machine of a project, as a command about it alone reads it
//! (archreview-r82 R82-12, R89-5; the coordinator's ruling of 2026-12-27):
//! judged by the facts it is told of the others
//! ([`atomos_config::project::told`]), each refusal of another machine's
//! file that told it nothing said whole as a warning, as it is read -- and
//! each machine's file of the project as one machine's assembly reads it,
//! a variable it cannot fill its refusal.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_output::Output;

use super::{Machine, READ, Resolution, resolution};

/// One machine of a project as a command about it has it
/// ([`Resolution::machine`]).
pub(crate) struct Asked {
    /// The machine, assembled.
    pub(crate) machine: Machine,
    /// Every entry of the vault a machine assembled with it refers to.
    pub(crate) referred: BTreeSet<String>,
    /// Each refusal of another machine's file that told it nothing.
    pub(crate) refused: Vec<Elsewhere>,
    /// The project's other machines assembled with it, by name: what its
    /// modules' needs in its project are met by (Q-464).
    pub(crate) beside: Vec<(String, atomos_config::schema::Config)>,
}

/// A refusal of another machine's file than the one a command is about,
/// which tells that one nothing: said whole, as a warning ([`elsewhere`]).
#[derive(Debug)]
pub(crate) struct Elsewhere {
    /// The machines whose file it is a refusal of, by their names.
    pub(crate) machines: Vec<String>,
    /// The refusal.
    pub(crate) refusal: atomos_config::error::Error,
}

/// The machine `name` of the project whose file is `project`, as a command
/// about it alone has it ([`Resolution::machine`]), each refusal of another
/// machine's file that told it nothing said on `output` as it is read
/// ([`elsewhere`]).
///
/// # Errors
///
/// As [`resolution`] and [`Resolution::machine`].
pub(crate) fn assembled(project: &Path, name: &str, output: &Output) -> Result<Asked, Error> {
    let asked = resolution(project)?.machine(name)?;
    elsewhere(output, &asked.machine.config, &asked.refused);
    Ok(asked)
}

impl Resolution {
    /// The read and resolved file of the machine at `index` among the
    /// project's entries, each `${name}` in it its own variable's or its
    /// project's -- or its refusal.
    ///
    /// # Errors
    ///
    /// The file is refused: its text, its declarations or what it says.
    pub(super) fn image_file(
        &self,
        index: usize,
    ) -> Result<atomos_config::project::ImageFile, atomos_config::error::Error> {
        let written = &self.files[self.machines[index]];
        if let Some(unfilled) = &written.unfilled {
            return Err(unfilled.refusal());
        }
        let Some(variables) = &written.variables else {
            // Its variables' declarations refused as they were resolved: the
            // file read again reads them first, and is refused by them
            // again, at their line.
            return atomos_config::project::image(&written.display, &written.source);
        };
        atomos_config::project::image_with(
            &written.display,
            &written.source,
            &self.scope(variables),
        )
    }

    /// What a `${name}` in a machine's file whose own variables are
    /// `variables` is: its own, or its project's.
    pub(super) fn scope<'s>(
        &'s self,
        variables: &'s atomos_engine::variables::Resolved,
    ) -> atomos_config::substitution::Scope<'s> {
        atomos_config::substitution::Scope {
            own: Some(&variables.values),
            project: Some(atomos_config::substitution::Inherited {
                file: &self.display,
                declared: &self.project.variables,
                values: &self.variables.values,
            }),
        }
    }

    /// What the file of the machine at `index` tells the project's other
    /// machines, read on its own ([`atomos_config::project::told::facing`]):
    /// none where that does not read either.
    fn facing(&self, index: usize) -> Option<atomos_config::project::told::Facing> {
        let written = &self.files[self.machines[index]];
        let variables = written.variables.as_ref()?;
        atomos_config::project::told::facing(
            &written.display,
            &written.source,
            &self.scope(variables),
        )
        .ok()
    }

    /// The machine called `name`, assembled beside every other machine of
    /// the project whose file is not refused, as a command about it alone
    /// has it (archreview-r82 R82-12, R89-5): judged by the facts it is told
    /// of the others ([`atomos_config::project::told`]), never refused for
    /// another machine's fault. With every entry of the vault a machine
    /// assembled with it refers to, and each refusal of another machine's
    /// file that told it nothing, to be said as a warning ([`elsewhere`], which [`assembled`] and
    /// [`super::checked`] say as they read).
    ///
    /// # Errors
    ///
    /// The project has no machine called so; its file or the project's is
    /// refused -- every refusal of the project's files said; it is told a
    /// fact of a machine whose file is refused, the fact named before every
    /// refusal; or it is a member of a router pair whose addresses nothing
    /// holds yet.
    pub(crate) fn machine(&self, name: &str) -> Result<Asked, Error> {
        self.asked(name, false)
    }

    /// [`Resolution::machine`], as a command about every machine of the
    /// project has it: each machine's file its own to refuse, every
    /// refusal of the project's files said, none a warning of another's.
    ///
    /// # Errors
    ///
    /// As [`Resolution::machine`], and any machine's file of the project
    /// refused.
    pub(crate) fn machine_of_every(&self, name: &str) -> Result<Asked, Error> {
        self.asked(name, true)
    }

    /// The machine called `name`, as [`Resolution::machine`] has it, or --
    /// `whole` -- [`Resolution::machine_of_every`].
    fn asked(&self, name: &str, whole: bool) -> Result<Asked, Error> {
        let files: Vec<(&atomos_config::project::Entry, String)> = self
            .project
            .machines
            .iter()
            .zip(self.written())
            .map(|(entry, written)| (entry, written.display.clone()))
            .collect();
        let asked = files
            .iter()
            .position(|(entry, _)| entry.name.value == name)
            .with_context(|| format!("{} has no machine called {name:?}", self.display))?;
        let mut one = atomos_config::project::told::assemble_one(
            &self.project,
            &self.display,
            &files,
            |index| self.image_file(index),
            |index| self.facing(index),
            asked,
        )
        .map_err(|unassembled| match unassembled {
            atomos_config::project::told::Unassembled::Refused(refused) => Error::from(refused),
            atomos_config::project::told::Unassembled::Told(told) if whole => {
                Error::from(told.refusal)
            }
            atomos_config::project::told::Unassembled::Told(told) => {
                let said = told.to_string();
                Error::from(told.refusal).context(said)
            }
        })?;
        if whole
            && let Some(refused) = atomos_config::error::Error::every(
                std::mem::take(&mut one.refused)
                    .into_iter()
                    .map(|(_, refusal)| refusal)
                    .collect(),
            )
        {
            return Err(refused.into());
        }
        let referred = std::iter::once(&one.asked)
            .chain(&one.beside)
            .flat_map(|(_, _, config, _)| config.references())
            .map(|reference| reference.entry.into_owned())
            .collect();
        let (entry, _, config, used) = one.asked;
        let machine = self.made(entry, config, &used, &self.files[self.machines[asked]]);
        let beside = one
            .beside
            .into_iter()
            .map(|(entry, _, config, _)| (entry.name.value.to_string(), config))
            .collect();
        // A member of a router pair waits for what holds the pair's addresses.
        atomos_config::project::awaiting_vrrp(&self.display, &machine.config)?;
        let refused = one
            .refused
            .into_iter()
            .map(|(of, refusal)| Elsewhere {
                machines: of
                    .into_iter()
                    .map(|index| files[index].0.name.value.to_string())
                    .collect(),
                refusal,
            })
            .collect();
        Ok(Asked {
            machine,
            referred,
            refused,
            beside,
        })
    }
}

/// A variable of a machine's file that could not be filled -- a command
/// that failed, a file not there -- kept as that file's refusal, which
/// every reading of it says, as its own command ran once.
pub(super) struct Unfilled {
    /// The file.
    path: String,
    /// Where the variable is written in it.
    at: atomos_config::error::Location,
    /// What happened, as the variable's resolution says it.
    said: String,
}

impl Unfilled {
    /// `unresolved`, kept.
    pub(super) fn of(unresolved: &atomos_engine::variables::Unresolved) -> Self {
        Self {
            path: unresolved.path.clone(),
            at: unresolved.at,
            said: unresolved.error.to_string(),
        }
    }

    /// The file's refusal for it, at the variable's line.
    pub(super) fn refusal(&self) -> atomos_config::error::Error {
        let mut lines = self.said.lines().map(str::trim);
        let problem = lines.next().unwrap_or_default().to_owned();
        let rest: Vec<&str> = lines.collect();
        atomos_config::error::Invalid {
            path: self.path.clone(),
            location: self.at,
            field: "variables".to_owned(),
            problem,
            expected: "a value the build machine fills, as the variable says (§14b)".to_owned(),
            found: "none: the variable could not be filled".to_owned(),
            remedy: if rest.is_empty() {
                "mend what the variable reads or runs".to_owned()
            } else {
                rest.join(" -- ")
            },
        }
        .at()
    }
}

thread_local! {
    /// Each refusal [`elsewhere`] said, by the machine it was said to -- a
    /// pair's two members as one -- and its diagnostic whole, and the
    /// machines it said wait: a command that reads its machine twice -- a
    /// publication reads it for the key it is taken by, and again as it
    /// pushes -- or a pair's two members says each once to each machine.
    static SAID: std::cell::RefCell<BTreeSet<String>> = const {
        std::cell::RefCell::new(BTreeSet::new())
    };
}

/// Each refusal of another machine's file of the project than `asked`'s,
/// which told it nothing (`refused`), said whole as a warning -- each
/// diagnostic as a compiler shows it, its line shown, masked
/// (D-20261225-0413-6) -- once in a command; and, after them, that what only
/// every machine's file of the project says is checked without those
/// machines, and again once the refusal is mended.
pub(crate) fn elsewhere(
    output: &Output,
    asked: &atomos_config::schema::Config,
    refused: &[Elsewhere],
) {
    let (diagnostics, waiting) = unsaid(&asked_as(asked), refused);
    for (header, body) in diagnostics {
        output.diagnostic(
            &atomos_config::warnings::ANOTHER_MACHINE_REFUSED,
            &header,
            &body,
        );
    }
    if let Some(waiting) = waiting {
        output.finding(&atomos_config::warnings::ANOTHER_MACHINE_REFUSED, &waiting);
    }
}

/// The name the warnings of [`elsewhere`] call the machine `asked` by: a
/// pair's two members are of one file, and asked as one.
fn asked_as(asked: &atomos_config::schema::Config) -> String {
    asked
        .pair
        .as_ref()
        .map_or_else(|| asked.name.value.to_string(), |pair| pair.name.clone())
}

/// What [`elsewhere`] says of `refused` to the machine called `asked` that
/// this command has not said to it yet: each diagnostic's header and body,
/// and what waits for those files.
fn unsaid(asked: &str, refused: &[Elsewhere]) -> (Vec<(String, Vec<String>)>, Option<String>) {
    let source = |file: &str| READ.with_borrow(|read| read.get(file).cloned());
    let first = |said: String| SAID.with_borrow_mut(|every| every.insert(said));
    let mut diagnostics = Vec::new();
    for one in refused {
        let above = format!(
            "the file of {} is refused, and {asked} is told nothing it says",
            one.machines.join(" and ")
        );
        for diagnostic in one.refusal.diagnostics() {
            let rendered = diagnostic.rendered(&source);
            let said = format!("{}: {}", diagnostic.entry.id, rendered.header);
            if first(format!("{asked}\n{said}\n{}", rendered.body.join("\n"))) {
                diagnostics.push((format!("{above}: {said}"), rendered.body));
            }
        }
    }
    let machines = refused
        .iter()
        .flat_map(|one| one.machines.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" and ");
    let waiting =
        (!refused.is_empty() && first(format!("{asked}\nwaits for {machines}"))).then(|| {
            format!(
                "what the project's checks need of the file of {machines} beyond what it tells \
                 the others -- the resolver an allowance holds on, the threat feeds, the \
                 location lookup, the backups -- is checked of {asked} without it, and again \
                 once that refusal is mended"
            )
        });
    (diagnostics, waiting)
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-CONFIG-715. Technique: partition. Oracle: specification.
    ///
    /// A machine asked by a name no machine of the project has is refused
    /// naming the project and the name, before any file is assembled.
    #[test]
    fn a_machine_asked_by_a_name_the_project_lacks_is_refused_naming_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let project = directory.path().join(atomos_config::project::FILE);
        std::fs::write(
            &project,
            "name: one\nsites:\n  - name: office\n    timezone: UTC\n    people: 1\nmachines:\n  \
             - name: a\n    instances: one\n",
        )
        .expect("written");
        std::fs::write(directory.path().join("a.atomos.yaml"), "# nothing\n").expect("written");
        atomos_config::recommended::write(&project).expect("its choices written");
        let refused = super::resolution(&project)
            .and_then(|resolution| resolution.machine("c").map(|_| ()))
            .expect_err("no machine c");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!("{} has no machine called \"c\"", project.display())
        );
    }
    /// Verifies: REQ-CONFIG-714. Technique: partition. Oracle: specification.
    ///
    /// One refusal said once to each machine a command asks -- two machines
    /// named, each is told it -- and once to a pair, whose two members are
    /// of one file and asked as one (the review of 2026-12-28).
    #[test]
    fn a_refusal_is_said_once_to_each_machine_asked_and_once_to_a_pair() {
        let refused = || {
            vec![super::Elsewhere {
                machines: vec!["desk".to_owned()],
                refusal: atomos_config::error::Invalid {
                    path: "desk.atomos.yaml".to_owned(),
                    location: atomos_config::error::Location { line: 3, column: 1 },
                    field: "colour".to_owned(),
                    problem: "a key no block takes".to_owned(),
                    expected: "a block".to_owned(),
                    found: "colour".to_owned(),
                    remedy: "delete it".to_owned(),
                }
                .at(),
            }]
        };
        let said = |asked: &str| {
            let (diagnostics, waiting) = super::unsaid(asked, &refused());
            (diagnostics.len(), waiting.is_some())
        };
        assert_eq!(said("files"), (1, true));
        assert_eq!(said("probe"), (1, true));
        assert_eq!(said("files"), (0, false));
        let source = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                      timezone: Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: \
                      exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    \
                      subdomain: lan\n    dhcp: 192.168.10.100-192.168.10.200\nmachines:\n  - \
                      name: gw\n    instances: pair\n  - name: files\n    instances: one\n";
        let pair = "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    \
                    role: consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                    unlock: passphrase\n";
        let members = atomos_config::recommended::every(
            source,
            &[pair, pair, "networks:\n  - network: lan\n"],
        )
        .expect("assembled");
        let (a, b) = (super::asked_as(&members[0]), super::asked_as(&members[1]));
        assert_eq!((a.as_str(), b.as_str()), ("gw", "gw"));
        assert_eq!(said(&a), (1, true));
        assert_eq!(said(&b), (0, false));
    }
}
