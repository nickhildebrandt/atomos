// SPDX-License-Identifier: Apache-2.0

//! One machine of a project, as a command about it alone reads it
//! (archreview-r82 R82-12, R89-5; the coordinator's ruling of 2026-12-27):
//! judged by the facts it is told of the others
//! ([`atomos_config::project::told`]), each refusal of another machine's
//! file that told it nothing said whole as a warning, as it is read -- and
//! each machine's file of the project as one machine's assembly reads it,
//! a variable it cannot fill its refusal. Where no file of the project is
//! refused, it is the machine as the command's one assembly of every
//! machine has it ([`Resolution::machines`]).

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use anyhow::{Context as _, Error};
use atomos_output::Output;

use super::{Machine, READ, Resolution, Written};

/// One machine of a project as a command about it has it
/// ([`Resolution::machine`]).
pub(crate) struct Asked {
    /// The machine, assembled.
    pub(crate) machine: Machine,
    /// Every entry of the vault a machine assembled with it refers to.
    pub(crate) referred: BTreeSet<String>,
    /// Each refusal of another machine's file that told it nothing.
    pub(crate) refused: Vec<Elsewhere>,
}

/// Every machine of a project assembled with one a command is about alone,
/// where another machine's file is refused ([`Resolution::beside`]).
pub(crate) struct Beside {
    /// The machines, the asked one first: what its modules' needs in its
    /// project are met by (Q-464).
    pub(crate) machines: Vec<Machine>,
    /// Each refusal of another machine's file that told it nothing.
    pub(crate) refused: Vec<Elsewhere>,
}

/// A refusal of another machine's file than the one a command is about,
/// which tells that one nothing: said whole, as a warning
/// ([`Resolution::elsewhere`]).
#[derive(Debug)]
pub(crate) struct Elsewhere {
    /// The machines whose file it is a refusal of, by their names.
    pub(crate) machines: Vec<String>,
    /// The refusal.
    pub(crate) refusal: atomos_config::error::Error,
}

impl Resolution {
    /// The read and resolved file of the machine at `index` among the
    /// project's entries, `written` the project's machines' files, each
    /// `${name}` in it its own variable's or its project's -- or its
    /// refusal.
    ///
    /// # Errors
    ///
    /// The file is refused: its text, its declarations or what it says.
    pub(super) fn image_file(
        &self,
        written: &Written,
        index: usize,
    ) -> Result<atomos_config::project::ImageFile, atomos_config::error::Error> {
        let file = &written.files[written.of_entry[index]];
        if let Some(unfilled) = &file.unfilled {
            return Err(unfilled.refusal());
        }
        let Some(variables) = &file.variables else {
            // Its variables' declarations refused as they were resolved: the
            // file read again reads them first, and is refused by them
            // again, at their line.
            return atomos_config::project::image(&file.display, &file.source);
        };
        atomos_config::project::image_with(&file.display, &file.source, &self.scope(variables))
    }

    /// What a `${name}` in a machine's file whose own variables are
    /// `variables` is: its own, or its project's.
    fn scope<'s>(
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
    fn facing(
        &self,
        written: &Written,
        index: usize,
    ) -> Option<atomos_config::project::told::Facing> {
        let file = &written.files[written.of_entry[index]];
        let variables = file.variables.as_ref()?;
        atomos_config::project::told::facing(&file.display, &file.source, &self.scope(variables))
            .ok()
    }

    /// The machine called `name`, assembled beside every other machine of
    /// the project whose file is not refused, as a command about it alone
    /// has it (archreview-r82 R82-12, R89-5): judged by the facts it is told
    /// of the others ([`atomos_config::project::told`]), never refused for
    /// another machine's fault. With every entry of the vault a machine
    /// assembled with it refers to, and each refusal of another machine's
    /// file that told it nothing, to be said as a warning
    /// ([`Resolution::elsewhere`], which [`Resolution::alone`] and
    /// [`super::checked`] say as they read). Where no file is refused, the
    /// machine as the command's one assembly of every machine has it.
    ///
    /// # Errors
    ///
    /// A machine's file of the project is not there or does not read; the
    /// project has no machine called so; its file or the project's is
    /// refused -- every refusal of the project's files said; it is told a
    /// fact of a machine whose file is refused, the fact named before every
    /// refusal; or it is a member of a router pair whose addresses nothing
    /// holds yet; or a file of the project asks for a part nothing builds
    /// yet, refused after the machine's findings ([`super::NotBuilt`]).
    pub(crate) fn machine(&self, name: &str) -> Result<Asked, Error> {
        Self::refused_where_not_built(self.asked(name, false)?)
    }

    /// [`Resolution::machine`] -- or, `whole`, as a command about every
    /// machine of the project has it: each machine's file its own to
    /// refuse, every refusal of the project's files said, none a warning of
    /// another's -- and beside it the refusal of every part not built a
    /// file of the project asks for, where that is all that is refused: for
    /// the command to say the machine's findings before it
    /// (D-20261226-1701), and build nothing.
    ///
    /// # Errors
    ///
    /// As [`Resolution::machine`] -- and, `whole`, any machine's file of
    /// the project refused -- but a part not built.
    pub(crate) fn machine_beside_unbuilt(
        &self,
        name: &str,
        whole: bool,
    ) -> Result<(Asked, Option<atomos_config::error::Error>), Error> {
        let (asked, unbuilt) = self.asked(name, whole)?;
        Ok((asked, unbuilt.map(|(_, unbuilt)| unbuilt)))
    }

    /// The machine called `name`, `asked`, refused where a file of its
    /// project asks for a part nothing builds yet (`unbuilt`, beside the
    /// machine's file as it is said), after its findings
    /// ([`super::NotBuilt`]): a command about it builds nothing, and says
    /// what the machine raises as `validate` says it.
    ///
    /// # Errors
    ///
    /// The parts not built, the machine's findings with them.
    fn refused_where_not_built(
        (asked, unbuilt): (Asked, Option<(String, atomos_config::error::Error)>),
    ) -> Result<Asked, Error> {
        match unbuilt {
            None => Ok(asked),
            Some((display, unbuilt)) => Err(super::findings_before(
                &display,
                asked.machine.config,
                unbuilt,
            )),
        }
    }

    /// [`Resolution::machine`], each refusal of another machine's file that
    /// told it nothing said on `output` as it is read
    /// ([`Resolution::elsewhere`]).
    ///
    /// # Errors
    ///
    /// As [`Resolution::machine`].
    pub(crate) fn alone(&self, name: &str, output: &Output) -> Result<Asked, Error> {
        let asked = self.machine(name)?;
        self.elsewhere(output, &asked.machine.config, &asked.refused);
        Ok(asked)
    }

    /// Every machine assembled with the one called `name`, as a command
    /// about it alone has them ([`Resolution::machine`]) -- none where no
    /// file of the project is refused: every machine of it is then
    /// assembled with every other ([`Resolution::machines`]).
    ///
    /// # Errors
    ///
    /// As [`Resolution::machine`].
    pub(crate) fn beside(&self, name: &str) -> Result<Option<Beside>, Error> {
        if self.assembled().is_ok() {
            return Ok(None);
        }
        let (asked, beside, refused) = self.one(name, false)?;
        Ok(Some(Beside {
            machines: std::iter::once(asked).chain(beside).collect(),
            refused,
        }))
    }

    /// The machine called `name`, as [`Resolution::machine`] has it -- or,
    /// `whole`, as a command about every machine of the project has it --
    /// with the refusal of every part not built beside it, and its file as
    /// it is said ([`Resolution::machine_beside_unbuilt`]).
    fn asked(
        &self,
        name: &str,
        whole: bool,
    ) -> Result<(Asked, Option<(String, atomos_config::error::Error)>), Error> {
        // Every file read, and every machine assembled with the others: the
        // command's one assembly, of which nothing is refused to say but a
        // part not built.
        let mut unbuilt = None;
        let (machine, referred, refused) = if let Ok(assembled) = self.assembled() {
            let written = self.written()?;
            let (machine, &file) = assembled
                .machines
                .iter()
                .zip(&written.of_entry)
                .find(|(machine, _)| machine.name == name)
                .with_context(|| format!("{} has no machine called {name:?}", self.display))?;
            unbuilt = assembled
                .not_built()
                .map(|refusal| (written.files[file].display.clone(), refusal));
            (machine.clone(), assembled.referred.clone(), Vec::new())
        } else {
            let (machine, beside, refused) = self.one(name, whole)?;
            let referred = std::iter::once(&machine)
                .chain(&beside)
                .flat_map(|machine| machine.config.references())
                .map(|reference| reference.entry.into_owned())
                .collect();
            (machine, referred, refused)
        };
        // A member of a router pair waits for what holds the pair's addresses.
        atomos_config::project::awaiting_vrrp(&self.display, &machine.config)?;
        Ok((
            Asked {
                machine,
                referred,
                refused,
            },
            unbuilt,
        ))
    }

    /// The machine called `name` assembled beside every other machine of
    /// the project whose file is not refused ([`Resolution::machine`]) --
    /// or, `whole`, refused for any: the machine, the others assembled with
    /// it, and each refusal of another machine's file that told it nothing.
    fn one(
        &self,
        name: &str,
        whole: bool,
    ) -> Result<(Machine, Vec<Machine>, Vec<Elsewhere>), Error> {
        let written = self.written()?;
        let files: Vec<(&atomos_config::project::Entry, String)> = self
            .project
            .machines
            .iter()
            .zip(&written.of_entry)
            .map(|(entry, &file)| (entry, written.files[file].display.clone()))
            .collect();
        let asked = files
            .iter()
            .position(|(entry, _)| entry.name.value == name)
            .with_context(|| format!("{} has no machine called {name:?}", self.display))?;
        let one = atomos_config::project::told::assemble_one(
            &self.project,
            &self.display,
            &files,
            |index| self.image_file(written, index),
            |index| self.facing(written, index),
            asked,
        )
        .map_err(|unassembled| match unassembled {
            atomos_config::project::told::Unassembled::Refused(refused) => {
                self.waited(refused.into())
            }
            atomos_config::project::told::Unassembled::Told(told) if whole => {
                self.waited(told.refusal.into())
            }
            atomos_config::project::told::Unassembled::Told(told) => {
                let said = told.to_string();
                self.waited(told.refusal.into()).context(said)
            }
        })?;
        // A refusal at a value not run waits for the build, said as such
        // (R139-7): no refusal of another machine's file.
        let refused: Vec<Elsewhere> = one
            .refused
            .into_iter()
            .filter_map(|(of, refusal)| {
                Some(Elsewhere {
                    machines: of
                        .into_iter()
                        .map(|index| files[index].0.name.value.to_string())
                        .collect(),
                    refusal: self.standing_left(refusal)?,
                })
            })
            .collect();
        let refused = if whole {
            match atomos_config::error::Error::every(
                refused.into_iter().map(|one| one.refusal).collect(),
            ) {
                Some(refused) => return Err(refused.into()),
                None => Vec::new(),
            }
        } else {
            refused
        };
        // Each with its own variables as its file filled them.
        let made = |(entry, path, config, used): atomos_config::project::told::Assembled<'_>| {
            let own = written
                .files
                .iter()
                .find(|file| file.display == path)
                .and_then(|file| file.variables.as_ref());
            self.made(entry, config, &used, own)
        };
        let beside = one.beside.into_iter().map(made).collect();
        Ok((made(one.asked), beside, refused))
    }

    /// Each refusal of another machine's file of the project than `asked`'s,
    /// which told it nothing (`refused`), said whole as a warning -- each
    /// diagnostic as a compiler shows it, its line shown, masked
    /// (D-20261225-0413-6) -- once in a command; and, after them, that what
    /// only every machine's file of the project says is checked without
    /// those machines, and again once the refusal is mended.
    pub(crate) fn elsewhere(
        &self,
        output: &Output,
        asked: &atomos_config::schema::Config,
        refused: &[Elsewhere],
    ) {
        let source = |file: &str| self.text_of(file);
        let (diagnostics, waiting) = unsaid(&self.said, &source, &asked_as(asked), refused);
        for diagnostic in &diagnostics {
            output.diagnostic(
                &atomos_config::warnings::ANOTHER_MACHINE_REFUSED,
                diagnostic,
            );
        }
        if let Some(waiting) = waiting {
            output.finding(&atomos_config::warnings::ANOTHER_MACHINE_REFUSED, &waiting);
        }
    }

    /// The text of the file the commands name `file` as this reading read
    /// it -- the project's, or a machine's -- or, of any other, as this
    /// thread last read it.
    fn text_of(&self, file: &str) -> Option<String> {
        if file == self.display {
            return Some(self.source.clone());
        }
        self.written
            .get()
            .and_then(|written| written.files.iter().find(|one| one.display == file))
            .map(|one| one.source.clone())
            .or_else(|| READ.with_borrow(|read| read.get(file).cloned()))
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
    fn refusal(&self) -> atomos_config::error::Error {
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

/// The name the warnings of [`Resolution::elsewhere`] call the machine
/// `asked` by: a pair's two members are of one file, and asked as one.
fn asked_as(asked: &atomos_config::schema::Config) -> String {
    asked
        .pair
        .as_ref()
        .map_or_else(|| asked.name.value.to_string(), |pair| pair.name.clone())
}

/// What [`Resolution::elsewhere`] says of `refused` to the machine called
/// `asked` that the command has not said to it yet -- each diagnostic, its
/// lines from the text `source` gives, and what waits for those files.
/// What is said is kept in `said`, each refusal by the machine it was said
/// to, a pair's two members as one, and its diagnostic whole: a command
/// that reads its machine twice -- a publication reads it for the key it
/// is taken by, and again as it pushes -- or a pair's two members says each
/// once to each machine.
fn unsaid(
    said: &Mutex<BTreeSet<String>>,
    source: &dyn Fn(&str) -> Option<String>,
    asked: &str,
    refused: &[Elsewhere],
) -> (Vec<atomos_output::Diagnostic>, Option<String>) {
    let first = |one: String| {
        said.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(one)
    };
    let mut diagnostics = Vec::new();
    for one in refused {
        let above = format!(
            "the file of {} is refused, and {asked} is told nothing it says",
            one.machines.join(" and ")
        );
        for diagnostic in one.refusal.diagnostics() {
            let shown = diagnostic
                .rendered(source)
                .within(&format!("{above}: {}", diagnostic.entry.id));
            let whole = format!(
                "{asked}\n{}\n{}",
                shown.header(),
                shown.laid_out(None).join("\n")
            );
            if first(whole) {
                diagnostics.push(shown);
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
    /// Verifies: REQ-CONFIG-725. Technique: partition. Oracle: specification.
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
        let refused = crate::reading::resolution(&project)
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
        let kept = std::sync::Mutex::default();
        let said = |asked: &str| {
            let (diagnostics, waiting) = super::unsaid(&kept, &|_| None, asked, &refused());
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
