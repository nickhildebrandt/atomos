// SPDX-License-Identifier: Apache-2.0

//! Which settings file each machine a command builds is bound by (roadmap
//! M3.198).
//!
//! A settings file describes exactly one machine ([the settings
//! file](../../../docs/settings.md)), and names it: its `hostname` is the
//! machine's name in the project. So `atomos build`, `atomos test` and
//! `atomos validate` take `--settings` once for each machine they are to bind,
//! and each file goes to the machine it names -- matched once, by
//! [`assigned`], before anything is built or bound, so that each machine's
//! build is handed its own file ([`Assigned`]) and no other, and never one
//! value every machine of the command shares.
//!
//! A class's device's settings name no machine: its image names it at boot
//! from its machine ID (Q-273), and a `hostname` in them is refused at its
//! line (rule 4). Such a file goes to the one machine a command binds; where
//! it binds several -- a project's test world, every machine of a project --
//! it names none of them and is refused, and the class is bound by the
//! sockets its own file names, alike for every device of it (Q-119).

use std::path::{Path, PathBuf};

use atomos_config::name::MachineName;
use atomos_error::Error;

use crate::reading::Place;

/// A machine a command builds or binds, with the settings file given for it,
/// where one is: made by [`assigned`] alone, or [`Assigned::unbound`] for a
/// build no settings file binds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Assigned<'a> {
    /// The machine.
    place: &'a Place,
    /// Its settings file, where `--settings` gave one that names it.
    settings: Option<&'a Path>,
}

impl<'a> Assigned<'a> {
    /// `place`, bound by no settings file: a build that takes none -- the
    /// prober's, the lock list's raise.
    pub(crate) const fn unbound(place: &'a Place) -> Self {
        Self {
            place,
            settings: None,
        }
    }

    /// The machine.
    pub(crate) const fn place(self) -> &'a Place {
        self.place
    }

    /// Its settings file, where one was given for it.
    pub(crate) const fn settings(self) -> Option<&'a Path> {
        self.settings
    }
}

/// Every machine a command builds, in the command's order, each with its own
/// settings file or none ([`assigned`]).
#[derive(Debug)]
pub(crate) struct Assignment<'a> {
    /// The machines.
    places: &'a [Place],
    /// The settings file of each, in their order.
    settings: Vec<Option<&'a Path>>,
}

impl<'a> Assignment<'a> {
    /// Each machine with its settings, in the order the command builds them.
    pub(crate) fn each(&self) -> impl Iterator<Item = Assigned<'a>> + '_ {
        self.places
            .iter()
            .zip(&self.settings)
            .map(|(place, settings)| Assigned {
                place,
                settings: *settings,
            })
    }

    /// The machines, without their settings: what a step that binds none
    /// reads -- the cache's hold on their builds.
    pub(crate) const fn places(&self) -> &'a [Place] {
        self.places
    }
}

/// Each of `given`, the files `--settings` names, assigned to the machine of
/// `places` -- the machines the command builds or binds -- that it names by
/// its `hostname`, its name in the project ([`MachineName`]); a file that
/// names none, to the one machine where there is one. Every file read, by the
/// one reader, before anything is built.
///
/// # Errors
///
/// A file that cannot be read, or contradicts itself; one that names a
/// machine the command does not bind -- one the project has, or one it has
/// not ([`unbuilt`]); one that names none where the command
/// binds several; two for one machine; and any for an image built already,
/// whose settings were its build's. Each said in a sentence that names the
/// files.
pub(crate) fn assigned<'a>(
    places: &'a [Place],
    given: &'a [PathBuf],
) -> Result<Assignment<'a>, Error> {
    if let (Some(path), Some(Place::File(image))) = (
        given.first(),
        places.iter().find(|place| matches!(place, Place::File(_))),
    ) {
        return Err(Error::message(format!(
            "--settings {} binds a configuration as it is built, and {} is an image built \
             already, bound by the settings its build was given",
            path.display(),
            image.display()
        )));
    }
    let mut settings: Vec<Option<&'a Path>> = vec![None; places.len()];
    for path in given {
        let read = crate::reading::settings_read(path, None)?;
        let at = match read.hostname.as_deref() {
            Some(hostname) => match places.iter().position(|place| named(place, hostname)) {
                Some(at) => at,
                None => return Err(unbuilt(path, hostname, places)),
            },
            None => match places {
                [_] => 0,
                _ => {
                    return Err(Error::message(format!(
                        "{} names no machine -- it has no `hostname` -- and this command binds \
                     several: {}. Name the machine in it by its `hostname`; a class's device's \
                     settings name none (Q-273), and where several machines are bound a class \
                     is bound by the `socket:` its own file names (Q-119)",
                        path.display(),
                        built(places)
                    )));
                }
            },
        };
        if let Some(first) = settings[at].replace(path) {
            return Err(Error::message(format!(
                "{} and {} are both the settings of {}, and a machine is bound by one: give \
                 --settings one file for each machine",
                first.display(),
                path.display(),
                crate::testing::named(&places[at])
            )));
        }
    }
    Ok(Assignment { places, settings })
}

/// The one machine `place`, bound by `settings` where they are given: held to
/// it as [`assigned`] holds several -- for a command of one machine, an
/// installation or a publication, the settings name it or none.
///
/// # Errors
///
/// As [`assigned`].
pub(crate) fn alone<'a>(
    place: &'a Place,
    settings: Option<&'a PathBuf>,
) -> Result<Assigned<'a>, Error> {
    let given = settings.map_or(&[][..], std::slice::from_ref);
    let assignment = assigned(std::slice::from_ref(place), given)?;
    Ok(Assigned {
        place,
        settings: assignment.settings.into_iter().flatten().next(),
    })
}

/// The refusal of the settings file `path`, whose `hostname` names no machine
/// of `places`, those the command builds or binds: a machine of the project
/// all the same, which this command does not build -- refused rather than
/// left unused, as a file given for nothing is a file given by mistake -- or
/// one the project does not have.
fn unbuilt(path: &Path, hostname: &str, places: &[Place]) -> Error {
    let of_the_project = places
        .iter()
        .find_map(Place::project)
        .and_then(|project| crate::reading::places(Some(project)).ok())
        .is_some_and(|every| every.iter().any(|place| named(place, hostname)));
    if of_the_project {
        Error::message(format!(
            "{} is the settings of {hostname}, as its `hostname` says: a machine of the project \
             that this command does not build -- it builds and binds {} alone. Give --settings \
             the files of the machines it builds, or name {hostname} among them",
            path.display(),
            built(places)
        ))
    } else {
        Error::message(format!(
            "{} is the settings of {hostname}, as its `hostname` says, and the project has no \
             machine of that name: this command binds {}",
            path.display(),
            built(places)
        ))
    }
}

/// Whether `place` is the machine whose name a settings file's `hostname`
/// says: a machine of the project, by its name there ([`MachineName`]).
fn named(place: &Place, hostname: &str) -> bool {
    matches!(place, Place::Machine { name, .. } if MachineName::new(name.clone()) == *hostname)
}

/// The machines `places` are, by their names, as a sentence lists them.
fn built(places: &[Place]) -> String {
    places
        .iter()
        .map(crate::testing::named)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{alone, assigned};
    use crate::reading::Place;

    /// The machine `name` of the project at `at`, as the project lists it:
    /// the project is read, so it is written first ([`project`]).
    fn machine(at: &Path, name: &str) -> Place {
        Place::Machine {
            project: crate::reading::resolution(&at.join("atomos.project.yaml"))
                .expect("the project reads"),
            name: name.to_owned(),
            file: at.join(format!("{name}.atomos.yaml")),
            whole: false,
        }
    }

    /// A project in `at` of the machines `names`, each with its file.
    fn project(at: &Path, names: &[&str]) {
        let machines = names
            .iter()
            .map(|name| format!("  - name: {name}\n    instances: one\n"))
            .collect::<Vec<_>>()
            .concat();
        std::fs::write(
            at.join("atomos.project.yaml"),
            format!("name: test\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n{machines}"),
        )
        .expect("a project");
        for name in names {
            std::fs::write(at.join(format!("{name}.atomos.yaml")), "target: vm\n")
                .expect("a machine");
        }
        atomos_config::recommended::write(at).expect("its choices written");
    }

    /// A settings file `file` in `at` that says `text`.
    fn settings(at: &Path, file: &str, text: &str) -> PathBuf {
        let path = at.join(file);
        std::fs::write(&path, text).expect("the settings");
        path
    }

    /// What `assigned` makes of `places` and `given`: each machine's name
    /// with its file's, in order -- or what it refuses with.
    fn made(places: &[Place], given: &[PathBuf]) -> Result<Vec<(String, Option<PathBuf>)>, String> {
        assigned(places, given)
            .map(|assignment| {
                assignment
                    .each()
                    .map(|machine| {
                        (
                            crate::testing::named(machine.place()),
                            machine.settings().map(Path::to_path_buf),
                        )
                    })
                    .collect()
            })
            .map_err(|error| atomos_error::said(error.as_ref()))
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn each_settings_file_goes_to_the_machine_its_hostname_names_and_no_other() {
        // Partition over several machines built: no file, one file, a file
        // for every machine, given in another order than the machines'.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        project(at, &["gw01", "files", "nas"]);
        let places = [
            machine(at, "gw01"),
            machine(at, "files"),
            machine(at, "nas"),
        ];
        let gw01 = settings(at, "a.yaml", "hostname: gw01\n");
        let files = settings(at, "b.yaml", "hostname: files\n");
        let nas = settings(at, "c.yaml", "hostname: nas\n");
        assert_eq!(
            made(&places, &[]),
            Ok(vec![
                ("gw01".to_owned(), None),
                ("files".to_owned(), None),
                ("nas".to_owned(), None),
            ])
        );
        assert_eq!(
            made(&places, std::slice::from_ref(&files)),
            Ok(vec![
                ("gw01".to_owned(), None),
                ("files".to_owned(), Some(files.clone())),
                ("nas".to_owned(), None),
            ])
        );
        // The machines themselves, in the command's order, whatever the
        // files' order.
        let given = [nas.clone(), gw01.clone(), files.clone()];
        let assignment = assigned(&places, &given).expect("assigned");
        assert_eq!(
            assignment
                .places()
                .iter()
                .map(crate::testing::named)
                .collect::<Vec<_>>(),
            ["gw01", "files", "nas"]
        );
        assert_eq!(
            made(&places, &[nas.clone(), gw01.clone(), files.clone()]),
            Ok(vec![
                ("gw01".to_owned(), Some(gw01)),
                ("files".to_owned(), Some(files)),
                ("nas".to_owned(), Some(nas)),
            ])
        );
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn one_machine_takes_a_file_that_names_it_or_none_and_refuses_another_s() {
        // Partition over one machine built: no file, a file without a
        // `hostname`, one that names it, one that names another machine of
        // its project -- which the command does not build -- and one that
        // names a machine the project has not.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        project(at, &["gw01", "files"]);
        let places = [machine(at, "gw01")];
        let unnamed = settings(at, "class.yaml", "networks: []\n");
        let named = settings(at, "gw01.yaml", "hostname: gw01\n");
        let other = settings(at, "files.yaml", "hostname: files\n");
        assert_eq!(made(&places, &[]), Ok(vec![("gw01".to_owned(), None)]));
        assert_eq!(
            made(&places, std::slice::from_ref(&unnamed)),
            Ok(vec![("gw01".to_owned(), Some(unnamed))])
        );
        assert_eq!(
            made(&places, std::slice::from_ref(&named)),
            Ok(vec![("gw01".to_owned(), Some(named.clone()))])
        );
        assert_eq!(
            made(&places, std::slice::from_ref(&other)),
            Err(format!(
                "{} is the settings of files, as its `hostname` says: a machine of the project \
                 that this command does not build -- it builds and binds gw01 alone. Give \
                 --settings the files of the machines it builds, or name files among them",
                other.display()
            ))
        );
        let stranger = settings(at, "nas.yaml", "hostname: nas\n");
        assert_eq!(
            made(&places, std::slice::from_ref(&stranger)),
            Err(format!(
                "{} is the settings of nas, as its `hostname` says, and the project has no \
                 machine of that name: this command binds gw01",
                stranger.display()
            ))
        );
        // `alone` holds the one machine of a command of one the same way.
        let place = &places[0];
        assert_eq!(
            alone(place, Some(&named))
                .expect("it names gw01")
                .settings(),
            Some(named.as_path())
        );
        assert_eq!(alone(place, None).expect("none").settings(), None);
        let refused = alone(place, Some(&other)).expect_err("another machine's");
        assert!(
            atomos_error::said(refused.as_ref()).contains("it builds and binds gw01 alone"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_naming_no_machine_built_none_among_several_or_one_machine_twice_is_refused() {
        // The invalid classes over several machines built: a `hostname` no
        // machine has, no `hostname` at all, and two files naming one.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        project(at, &["gw01", "files"]);
        let places = [machine(at, "gw01"), machine(at, "files")];
        let unknown = settings(at, "nas.yaml", "hostname: nas\n");
        assert_eq!(
            made(&places, std::slice::from_ref(&unknown)),
            Err(format!(
                "{} is the settings of nas, as its `hostname` says, and the project has no \
                 machine of that name: this command binds gw01, files",
                unknown.display()
            ))
        );
        let unnamed = settings(at, "desk.yaml", "networks: []\n");
        assert_eq!(
            made(&places, std::slice::from_ref(&unnamed)),
            Err(format!(
                "{} names no machine -- it has no `hostname` -- and this command binds several: \
                 gw01, files. Name the machine in it by its `hostname`; a class's device's \
                 settings name none (Q-273), and where several machines are bound a class is \
                 bound by the `socket:` its own file names (Q-119)",
                unnamed.display()
            ))
        );
        let first = settings(at, "gw01.yaml", "hostname: gw01\n");
        let second = settings(at, "gw01-again.yaml", "hostname: gw01\n");
        assert_eq!(
            made(&places, &[first.clone(), second.clone()]),
            Err(format!(
                "{} and {} are both the settings of gw01, and a machine is bound by one: give \
                 --settings one file for each machine",
                first.display(),
                second.display()
            ))
        );
        // One machine alone: two files for it, one of them without a
        // `hostname`, are two for one machine all the same.
        let alone = [machine(at, "gw01")];
        let why = made(&alone, &[unnamed.clone(), first]).expect_err("two for gw01");
        assert!(why.contains("are both the settings of gw01"), "{why}");
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_that_does_not_read_or_one_for_an_image_is_refused_before_anything_else() {
        // An image built already was bound by its build's settings, and a
        // file the reader refuses is refused at its line, by the one reader.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        project(at, &["gw01"]);
        let image = at.join("gw01.efi");
        let file = settings(at, "gw01.yaml", "hostname: gw01\n");
        assert_eq!(
            made(&[Place::File(image.clone())], std::slice::from_ref(&file)),
            Err(format!(
                "--settings {} binds a configuration as it is built, and {} is an image built \
                 already, bound by the settings its build was given",
                file.display(),
                image.display()
            ))
        );
        assert_eq!(
            made(&[Place::File(image)], &[]).map(|each| each.len()),
            Ok(1)
        );
        let broken = settings(at, "broken.yaml", "hostname: [gw01\n");
        let why = made(&[machine(at, "gw01")], std::slice::from_ref(&broken)).expect_err("unread");
        assert!(why.contains(&broken.display().to_string()), "{why}");
        let missing = at.join("missing.yaml");
        let why = made(&[machine(at, "gw01")], std::slice::from_ref(&missing)).expect_err("absent");
        assert!(why.contains(&missing.display().to_string()), "{why}");
    }

    proptest::proptest! {
        // Each case writes a project of five machines and up to five small
        // settings files: 64 reach every subset's size and many orders
        // within a test's time.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-CONFIG-716. Technique: property. Oracle: specification.
        #[test]
        fn whatever_their_order_each_file_is_its_machine_s(
            named in proptest::sample::subsequence(vec![0_usize, 1, 2, 3, 4], 0..=5),
            order in proptest::collection::vec(proptest::num::usize::ANY, 5),
        ) {
            // Invariant: of any machines' files, given in any order, each
            // machine has the file that names it, and every other none.
            let directory = tempfile::tempdir().expect("a directory");
            let at = directory.path();
            let names = ["gw01", "files", "nas", "desk", "printer"];
            project(at, &names);
            let places: Vec<Place> = names.iter().map(|name| machine(at, name)).collect();
            let mut given: Vec<PathBuf> = named
                .iter()
                .map(|&index| settings(at, &format!("{index}.yaml"), &format!("hostname: {}\n", names[index])))
                .collect();
            for (at, swap) in order.iter().enumerate().take(given.len()) {
                let with = swap % given.len();
                given.swap(at, with);
            }
            let made = made(&places, &given).expect("assigned");
            for (index, (name, file)) in made.iter().enumerate() {
                proptest::prop_assert_eq!(name, names[index]);
                proptest::prop_assert_eq!(
                    file.clone(),
                    named.contains(&index).then(|| at.join(format!("{index}.yaml")))
                );
            }
        }
    }
}
