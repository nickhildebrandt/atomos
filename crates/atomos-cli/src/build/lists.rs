// SPDX-License-Identifier: Apache-2.0

//! What each program of atomos's an image takes is built from: the crates of
//! the list its release wrote beside it (roadmap M4.102), read for the bill
//! and the record of the build.

use anyhow::Error;

use super::Booted;
use crate::program::Where;

/// What each program handed for the image is built from, by its name: the
/// list beside each, where the release that built it wrote one
/// ([`atomos_engine::sbom::crates`]). Of the init, of the `programs` the
/// configuration's modules run and of the atomos Desktop's in `booted`, each
/// from where atomos's programs are.
pub(super) fn built_from(
    asked: &Where<'_>,
    (booted, programs): (&Booted, &atomos_engine::deliver::Programs),
) -> Result<atomos_engine::sbom::crates::Lists, Error> {
    let mut names: Vec<&str> = programs.keys().map(String::as_str).collect();
    names.push(atomos_programs::INIT.name);
    if let Some(desktop) = &booted.desktop {
        for program in desktop.programs() {
            names.push(program);
        }
    }
    asked.programs.crates(names)
}

#[cfg(test)]
mod tests {
    use super::super::tests::desktop_laid_in;
    use crate::shipped::Directory;

    /// A list of one crate, `name`, as a release writes it.
    fn list_of(name: &str) -> String {
        format!(
            "# The crates a program is built from\n{name} 1.0.0 {} required\n",
            "ab".repeat(32)
        )
    }

    /// `files` written into `at`, each with its contents.
    fn put(at: &std::path::Path, files: &[(&str, &str)]) {
        for (file, contents) in files {
            let path = at.join(file);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, contents).expect("written");
        }
    }

    /// Each program of `lists` with each crate of its list, in order.
    fn names(lists: &atomos_engine::sbom::crates::Lists) -> Vec<(String, String)> {
        lists
            .iter()
            .flat_map(|(program, list)| {
                list.iter()
                    .map(move |linked| (program.clone(), linked.name.clone()))
            })
            .collect()
    }

    /// The programs `names` taken, each with what every machine's modules
    /// run: every image's programs but the init, which the boot carries --
    /// the time service, atomos Setup's install program and the power
    /// service.
    fn taken(names: &[&str]) -> atomos_engine::deliver::Programs {
        names
            .iter()
            .copied()
            .chain(
                atomos_programs::every_image()
                    .into_iter()
                    .filter(|program| **program != atomos_programs::INIT)
                    .map(|program| program.name),
            )
            .map(|name| (name.to_owned(), Vec::new()))
            .collect()
    }

    #[test]
    fn each_program_taken_is_built_from_the_list_beside_it_and_one_without_from_none() {
        // Requirement: the bill names, beneath each program the image
        // holds -- the init, those its modules run and the atomos Desktop's
        // -- the crates of the list the release wrote beside it, and makes
        // up none where no list is (roadmap M4.102). Technique: one of each
        // way a program is in the directory `--programs` names -- taken with
        // a list, taken without one, not taken, laid with the desktop.
        // Oracle: the lists written here.
        let at = tempfile::tempdir().expect("a directory");
        put(
            at.path(),
            &[
                ("crates/atomos-init", &list_of("thiserror")),
                ("crates/atomos-time", &list_of("serde")),
                ("crates/atomos-power", &list_of("rustix")),
                ("crates/atomos-pools", &list_of("libc")),
                ("crates/atomos-node", &list_of("prost")),
                ("crates/atomos-compositor", &list_of("smallvec")),
                ("crates/atomos-reflect", &list_of("hex")),
            ],
        );
        let asked = crate::program::Where {
            programs: Directory::named(at.path()),
            ..crate::program::Where::default()
        };
        // The updater, the feeds' fetcher, the loader, the keyring and the
        // dynamic DNS client taken, with no list written for them.
        let booted = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: None,
        };
        let beside = [
            atomos_programs::UPDATE.name,
            atomos_programs::FEEDS.name,
            atomos_programs::INGRESS.name,
            atomos_programs::KEYRING.name,
            atomos_programs::DYNDNS.name,
        ];
        let programs = taken(&[&beside[..], &[atomos_programs::POOLS.name]].concat());
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-pools".to_owned(), "libc".to_owned()),
                ("atomos-power".to_owned(), "rustix".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
        // Taken, its list is read; the pools not taken, theirs is not.
        let programs = taken(&[&beside[..], &[atomos_programs::NODE.name]].concat());
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-node", "atomos-power", "atomos-time"]
        );
        // Only what every machine's modules run taken, the time service and
        // the power service: their lists and the init's.
        let lists = super::built_from(&asked, (&booted, &taken(&[]))).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-power", "atomos-time"]
        );
        // The desktop's programs, by the lists in the same directory: the
        // compositor's read, the other programs' -- with none written --
        // none.
        desktop_laid_in(at.path());
        let with_its_desktop = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: Some(asked.programs.desktop().expect("the desktop laid")),
        };
        let lists = super::built_from(&asked, (&with_its_desktop, &taken(&[]))).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-compositor".to_owned(), "smallvec".to_owned()),
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-power".to_owned(), "rustix".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
        // The reflector taken, its list is read as every other program's:
        // the record names it with its crates (line K's first run on real
        // machines named it without, 2026-12-23).
        let programs = taken(&[atomos_programs::REFLECT.name]);
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-power".to_owned(), "rustix".to_owned()),
                ("atomos-reflect".to_owned(), "hex".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
    }

    #[test]
    fn every_program_an_image_takes_is_recorded_with_the_list_beside_it() {
        // Requirement: the record names each program of atomos's an image
        // takes with the crates its release listed beside it (roadmap
        // M4.102) -- atomos-reflect once taken and not read (line K's first
        // run on real machines, 2026-12-23). Technique: exhaustive over the
        // package's programs for images, every one taken. Oracle: the
        // package's assets, an independent list -- but the test daemon,
        // which a test's own layer lays, never a build, and the device
        // signer, in no image until a module asks it (docs/releases.md).
        let at = tempfile::tempdir().expect("a directory");
        let programs = crate::shipped::released_for_images();
        assert!(programs.len() >= 9, "{programs:?}");
        for program in &programs {
            put(
                at.path(),
                &[(&format!("crates/{program}"), &list_of("libc"))],
            );
        }
        let asked = crate::program::Where {
            programs: Directory::named(at.path()),
            ..crate::program::Where::default()
        };
        let booted = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: None,
        };
        // Every one taken that a build takes: the init always, the test
        // daemon never.
        let taken: atomos_engine::deliver::Programs = programs
            .iter()
            .filter(|program| {
                *program != atomos_programs::INIT.name && *program != atomos_programs::TESTD.name
            })
            .map(|program| (program.clone(), Vec::new()))
            .collect();
        let lists = super::built_from(&asked, (&booted, &taken)).expect("read");
        let expected: Vec<&str> = programs
            .iter()
            .map(String::as_str)
            .filter(|program| *program != atomos_programs::TESTD.name)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn a_list_beside_a_program_that_is_no_list_is_refused_naming_it() {
        // Requirement: a list the release did not write is said, never
        // read in part or passed over (roadmap M4.102). Technique: one
        // breaker of each kind -- no list's lines, no file to read. Oracle:
        // the refusal's words.
        let at = tempfile::tempdir().expect("a directory");
        put(at.path(), &[("crates/atomos-init", "anyhow 1.0.0\n")]);
        std::fs::create_dir_all(at.path().join("crates/atomos-pools/inside")).expect("made");
        let programs = Directory::named(at.path());
        let said = atomos_error::said(
            programs
                .crates([atomos_programs::INIT.name])
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.contains(&format!(
                "{}/crates/atomos-init is no list",
                at.path().display()
            )) && said.contains("release_crates")
                && said.contains("line 1 is no crate"),
            "{said}"
        );
        let said = atomos_error::said(
            programs
                .crates([atomos_programs::POOLS.name])
                .expect_err("a directory")
                .as_ref(),
        );
        assert!(
            said.starts_with(&format!(
                "cannot read {}/crates/atomos-pools: ",
                at.path().display()
            )),
            "{said}"
        );
    }
}
