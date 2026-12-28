// SPDX-License-Identifier: Apache-2.0

//! The tests' one helper written into a test's files on disk
//! (`atomos_config::recommended::write`, decision 0100): every line a
//! refusal of the files proposes, where it says, so that the files then
//! read as `atomos validate` reads them -- for a project's directory, its
//! project file, a machine's file beside one, and a machine's file alone --
//! and nothing written twice, no file made, and a file the reader refuses
//! refused.

use std::path::Path;

use atomos_config::project;

use crate::common;

/// A project of two machines, `gw` between the office's network and the
/// internet and the laptop on none, that writes no choice of its own.
const PROJECT: &str = "name: office\ndomain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                       192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n\
                       machines:\n  - name: gw\n    instances: one\n  - name: laptop\n    \
                       instances: one\n";

/// `gw`'s file: it provides the office's network and asks upstream.
const GW: &str = "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
                  consumer\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                  unlock: passphrase\n";

/// The laptop's file: a person's account.
const LAPTOP: &str = "users:\n  - name: ada\n    service: false\n";

/// A directory of this test's own, with `files` written into it, each by its
/// name.
fn a_directory_with(files: &[(&str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for (name, text) in files {
        std::fs::write(directory.path().join(name), text).expect("written");
    }
    directory
}

/// The text of the file `name` in `at`.
fn text(at: &Path, name: &str) -> String {
    std::fs::read_to_string(at.join(name)).expect("the file")
}

/// Every machine of the project in `at`, read and assembled as `atomos
/// validate` reads them: never through the helper.
fn read_as_validate_reads(at: &Path) -> Vec<atomos_config::schema::Config> {
    let read = project::read(project::FILE, &text(at, project::FILE)).expect("the project reads");
    let files = read
        .machines
        .iter()
        .map(|entry| {
            let machine =
                project::image(&entry.file(), &text(at, &entry.file())).expect("the machine");
            (entry, entry.file(), machine)
        })
        .collect();
    project::assemble_every(&read, project::FILE, files)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .map(|(_, _, config)| config)
        .collect()
}

#[test]
fn a_project_s_files_are_given_every_choice_its_refusal_proposes_once() {
    for named in ["", project::FILE, "gw.atomos.yaml"] {
        let directory = a_directory_with(&[
            (project::FILE, PROJECT),
            ("gw.atomos.yaml", GW),
            ("laptop.atomos.yaml", LAPTOP),
        ]);
        let at = directory.path();
        atomos_config::recommended::write(&at.join(named)).expect("its choices written");
        // Each where the refusal says: the project's after its last line,
        // an account's shell after its name.
        let project_file = text(at, project::FILE);
        assert!(project_file.starts_with(PROJECT), "{project_file}");
        assert!(
            project_file.contains("\nthreats:\n  - feed: feodo"),
            "{project_file}"
        );
        assert!(
            project_file.contains("\ntime:\n  servers: ["),
            "{project_file}"
        );
        assert!(
            project_file.contains("\nsites:\n  - name: office\n"),
            "{project_file}"
        );
        assert!(
            text(at, "laptop.atomos.yaml")
                .starts_with("users:\n  - name: ada\n    shell: /bin/bash  #"),
            "{}",
            text(at, "laptop.atomos.yaml")
        );
        let [gw, laptop] = &read_as_validate_reads(at)[..] else {
            panic!("two machines");
        };
        assert_eq!(gw.keyboard.value, "us");
        assert_eq!(laptop.users[0].login_shell(), "/bin/bash");
        // Written once: a second time finds nothing missing.
        let before: Vec<String> = [project::FILE, "gw.atomos.yaml", "laptop.atomos.yaml"]
            .iter()
            .map(|name| text(at, name))
            .collect();
        atomos_config::recommended::write(at).expect("nothing left to write");
        let after: Vec<String> = [project::FILE, "gw.atomos.yaml", "laptop.atomos.yaml"]
            .iter()
            .map(|name| text(at, name))
            .collect();
        assert_eq!(before, after, "{named:?}");
    }
}

#[test]
fn a_machine_whose_file_is_not_there_is_given_none() {
    let directory = a_directory_with(&[(project::FILE, PROJECT), ("laptop.atomos.yaml", LAPTOP)]);
    let at = directory.path();
    atomos_config::recommended::write(at).expect("its choices written");
    assert!(!at.join("gw.atomos.yaml").exists(), "no file made");
    assert!(text(at, "laptop.atomos.yaml").contains("\ntarget: installation"));
}

#[test]
fn a_machine_s_file_alone_is_the_one_machine_of_a_project_of_nothing_else() {
    let directory = a_directory_with(&[("prober.atomos.yaml", "target: vm\n")]);
    let file = directory.path().join("prober.atomos.yaml");
    atomos_config::recommended::write(&file).expect("its choices written");
    let config = project::alone(
        "prober.atomos.yaml",
        "prober",
        &text(directory.path(), "prober.atomos.yaml"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(config.name.value, "prober");
    assert_eq!(config.locale.value, "C.UTF-8");
}

#[test]
fn files_the_reader_refuses_are_refused_as_it_says_and_left_as_they_were() {
    for (files, said) in [
        (vec![(project::FILE, "name: [\n")], "atomos.project.yaml"),
        (
            vec![(project::FILE, PROJECT), ("gw.atomos.yaml", "users: 3\n")],
            "gw.atomos.yaml",
        ),
        (vec![("gw.atomos.yaml", "users: 3\n")], "gw.atomos.yaml"),
        // A choice written where it does not apply: versions pushed to a
        // machine of a project that admits nobody.
        (
            vec![
                (project::FILE, PROJECT),
                (
                    "gw.atomos.yaml",
                    "networks:\n  - network: lan\nupdates: { reachable_from: [lan] }\n",
                ),
            ],
            "updates",
        ),
    ] {
        let directory = a_directory_with(&files);
        let at = directory.path();
        let named = if files.len() == 1 && files[0].0 != project::FILE {
            at.join(files[0].0)
        } else {
            at.to_owned()
        };
        let refused = atomos_config::recommended::write(&named).expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(refused.contains(said), "{refused}");
        for (name, written) in &files {
            assert_eq!(text(at, name), *written, "left as it was");
        }
    }
    // A directory where a machine's file would be is no file of it; and a
    // machine's file alone that is not there is said as the system says it.
    let directory = a_directory_with(&[(project::FILE, PROJECT)]);
    std::fs::create_dir(directory.path().join("gw.atomos.yaml")).expect("a directory in its place");
    atomos_config::recommended::write(directory.path()).expect("passed over");
    assert!(directory.path().join("gw.atomos.yaml").is_dir());
    let empty = tempfile::tempdir().expect("a directory of the test's own");
    let missing = atomos_config::recommended::write(&empty.path().join("nowhere.atomos.yaml"))
        .expect_err("no file");
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn a_machine_the_project_does_not_name_is_refused_by_its_name() {
    // Read with the project or alone, a machine the project has no entry
    // for is said by its name, at the project's `machines`.
    for refused in [
        atomos_config::recommended::machine(PROJECT, "printer", ""),
        atomos_config::recommended::assembled(
            project::FILE,
            PROJECT,
            &[("printer", "printer.atomos.yaml", "")],
        )
        .map(|mut every| every.remove(0)),
    ] {
        let Err(atomos_config::error::Error::Invalid(invalid)) = refused else {
            panic!("a machine of no entry, assembled");
        };
        assert_eq!(
            (
                invalid.path.as_str(),
                invalid.field.as_str(),
                invalid.problem.as_str()
            ),
            (project::FILE, "machines", "no machine called \"printer\"")
        );
    }
}

/// Verifies: REQ-DOCUMENT-6. Technique: partition. Oracle: specification.
/// The lines a refusal proposes for the project's metadata, pasted into a
/// file whose last value is a literal block (`|`), as an administrator's
/// signature is: the block ends at the first line indented less than its
/// content (YAML 1.2.2, 8.1.2), so the pasted lines are keys of their own
/// and the file reads, its block whole. Review 1, item 6: the refusal the
/// publish test met was its own -- it appended a second administrator to
/// the file's end, after these lines -- not the reader's or the paste's.
#[test]
fn the_metadata_pasted_after_a_literal_block_at_the_file_s_end_reads() {
    // An administrator admitted as `atomos admin init` writes one: the
    // file ends in the signature's literal block.
    let ending = common::administrators::admitted(PROJECT);
    assert!(
        ending.ends_with("-----END SSH SIGNATURE-----\n"),
        "{ending}"
    );
    let directory = a_directory_with(&[
        (project::FILE, &ending),
        ("gw.atomos.yaml", GW),
        ("laptop.atomos.yaml", LAPTOP),
    ]);
    let at = directory.path();
    atomos_config::recommended::write(at).expect("its choices written");
    let written = text(at, project::FILE);
    let block = written
        .find("-----END SSH SIGNATURE-----")
        .expect("the block");
    let organisation = written
        .find("\norganisation: ")
        .expect("the organisation pasted");
    assert!(block < organisation, "{written}");
    let read = project::read(project::FILE, &written)
        .unwrap_or_else(|error| panic!("{}\n{written}", atomos_error::said(&error)));
    assert_eq!(read.administrators.len(), 1);
    assert!(read.organisation.is_some() && read.title.is_some() && read.language.is_some());
    assert_eq!(read_as_validate_reads(at).len(), 2);
}
