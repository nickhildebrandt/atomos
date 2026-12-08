// SPDX-License-Identifier: Apache-2.0

//! `atomos init`, as somebody starting a project runs it (Q-223): in a
//! directory named for the machine, the passphrase from standard input as a
//! script gives it.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A directory of this test's own, named as a project is.
fn project(name: &str) -> PathBuf {
    // A parent of each test's own, as the tests run at once and each takes
    // its parent away when it is done.
    let at = std::env::temp_dir()
        .join(format!("atomos-init-{}-{name}", std::process::id()))
        .join(name);
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a directory");
    at
}

/// `atomos --yes <arguments>` in `at`, these lines on standard input.
fn run(at: &Path, arguments: &[&str], typed: &[&str]) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .arg("--yes")
        .args(arguments)
        .current_dir(at)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary");
    let mut input = child.stdin.take().expect("a pipe");
    for line in typed {
        writeln!(input, "{line}").expect("written");
    }
    drop(input);
    let out = child.wait_with_output().expect("it ends");
    let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), said)
}

const PHRASE: &str = "a passphrase for the new project";

#[test]
fn a_project_made_by_init_validates_and_its_secrets_stay_out_of_git() {
    let at = project("Office-GW");
    std::fs::write(at.join(".gitignore"), "target/").expect("one there already");
    let (ok, said) = run(&at, &["init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    // A project, and its one machine named after the directory, as a name
    // and a host name both take it.
    assert!(at.join("atomos.project.yaml").is_file(), "{said}");
    assert!(at.join("office-gw.atomos.yaml").is_file(), "{said}");
    let mode = |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&at.join("atomos.project.vault")), 0o600);
    assert_eq!(mode(&at.join("atomos.project.keys")), 0o700);
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("there"),
        "target/\n# The private halves of the keys atomos makes, and what a build makes again.\n\
         /atomos.project.keys/\n/.atomos/\n",
        "the keys and the project's cache, and not the vault, which is committed"
    );
    // What it wrote is a project, taken from the directory as it is.
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok && said.contains("office-gw.atomos.yaml"), "{said}");
    // A second init where there is one is refused.
    let (ok, said) = run(&at, &["init"], &[PHRASE, PHRASE]);
    assert!(
        !ok && said.contains("holds a configuration already"),
        "{said}"
    );
    let _ = std::fs::remove_dir_all(at.parent().expect("the test's own"));
}

#[test]
fn a_weak_passphrase_leaves_nothing_behind_to_start_again_from() {
    let at = project("lab");
    let (ok, said) = run(&at, &["init"], &["lab", "lab"]);
    assert!(!ok && said.contains("too weak"), "{said}");
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing left: {said}"
    );
    let (ok, said) = run(&at, &["init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    let _ = std::fs::remove_dir_all(at.parent().expect("the test's own"));
}

#[test]
fn what_is_there_already_is_kept_and_said_and_a_directory_that_is_not_there_is_refused() {
    let at = project("kept");
    // The keys directory made by hand, and a .gitignore that says both.
    std::fs::create_dir(at.join("atomos.project.keys")).expect("made");
    std::fs::set_permissions(
        at.join("atomos.project.keys"),
        std::fs::Permissions::from_mode(0o700),
    )
    .expect("the operator's alone");
    let gitignore = "/atomos.project.keys/\n/.atomos/\n";
    std::fs::write(at.join(".gitignore"), gitignore).expect("written");
    let (ok, said) = run(&at, &["init"], &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    assert!(said.contains("said both already"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("there"),
        gitignore,
        "nothing said twice"
    );
    // Named, and not there.
    let (ok, said) = run(&at, &["init", "missing"], &[PHRASE, PHRASE]);
    assert!(!ok && said.contains("reading missing"), "{said}");
    let _ = std::fs::remove_dir_all(at.parent().expect("the test's own"));
}
