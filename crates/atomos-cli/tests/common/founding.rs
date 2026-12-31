// SPDX-License-Identifier: Apache-2.0

//! A project a test founds to work on its administrators and their keys:
//! one machine with nothing to build, its first administrator ada with a
//! secret in its vault, another admitted beside her, and the files an act
//! on them changes, read before and after it.

use std::path::{Path, PathBuf};

use super::{PHRASE, Workspace, opened, run, run_as, stored};

/// A project of one machine, `gw`, with nothing in it to build.
///
/// Its plane is on gw: the project is managed once it admits a second
/// administrator (Q-511), so gw never sleeps.
const PROJECT: &str = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
                       machines:\n  - name: gw\n    instances: one\nplane: gw\n";

/// A directory of this test's own, with [`PROJECT`] in it -- and its
/// administrators, where `administrators` lists any.
pub(crate) fn project_with(name: &str, administrators: &str) -> Workspace {
    let at = Workspace::new(&format!("admin-{name}"));
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!("{PROJECT}{administrators}"),
    )
    .expect("a project");
    std::fs::write(at.join("gw.atomos.yaml"), "# gw, with nothing to build\n").expect("gw");
    atomos_config::recommended::write(&at).expect("its choices written");
    at
}

/// Where the public half of the key at `file` is.
pub(crate) fn public_of(file: &Path) -> PathBuf {
    beside(file, ".pub")
}

/// `file`, with `suffix` after its name.
pub(crate) fn beside(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Every file a renewal changes in `at`, as it is: the project, its vault,
/// and the key with what is kept beside it.
pub(crate) fn files_of(at: &Path) -> Vec<Option<String>> {
    let key = super::administrator_key(at);
    [
        at.join("atomos.project.yaml"),
        at.join("atomos.project.vault"),
        key.clone(),
        public_of(&key),
        beside(&key, ".previous"),
        beside(&key, ".renewing"),
    ]
    .iter()
    .map(|file| std::fs::read_to_string(file).ok())
    .collect()
}

/// A project in `at` whose first administrator is ada, by `atomos admin
/// init`, with `isp` in its vault: answers ada's key's file.
pub(crate) fn founded(at: &Path) -> PathBuf {
    let (ok, said) = run(
        at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = stored(at, &["vault", "set", "isp"], (PHRASE, "hunter2"));
    assert!(ok, "{said}");
    super::administrator_key(at)
}

/// `atomos admin add <name> --right=full` in `at`, by the first
/// administrator, of the person whose key is `key`, vouched for by its
/// fingerprint.
pub(crate) fn admits(at: &Path, key: &Path, name: &str) {
    let fingerprint = opened(key).public().expect("public").fingerprint();
    let (ok, said) = run(
        at,
        &[
            "admin",
            "add",
            name,
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
}

/// The admission register of the project in `at`, which has no plane,
/// begun by `atomos device admit <machine>` -- its endorsement key's public
/// area in a file of `at` -- run by the owner whose key is `key`: what the
/// recovery key's succession is judged by (D-20261231-0245), which a
/// project keeping no register admits nobody by.
pub(crate) fn register_begun(at: &Path, key: &Path, machine: &str) {
    let file = format!("{machine}.ek.pub");
    std::fs::write(at.join(&file), format!("the public area of {machine}'s EK")).expect("written");
    let (ok, said) = run_as(
        at,
        key,
        &[
            "device",
            "admit",
            machine,
            "--identity",
            &file,
            "--role",
            "endpoint",
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("is founded"), "{said}");
}
