// SPDX-License-Identifier: Apache-2.0

//! A project a test founds to work on its administrators and their keys:
//! one machine with nothing to build, its first administrator ada with a
//! secret in its vault, another admitted beside her, and the files an act
//! on them changes, read before and after it.

use std::path::{Path, PathBuf};

use super::{PHRASE, Workspace, opened, run, stored};

/// A project of one machine, `gw`, with nothing in it to build.
///
/// Its plane is on gw, so that it admits a second administrator: a project
/// without one has one (D-20261229-2152-16). gw never sleeps.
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

/// The project's plane written on its one machine, the one `atomos init`
/// made in `at`, by [`plane_written`]: a managed project, whose plane --
/// atomos Identity with it -- runs nowhere while the test does, as when
/// Identity is down (Q-353): what an administrator and the recovery key do
/// from their own computer needs none of it.
pub(crate) fn plane_on_its_machine(at: &Path) {
    let name = std::fs::read_dir(at)
        .expect("the project's directory")
        .map(|entry| entry.expect("an entry").path())
        .find_map(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".atomos.yaml"))
                .map(str::to_owned)
        })
        .expect("the machine's file");
    plane_written(at, &name);
}

/// The project in `at` managed with its plane on `machine`, one of its
/// machines, whose file is `<machine>.atomos.yaml` there: a project that
/// admits a second administrator writes where its plane runs, as one
/// without a plane has one (D-20261225-0852, D-20261229-2152-16), and the
/// plane's machine never sleeps: a machine that provides anything never
/// sleeps, which follows and is not written, so its file is left with no
/// `sleep` line, whether it had one or not, and the file written is read
/// back as one that says nothing of sleep, so never sleeps. The plane is
/// written before the administrators, whom `atomos admin add` admits after
/// it -- or a test by hand -- where the project, handed over from a build
/// before, does not write one already.
pub(crate) fn plane_written(at: &Path, machine: &str) {
    let file = at.join(format!("{machine}.atomos.yaml"));
    let text = std::fs::read_to_string(&file).expect("the machine");
    let kept: String = text
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("sleep:"))
        .collect();
    std::fs::write(&file, &kept).expect("written");
    let read = atomos_config::project::image(&file.display().to_string(), &kept)
        .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    assert!(
        read.sleep.is_none(),
        "the plane's machine reads as one that never sleeps, as it provides: {kept}"
    );
    let project = at.join(atomos_config::project::FILE);
    let text = std::fs::read_to_string(&project).expect("the project");
    if text.lines().any(|line| line.starts_with("plane:")) {
        return;
    }
    let plane = format!("plane: {machine}\n");
    let text = match text.find("\nadministrators:\n") {
        Some(at) => format!("{}\n{plane}{}", &text[..at], &text[at + 1..]),
        None => format!("{text}{plane}"),
    };
    std::fs::write(&project, text).expect("written");
}
