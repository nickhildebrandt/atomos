// SPDX-License-Identifier: Apache-2.0

//! What more than one test target reads: every configuration there is, and
//! the helpers two test files of this crate need, a topic a file of its own
//! (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod caveats;
pub(crate) mod claims;
pub(crate) mod projects;
pub(crate) mod refusals;

use std::path::{Path, PathBuf};

/// Every configuration there is to read: each example, the reference, each
/// the acceptance tests boot, the prober's, each project of the manual's
/// listings, and each block a module's page shows.
pub(crate) fn configurations() -> Vec<(String, atomos_config::schema::Config)> {
    // Each by its path, which ci/affected.py reads to test this crate
    // again when one of them changes (M0.27).
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = projects(&here.join("../../examples"));
    // The reference project, which writes every field (M3.8).
    found.extend(projects(&here.join("../../docs/schema")));
    found.extend(projects(
        &here.join("../../crates/atomos-cli/data/machines"),
    ));
    // The manual's listings, a directory of projects for each part of it;
    // those under `refused/` are mistakes a page shows refused (§8a).
    let mut listings: Vec<PathBuf> = std::fs::read_dir(here.join("../../manual/listings"))
        .expect("the manual's listings")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && !path.ends_with("refused"))
        .collect();
    listings.sort();
    for directory in listings {
        found.extend(projects(&directory));
    }
    for (directory, extension) in [
        ("../../crates/atomos-cli/data/machines", "yaml"),
        ("../../crates/atomos-cli/data", "yaml"),
        ("../../docs/modules", "md"),
    ] {
        let mut files: Vec<PathBuf> = std::fs::read_dir(here.join(directory))
            .expect("a directory of configurations")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|found| found == extension))
            .collect();
        files.sort();
        for file in files {
            let text = std::fs::read_to_string(&file).expect("readable");
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            let blocks: Vec<(usize, String)> = if extension == "yaml" {
                vec![(1, text)]
            } else {
                yaml_blocks(&text)
            };
            // Every one checks out: a pitfall a page shows is fenced
            // `yaml refused`, which is not read here.
            // A project's file a page shows is no machine.
            for (line, block) in blocks
                .into_iter()
                .filter(|(_, block)| !block.starts_with("# atomos.project.yaml\n"))
            {
                let at = format!("{name}:{line}");
                let config = documented(&at, &block).unwrap_or_else(|error| {
                    panic!("{at} does not check out: {}", atomos_journal::said(&error))
                });
                found.push((at, config));
            }
        }
    }
    found
}

/// The documentation's project, read.
fn documentation() -> &'static atomos_config::project::Project {
    static PROJECT: std::sync::OnceLock<atomos_config::project::Project> =
        std::sync::OnceLock::new();
    PROJECT.get_or_init(|| {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/project/atomos.project.yaml");
        let source = std::fs::read_to_string(&path).expect("docs/project is there");
        atomos_config::project::read("atomos.project.yaml", &source)
            .expect("the documentation's project reads")
    })
}

/// A block a page shows, read as what it is: a machine of the
/// documentation's project where its first line names the machine's file --
/// `# gw01.atomos.yaml` -- assembled as `atomos validate` assembles it, else
/// a file read on its own: the prober's, or a fixture the acceptance tests
/// make the project of one machine of (`atomos_testkit::project`).
///
/// # Errors
///
/// Whatever reading or assembling it refuses it for.
///
/// # Panics
///
/// A machine the documentation's project has no entry for.
pub(crate) fn documented(
    at: &str,
    text: &str,
) -> Result<atomos_config::schema::Config, atomos_config::error::Error> {
    use atomos_config::project;
    let Some(name) = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("# "))
        .and_then(|line| line.strip_suffix(".atomos.yaml"))
    else {
        return atomos_config::read(at, text);
    };
    let read = documentation();
    let entry = read
        .machines
        .iter()
        .find(|entry| entry.name.value == name)
        .unwrap_or_else(|| {
            panic!("{at}: docs/project/atomos.project.yaml has no machine called {name:?}")
        });
    let machine = project::machine(at, text, entry)?;
    project::assemble(read, "atomos.project.yaml", entry, machine, at)
}

/// Every machine of every project in a directory of `root` -- the examples,
/// the acceptance tests' fixtures -- assembled as `atomos validate` assembles
/// it, each called by its project's directory and its file:
/// `office/gateway.atomos.yaml`.
fn projects(root: &Path) -> Vec<(String, atomos_config::schema::Config)> {
    use atomos_config::project;
    let mut directories: Vec<PathBuf> = std::fs::read_dir(root)
        .expect("a directory of projects")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join(project::FILE).is_file())
        .collect();
    directories.sort();
    let mut found = Vec::new();
    for directory in directories {
        let name = directory.file_name().unwrap_or_default().to_string_lossy();
        let shown = format!("{name}/{}", project::FILE);
        let source = std::fs::read_to_string(directory.join(project::FILE)).expect("readable");
        let read = project::read(&shown, &source).unwrap_or_else(|error| {
            panic!(
                "{shown} does not check out: {}",
                atomos_journal::said(&error)
            )
        });
        let machines = read
            .machines
            .iter()
            .map(|entry| {
                let at = format!("{name}/{}", entry.file());
                let source =
                    std::fs::read_to_string(directory.join(entry.file())).expect("readable");
                let machine = project::machine(&at, &source, entry).unwrap_or_else(|error| {
                    panic!("{at} does not check out: {}", atomos_journal::said(&error))
                });
                (entry, at, machine)
            })
            .collect();
        let assembled = project::assemble_every(&read, &shown, machines).unwrap_or_else(|error| {
            panic!(
                "{shown} does not check out: {}",
                atomos_journal::said(&error)
            )
        });
        found.extend(assembled.into_iter().map(|(_, at, config)| (at, config)));
    }
    found
}

/// The ```` ```yaml ```` blocks of a page, each with the line it starts on.
fn yaml_blocks(page: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut lines = page.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        if line.trim() != "```yaml" {
            continue;
        }
        let block: Vec<&str> = lines
            .by_ref()
            .map(|(_, line)| line)
            .take_while(|line| line.trim() != "```")
            .collect();
        blocks.push((number + 1, block.join("\n")));
    }
    blocks
}
