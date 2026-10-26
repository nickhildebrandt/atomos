// SPDX-License-Identifier: Apache-2.0

//! What more than one test target reads: every configuration there is.

use std::path::{Path, PathBuf};

/// Every configuration there is to read: each example, each the acceptance
/// tests boot, the prober's, and each block a module's page shows.
pub(crate) fn configurations() -> Vec<(String, atomos_config::Config)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = projects(&root.join("examples"));
    found.extend(projects(&root.join("crates/atomos-cli/tests/fixtures")));
    for (directory, extension) in [
        ("crates/atomos-cli/tests/fixtures", "yaml"),
        ("crates/atomos-cli/src/testing", "yaml"),
        ("docs/modules", "md"),
    ] {
        let mut files: Vec<PathBuf> = std::fs::read_dir(root.join(directory))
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
            for (line, block) in blocks {
                let at = format!("{name}:{line}");
                let config = atomos_config::parse(&at, &block)
                    .unwrap_or_else(|error| panic!("{at} does not check out: {error}"));
                found.push((at, config));
            }
        }
    }
    found
}

/// Every machine of every project in a directory of `root` -- the examples,
/// the acceptance tests' fixtures -- assembled as `atomos validate` assembles
/// it, each called by its project's directory and its file:
/// `office/gateway.atomos.yaml`.
fn projects(root: &Path) -> Vec<(String, atomos_config::Config)> {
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
        let read = project::read(&shown, &source)
            .unwrap_or_else(|error| panic!("{shown} does not check out: {error}"));
        let machines = read
            .machines
            .iter()
            .map(|entry| {
                let at = format!("{name}/{}", entry.file());
                let source =
                    std::fs::read_to_string(directory.join(entry.file())).expect("readable");
                let machine = project::machine(&at, &source, entry)
                    .unwrap_or_else(|error| panic!("{at} does not check out: {error}"));
                (entry, at, machine)
            })
            .collect();
        let assembled = project::assemble_every(&read, &shown, machines)
            .unwrap_or_else(|error| panic!("{shown} does not check out: {error}"));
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
