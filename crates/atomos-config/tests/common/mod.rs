// SPDX-License-Identifier: Apache-2.0

//! What more than one test target reads: every configuration there is, and
//! the helpers two test files of this crate need, a topic a file of its own
//! (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod addresses;
pub(crate) mod administrators;
pub(crate) mod claims;
pub(crate) mod fields;
pub(crate) mod places;
pub(crate) mod projects;
pub(crate) mod refusals;
pub(crate) mod variables;
pub(crate) mod wireguard;
pub(crate) mod words;

use std::path::{Path, PathBuf};

use atomos_config::machine::Machine;
use atomos_config::schema::Config;
use atomos_config::schema::networks::Network;

/// The machine `config`'s own fields describe: each network on the socket
/// its `socket:` names, tagged where its `tagged:` says so, every network
/// bound and the host named as `config` names it -- what its build binds
/// where no settings file is handed and no network is bonded, its profiles
/// left to the build, which writes them of the settings. The one reading
/// of a fixture's wiring for a test of this crate that asks what its image
/// carries.
pub(crate) fn declared(config: &Config) -> Machine {
    let named = |network: &Network| network.name.value.clone();
    Machine {
        hostname: config.host_name().to_owned(),
        profiles: Vec::new(),
        bound: config.networks.iter().map(named).collect(),
        tagged: config
            .networks
            .iter()
            .filter(|network| network.tagged.as_ref().is_some_and(|tagged| tagged.value))
            .map(named)
            .collect(),
        bonds: Vec::new(),
        sockets: config
            .networks
            .iter()
            .filter_map(|network| {
                Some((
                    named(network),
                    network.socket.as_ref()?.value.clone().into(),
                ))
            })
            .collect(),
    }
}

/// Every crate's directory of the workspace, in the order of their paths,
/// as the testkit finds them wherever they lie
/// ([`atomos_testkit::workspace::crate_directories`]).
pub(crate) fn crate_directories() -> Vec<PathBuf> {
    let found = atomos_testkit::workspace::crate_directories(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates"),
    )
    .expect("the crates listed");
    assert!(found.len() > 100, "the crates found: {found:?}");
    found
}

/// The oracles' pinned root, Debian's packages as an image installs them,
/// which the mechanism stage lays out and names (decision 0077).
pub(crate) fn pinned() -> PathBuf {
    let root = std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).map(PathBuf::from);
    root.filter(|root| root.join("usr/bin").is_dir())
        .unwrap_or_else(|| {
            panic!(
                "{} names no root laid out: run `cargo xtask build oracles` and name what it answers",
                atomos_testkit::oracle::ENVIRONMENT
            )
        })
}

/// A directory of a test's own, under the integration tests' temporary
/// directory, removed when the test ends (§5d rule 31, decision 0052).
pub(crate) fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-config-test-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// The acknowledgement of the finding `id` that `config` raises -- of
/// `subject`, where its entry raises one for each -- as the refusal says it
/// to copy: an item of `acknowledge`, with the digest of its facts and
/// `because`.
pub(crate) fn acknowledging(
    config: &atomos_config::schema::Config,
    id: &str,
    subject: Option<&str>,
    because: &str,
) -> String {
    let raised = atomos_config::warnings::of_the_configuration(&config.clone().into())
        .into_iter()
        .find(|warning| warning.id() == id && warning.subject.as_deref() == subject)
        .unwrap_or_else(|| panic!("{id} of {subject:?} raised"));
    assert!(raised.digest().is_some(), "{id}: a held finding's facts");
    listed(&raised.acknowledgement_item(because, None))
}

/// The findings `validate` holds `config` to, by identifier.
pub(crate) fn raised(config: &atomos_config::schema::Config) -> Vec<&'static str> {
    atomos_config::warnings::of_the_configuration(&config.clone().into())
        .iter()
        .map(atomos_config::warnings::Warning::id)
        .collect()
}

/// `item`, an item of a list ([`atomos_config::warnings::Warning::acknowledgement_item`]),
/// indented as an item of a file's top-level `acknowledge:` list.
pub(crate) fn listed(item: &str) -> String {
    item.lines().fold(String::new(), |mut listed, line| {
        listed.push_str("  ");
        listed.push_str(line);
        listed.push('\n');
        listed
    })
}

/// The digest of `threat-feed-left-out` of the project `project` whose
/// `threats` block is `threats`, as written: its facts are the project's
/// list, the feeds in the order written, and the project's name, as of
/// every finding raised at a line of the project's file.
pub(crate) fn threats_left_out(project: &str, threats: &str) -> String {
    let feeds: Vec<&str> = threats
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- feed: "))
        .collect();
    atomos_config::warnings::Warning::held(
        &atomos_config::warnings::THREAT_FEED_LEFT_OUT,
        format!("threats: {}; project: {project}", feeds.join(", ")),
        "",
    )
    .digest()
    .expect("a held finding's")
}

/// Every configuration there is to read: each example, the reference, each
/// the acceptance tests boot, the prober's, each project of the manual's
/// listings, and each block a module's page shows.
pub(crate) fn configurations() -> Vec<(String, atomos_config::schema::Config)> {
    // Each by its path, which the affected selection reads to test this crate
    // again when one of them changes (M0.27).
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = projects(&here.join("../../examples"), Admitting::None);
    // The reference project, which writes every field (M3.8).
    found.extend(projects(&here.join("../../docs/schema"), Admitting::None));
    // The acceptance tests' fixtures, each with an administrator admitted,
    // as their tests build them.
    found.extend(projects(
        &here.join("../../crates/atomos-cli/data/machines"),
        Admitting::AsTheirTestsBuild,
    ));
    // The manual's listings, a directory of projects for each part of it;
    // those under `refused/` are mistakes a page shows refused (§8a). Each
    // is read as its reader has it, after `atomos init` admitted them.
    let mut listings: Vec<PathBuf> = std::fs::read_dir(here.join("../../manual/listings"))
        .expect("the manual's listings")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && !path.ends_with("refused"))
        .collect();
    listings.sort();
    for directory in listings {
        found.extend(projects(&directory, Admitting::Every));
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
            let blocks: Vec<(usize, String, Option<String>)> = if extension == "yaml" {
                vec![(1, text, None)]
            } else {
                yaml_blocks(&text)
            };
            // Every one checks out: a pitfall a page shows is fenced
            // `yaml refused`, which is not read here.
            // A project's file a page shows is no machine.
            for (line, block, project) in blocks
                .into_iter()
                .filter(|(_, block, _)| !block.starts_with(PROJECT_FILE))
            {
                let at = format!("{name}:{line}");
                let config =
                    documented_in(&at, &block, project.as_deref()).unwrap_or_else(|error| {
                        panic!("{at} does not check out: {}", atomos_error::said(&error))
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
/// a machine's file read as the one machine of a project that declares
/// nothing else: the prober's, called as its file is, or a block a page
/// shows of a machine `gw`.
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
        let file = at.split(':').next().unwrap_or(at);
        let name = file.strip_suffix(".atomos.yaml").unwrap_or(projects::NAME);
        return atomos_config::recommended::alone(at, name, text);
    };
    let read = documentation();
    let entry = read
        .machines
        .iter()
        .find(|entry| entry.name.value == name)
        .unwrap_or_else(|| {
            panic!("{at}: docs/project/atomos.project.yaml has no machine called {name:?}")
        });
    // The page's machine alone: the others are other pages'. Every choice
    // a page leaves out is written as recommended: a page shows what it is
    // about.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/project/atomos.project.yaml");
    let source = std::fs::read_to_string(&path).expect("docs/project is there");
    let mut assembled = atomos_config::recommended::assembled(
        project::FILE,
        &source,
        &[(entry.name.value.host_name(), at, text)],
    )?;
    Ok(assembled.remove(0))
}

/// The first line of a block that shows a project's file.
pub(crate) const PROJECT_FILE: &str = "# atomos.project.yaml\n";

/// A block a page shows, read as what it is: where the block just before it
/// on the page shows a project's file, `project`, that has the machine, a
/// machine of that project -- the page's own, shown whole -- with every
/// other machine of it an empty file; else as [`documented`] reads it.
///
/// # Errors
///
/// Whatever reading or assembling it refuses it for.
pub(crate) fn documented_in(
    at: &str,
    text: &str,
    project: Option<&str>,
) -> Result<atomos_config::schema::Config, atomos_config::error::Error> {
    use atomos_config::project;
    let name = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("# "))
        .and_then(|line| line.strip_suffix(".atomos.yaml"));
    let (Some(project_text), Some(name)) = (project, name) else {
        return documented(at, text);
    };
    let read = project::read(at, project_text)?;
    let Some(index) = read
        .machines
        .iter()
        .position(|entry| entry.name.value == name)
    else {
        return documented(at, text);
    };
    let machines: Vec<(&str, &str, &str)> = read
        .machines
        .iter()
        .map(|entry| {
            let source = if entry.name.value == name { text } else { "" };
            (entry.name.value.host_name(), at, source)
        })
        .collect();
    Ok(atomos_config::recommended::assembled(at, project_text, &machines)?.swap_remove(index))
}

/// Which projects of a directory are read with an administrator admitted
/// ([`administrators::admitted`]).
#[derive(Clone, Copy)]
enum Admitting {
    /// None: the examples and the reference, as they are written.
    None,
    /// Those the acceptance tests build with one
    /// ([`administrators::admitted_in_its_tests`]).
    AsTheirTestsBuild,
    /// Every one: the manual's listings, each a reader's project, whose
    /// administrator `atomos init` wrote after the listing's lines.
    Every,
}

/// Every machine of every project in a directory of `root` -- the examples,
/// the acceptance tests' fixtures -- assembled as `atomos validate` assembles
/// it, each called by its project's directory and its file:
/// `office/gw01.atomos.yaml`. With an administrator admitted to each
/// `admitting` names.
fn projects(root: &Path, admitting: Admitting) -> Vec<(String, atomos_config::schema::Config)> {
    assembled_projects(root, admitting)
        .into_iter()
        .flat_map(|assembled| assembled.machines)
        .collect()
}

/// A project of a directory, read and its machines assembled as `atomos
/// validate` does.
pub(crate) struct Assembled {
    /// The project's directory's name: `office`.
    pub(crate) name: String,
    /// The project, read.
    pub(crate) project: atomos_config::project::Project,
    /// Its machines, assembled, each called by the directory and its file:
    /// `office/gw01.atomos.yaml`.
    pub(crate) machines: Vec<(String, atomos_config::schema::Config)>,
}

/// Every example project, read and assembled as it is written, in the order
/// of their directories' names.
pub(crate) fn examples() -> Vec<Assembled> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    assembled_projects(&here.join("../../examples"), Admitting::None)
}

/// Every project in a directory of `root`, read and assembled as `atomos
/// validate` does ([`projects`]), in the order of their directories' names.
fn assembled_projects(root: &Path, admitting: Admitting) -> Vec<Assembled> {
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
        let mut source = std::fs::read_to_string(directory.join(project::FILE)).expect("readable");
        let admitted = match admitting {
            Admitting::None => false,
            Admitting::AsTheirTestsBuild => {
                administrators::admitted_in_its_tests(&directory.join(project::FILE))
            }
            Admitting::Every => true,
        };
        if admitted {
            source = administrators::admitted(&source);
        }
        let read = variables::project(&directory, &shown, &source).unwrap_or_else(|error| {
            panic!("{shown} does not check out: {}", atomos_error::said(&error))
        });
        let machines = read
            .project
            .machines
            .iter()
            .map(|entry| {
                let at = format!("{name}/{}", entry.file());
                let source =
                    std::fs::read_to_string(directory.join(entry.file())).expect("readable");
                let machine =
                    variables::machine(&directory, &at, &source, &read).unwrap_or_else(|error| {
                        panic!("{at} does not check out: {}", atomos_error::said(&error))
                    });
                (entry, at, machine)
            })
            .collect();
        let assembled =
            project::assemble_every(&read.project, &shown, machines).unwrap_or_else(|error| {
                panic!("{shown} does not check out: {}", atomos_error::said(&error))
            });
        let machines = assembled
            .into_iter()
            .map(|(_, at, config)| (at, config))
            .collect();
        found.push(Assembled {
            name: name.into_owned(),
            project: read.project,
            machines,
        });
    }
    found
}

/// The ```` ```yaml ```` blocks of a page, each with the line it starts on
/// and, where the block just before it -- refused or not -- is a project's
/// file the page shows as one that checks out, that project's text.
fn yaml_blocks(page: &str) -> Vec<(usize, String, Option<String>)> {
    let mut blocks = Vec::new();
    let mut before: Option<String> = None;
    let mut lines = page.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        let fence = line.trim();
        if !fence.starts_with("```yaml") {
            continue;
        }
        let block = lines
            .by_ref()
            .map(|(_, line)| line)
            .take_while(|line| line.trim() != "```")
            .collect::<Vec<&str>>()
            .join("\n");
        let shown = fence == "```yaml";
        let project = std::mem::replace(
            &mut before,
            (shown && block.starts_with(PROJECT_FILE)).then(|| block.clone()),
        );
        if shown {
            blocks.push((number + 1, block, project));
        }
    }
    blocks
}
