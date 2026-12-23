// SPDX-License-Identifier: Apache-2.0

//! The `contract` stage's cryptography audit (CONTRIBUTING §4, decision
//! 0074): `atomos-cryptography` the one crate that chooses cryptography,
//! held on what Cargo resolved for both workspaces with every feature on.
//!
//! What the audit holds is `atomos-conformance`'s
//! ([`atomos_conformance::cryptography`]), a pure function of the graphs
//! and the files; this module asks Cargo for the graphs as the `deps`
//! stage asks them ([`crate::deps::metadata`]: `cargo metadata
//! --format-version 1 --all-features --locked --offline`), in the
//! repository's root and in `fuzz/`, each a program of the job's own,
//! ended once the job is asked to end -- and reads the tables, the policy's
//! exceptions and the Rust files of the members that depend on
//! cryptography from the index, the tree the next commit would be (defect
//! D9 of the CI research). What the table gains against its base is the
//! lists' rules' (C-LISTS-1 and C-LISTS-2, §10): a row of atomos's own
//! code is a debt or the owner's grant, which the audit holds it to say.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use atomos_conformance::cryptography::{
    Audit, CRATES, DEPENDENTS, Declaration, Dependency, EXCEPTIONS, Graph, Kind, Node, Package,
};

use crate::deps::metadata::{self, Metadata};
use crate::process::{self, Program};
use crate::repository;
use crate::run::Outcome;

/// The workspaces the audit reads, from the repository's root: the main
/// one, and the fuzzer's.
pub const WORKSPACES: [&str; 2] = ["", "fuzz"];

/// What a finding asks of the one who reads it.
const ACTION: &str = "atomos-cryptography holds what a crate asks for (decision 0074); what moves \
                      there later is a row of ci/cryptography-dependents.tsv with the item that \
                      moves it";

/// The audit of the repository at `root`, what it found written to `log`,
/// and how the job came out: cancelled where Cargo was ended because
/// `stop` was set.
#[must_use]
pub fn run(root: &Path, log: File, stop: &Arc<AtomicBool>) -> Outcome {
    let cargo = Program::cargo();
    let (lines, outcome) = audited(root, &cargo, stop);
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out, `cargo` the program
/// asked for the graphs.
fn audited(root: &Path, cargo: &Program, stop: &Arc<AtomicBool>) -> (Vec<String>, Outcome) {
    let failed = |why: String| {
        let why = format!("the cryptography dependents: {why}");
        (vec![format!("  FAIL  {why}")], Outcome::Failed(why))
    };
    let mut lines = Vec::new();
    let graphs = match resolved(root, cargo, stop) {
        Resolved::Graphs(graphs) => graphs,
        Resolved::Stopped => {
            lines.push("        cargo metadata was ended: the job was asked to end".to_owned());
            return (lines, Outcome::Cancelled);
        }
        Resolved::Failed(why) => return failed(why),
    };
    let unreadable = |error: repository::Error| {
        failed(format!(
            "the index could not be read: {}",
            atomos_error::said(&error)
        ))
    };
    let data = match repository::index(root, &[CRATES, DEPENDENTS, EXCEPTIONS]) {
        Ok(data) => data,
        Err(error) => return unreadable(error),
    };
    let audit = match Audit::read(&data, &graphs) {
        Ok(audit) => audit,
        Err(unread) => return failed(unread.to_string()),
    };
    let places = audit.places();
    let asked: Vec<&str> = places.iter().map(String::as_str).collect();
    let sources = match repository::index(root, &asked) {
        Ok(sources) => sources,
        Err(error) => return unreadable(error),
    };
    let found = audit.findings(&sources);
    if found.is_empty() {
        let count = |path: &str| {
            data.file(path).map_or(0, |bytes| {
                String::from_utf8_lossy(bytes)
                    .lines()
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .count()
            })
        };
        lines.push(format!(
            "        cryptography is atomos-cryptography's alone, but for the {} row(s) of {DEPENDENTS}, \
             each with what ends it; {} cryptography crate(s) in the locks, each with its kind",
            count(DEPENDENTS),
            count(CRATES)
        ));
        return (lines, Outcome::Passed);
    }
    lines.extend(found.iter().map(|said| format!("  FAIL  {said}")));
    lines.push(format!("        \u{2192} {ACTION}"));
    let outcome = Outcome::Failed(format!(
        "{} finding(s) of the cryptography audit (\u{a7}4, decision 0074)",
        found.len()
    ));
    (lines, outcome)
}

/// What Cargo said of the workspaces.
enum Resolved {
    /// The graph of each, in the order of [`WORKSPACES`].
    Graphs(Vec<Graph>),
    /// Cargo was ended: the job was asked to end.
    Stopped,
    /// Why Cargo could not say, or what it said is no graph.
    Failed(String),
}

/// The graph `cargo` resolves for each of the [`WORKSPACES`] of the
/// repository at `root`, each a program ended once `stop` is set.
fn resolved(root: &Path, cargo: &Program, stop: &Arc<AtomicBool>) -> Resolved {
    let cargo = cargo.clone().until(Arc::clone(stop));
    let mut graphs = Vec::new();
    for workspace in WORKSPACES {
        let said = match metadata::asked(&root.join(workspace), project(workspace), &cargo) {
            Ok(said) => said,
            Err(metadata::Error::Asked(process::Error::Stopped { .. })) => {
                return Resolved::Stopped;
            }
            Err(error) => return Resolved::Failed(atomos_error::said(&error)),
        };
        match graph(&said, root) {
            Ok(graph) => graphs.push(graph),
            Err(error) => {
                return Resolved::Failed(format!(
                    "cargo metadata of {}: {}",
                    project(workspace),
                    atomos_error::said(&error)
                ));
            }
        }
    }
    Resolved::Graphs(graphs)
}

/// The project a workspace is, as a finding names it.
fn project(workspace: &str) -> &str {
    if workspace.is_empty() {
        "the workspace"
    } else {
        workspace
    }
}

/// Why what Cargo resolved is no graph the audit reads.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An edge is declared under a kind Cargo does not know.
    #[error("an edge of a kind Cargo does not declare, {0:?}")]
    Kind(String),
    /// An edge is declared under no kind, which Cargo never says: a row it
    /// needs could not be asked for.
    #[error("an edge to {0} declared under no kind")]
    Kindless(String),
    /// A member's manifest is not in the repository.
    #[error("its member {name} lies outside the repository, at {}", manifest.display())]
    Outside {
        /// The member.
        name: String,
        /// Its manifest.
        manifest: PathBuf,
    },
}

/// The graph of `metadata`, what Cargo resolved, each package's directory
/// from `root`, where it lies under it.
///
/// # Errors
///
/// [`Error`] for a kind of edge Cargo does not declare, an edge declared
/// under none, and a member outside the repository.
pub fn graph(metadata: &Metadata, root: &Path) -> Result<Graph, Error> {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_owned());
    let directory_of = |manifest: &Path| {
        manifest.parent().and_then(|directory| {
            directory
                .strip_prefix(&canonical)
                .or_else(|_| directory.strip_prefix(root))
                .ok()
                .map(|relative| relative.to_string_lossy().into_owned())
        })
    };
    let mut packages = Vec::new();
    for described in &metadata.packages {
        let manifest = Path::new(&described.manifest_path);
        let directory = directory_of(manifest);
        if directory.is_none() && metadata.is_member(&described.id) {
            return Err(Error::Outside {
                name: described.name.clone(),
                manifest: manifest.to_owned(),
            });
        }
        packages.push(Package {
            id: described.id.clone(),
            name: described.name.clone(),
            version: described.version.clone(),
            categories: described.categories.clone(),
            links: described.links.clone(),
            directory: directory.unwrap_or_default(),
            dependencies: described
                .dependencies
                .iter()
                .map(|declared| Declaration {
                    name: declared.name.clone(),
                    rename: declared.rename.clone(),
                    features: declared.features.clone(),
                })
                .collect(),
            features: described.features.clone(),
        });
    }
    let mut nodes = Vec::new();
    for answered in &metadata.resolve.nodes {
        let mut dependencies = Vec::new();
        for edge in &answered.deps {
            let kinds = edge
                .dep_kinds
                .iter()
                .map(|declared| match declared.kind.as_deref() {
                    None => Ok(Kind::Normal),
                    Some("dev") => Ok(Kind::Dev),
                    Some("build") => Ok(Kind::Build),
                    Some(other) => Err(Error::Kind(other.to_owned())),
                })
                .collect::<Result<Vec<Kind>, Error>>()?;
            if kinds.is_empty() {
                return Err(Error::Kindless(edge.pkg.clone()));
            }
            dependencies.push(Dependency {
                package: edge.pkg.clone(),
                name: edge.name.clone(),
                kinds,
            });
        }
        nodes.push(Node {
            id: answered.id.clone(),
            dependencies,
        });
    }
    Ok(Graph {
        packages,
        members: metadata.workspace_members.clone(),
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use atomos_conformance::cryptography::{CRATES, DEPENDENTS, EXCEPTIONS, Kind};

    use super::{audited, graph, run};
    use crate::deps::metadata;
    use crate::process::Program;
    use crate::run::Outcome;

    /// A flag no one sets: the job is not asked to end.
    fn running() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    /// Git asked in `root`; what it said.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.invalid")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.invalid")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// `text` written to `path` under `root` and staged.
    fn staged(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        git(root, &["add", path]);
    }

    /// `cargo metadata`'s document of a workspace under `root`: a member
    /// `atomos-x` in `crates/atomos-x` that depends on `openssl`, which is
    /// a cryptography crate; in `fuzz/`, the fuzzer, which depends on
    /// nothing.
    fn document(root: &Path, fuzz: bool) -> String {
        let root = root.display();
        if fuzz {
            return format!(
                r#"{{"packages":[{{"id":"f","name":"atomos-fuzz","version":"0.1.0","manifest_path":"{root}/fuzz/Cargo.toml","links":null}}],
                "workspace_members":["f"],"resolve":{{"nodes":[{{"id":"f","deps":[]}}]}}}}"#
            );
        }
        format!(
            r#"{{"packages":[
              {{"id":"x","name":"atomos-x","version":"0.1.0","manifest_path":"{root}/crates/atomos-x/Cargo.toml","categories":[],"links":null,
               "dependencies":[{{"name":"openssl","rename":null,"features":["v3"]}}],"features":{{"default":["openssl/v3"]}}}},
              {{"id":"o","name":"openssl","version":"0.10.0","manifest_path":"/registry/openssl/Cargo.toml","categories":["cryptography"],"links":null}}],
             "workspace_members":["x"],
             "resolve":{{"nodes":[
              {{"id":"x","deps":[{{"pkg":"o","name":"openssl","dep_kinds":[{{"kind":null,"target":null}},{{"kind":"dev","target":null}}]}}]}},
              {{"id":"o","deps":[]}}]}}}}"#
        )
    }

    /// A cargo at `path` that says `main` in the workspace and `fuzz` in
    /// `fuzz/`, and ends with `status`, written by a process of its own
    /// (§5d rule 36).
    fn cargo(path: &Path, main: &str, fuzz: &str, status: i32) {
        let directory = path.parent().expect("a directory");
        std::fs::write(directory.join("main.json"), main).expect("written");
        std::fs::write(directory.join("fuzz.json"), fuzz).expect("written");
        atomos_testkit::executable::write(
            path,
            format!(
                "#!/bin/sh\n[ \"$*\" = 'metadata --format-version 1 --all-features --locked --offline' ] || exit 9\n\
                 case \"$PWD\" in */fuzz) cat '{fuzz}' ;; *) cat '{main}' ;; esac\nexit {status}\n",
                fuzz = directory.join("fuzz.json").display(),
                main = directory.join("main.json").display(),
            ),
            0o755,
        );
    }

    /// A repository at `root` whose index holds the tables, the policy's
    /// exceptions and `atomos-x`'s one file, which names `openssl` in
    /// code, its dependency and its file listed with `rows`.
    fn repository(root: &Path, rows: &str) {
        git(root, &["init", "-q"]);
        staged(root, CRATES, "openssl\tpolicy\tOpenSSL\n");
        staged(root, DEPENDENTS, rows);
        staged(root, EXCEPTIONS, "Self::Ex7 => \"EX-7\",\n");
        staged(root, "crates/atomos-x/src/lib.rs", "use openssl::sha;\n");
        std::fs::create_dir_all(root.join("fuzz")).expect("made");
    }

    /// The two rows that admit what `atomos-x` does, each a debt.
    const ROWS: &str = "# the rows\ndependency\tatomos-x/openssl\tnormal\tphase 2, item 4\t\
                        until: 2027-03-01\trow: M4.114\twhy\n\
                        file\tcrates/atomos-x/src/lib.rs\tcode\tphase 2, item 4\t\
                        until: 2027-03-01\trow: M4.114\twhy\n";

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// The audit reads what Cargo resolved for both workspaces and the
    /// index, and passes a tree whose every edge and file is a row, saying
    /// how many rows and crates it held; a row of atomos's own code that
    /// admits a breach without its debt's columns is a finding, said with
    /// what to do, and so is each the log keeps.
    #[test]
    fn the_audit_passes_what_its_rows_admit_and_finds_a_breach_unsaid() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir(&root).expect("made");
        repository(&root, ROWS);
        let program = directory.path().join("cargo");
        cargo(&program, &document(&root, false), &document(&root, true), 0);
        let cargo = Program::new(&program);
        let (lines, outcome) = audited(&root, &cargo, &running());
        assert_eq!(
            (lines, outcome),
            (
                vec![
                    "        cryptography is atomos-cryptography's alone, but for the 2 row(s) of \
                     ci/cryptography-dependents.tsv, each with what ends it; 1 cryptography \
                     crate(s) in the locks, each with its kind"
                        .to_owned()
                ],
                Outcome::Passed
            )
        );
        // The file's row without its debt's columns.
        let unsaid = ROWS.replace(
            "code\tphase 2, item 4\tuntil: 2027-03-01\trow: M4.114",
            "code\tphase 2, item 4",
        );
        staged(&root, DEPENDENTS, &unsaid);
        let (lines, outcome) = audited(&root, &cargo, &running());
        assert_eq!(
            outcome,
            Outcome::Failed(
                "1 finding(s) of the cryptography audit (\u{a7}4, decision 0074)".to_owned()
            )
        );
        assert_eq!(
            lines,
            [
                "  FAIL  ci/cryptography-dependents.tsv:3: crates/atomos-x/src/lib.rs admits a \
                 breach of the one cryptography crate, which phase 2, item 4 ends: it is a debt -- \
                 write `until: <YYYY-MM-DD>` and `row: M<milestone>.<item>`, the roadmap row that \
                 ends it, before its why (\u{a7}10, C-LISTS-1)",
                "        \u{2192} atomos-cryptography holds what a crate asks for (decision 0074); \
                 what moves there later is a row of ci/cryptography-dependents.tsv with the item \
                 that moves it",
            ]
        );
        // The job writes what it found to its log.
        let log = directory.path().join("log");
        let outcome = run(
            &root,
            std::fs::File::create(&log).expect("made"),
            &running(),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        // The job's own Cargo, which finds no workspace in the repository.
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.contains(
                "  FAIL  the cryptography dependents: cargo metadata could not say what the \
                 workspace resolves: "
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-39, REQ-CI-13. Technique: fault-injection. Oracle: specification.
    /// Whatever the audit cannot read fails it, saying what:
    /// a Cargo that ends badly, is not there, says no metadata or a graph
    /// of an edge it does not declare, a table the index lacks, an object
    /// the index names and the repository has not.
    #[test]
    fn what_the_audit_cannot_read_fails_it_saying_what() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir(&root).expect("made");
        let program = directory.path().join("cargo");
        // How the job failed, or nothing where it did not.
        let failed = |cargo: &Program| {
            audited(&root, cargo, &running())
                .1
                .failure()
                .unwrap_or_default()
        };
        repository(&root, ROWS);
        cargo(&program, "{}", "", 101);
        std::fs::write(directory.path().join("error"), "").expect("written");
        atomos_testkit::executable::write(
            &program,
            "#!/bin/sh\necho 'error: no matching package' >&2\nexit 101\n",
            0o755,
        );
        assert_eq!(
            failed(&Program::new(&program)),
            "the cryptography dependents: cargo metadata could not say what the workspace \
             resolves: error: no matching package"
        );
        assert!(
            failed(&Program::new(directory.path().join("no-cargo")))
                .starts_with("the cryptography dependents: cargo metadata could not be asked: "),
        );
        cargo(&program, &document(&root, false), "[", 0);
        assert!(failed(&Program::new(&program)).starts_with(
            "the cryptography dependents: cargo metadata's answer for fuzz is not in its form: "
        ),);
        // An answer in its form that is no graph the audit reads.
        cargo(
            &program,
            &document(&root, false).replace(r#""kind":"dev""#, r#""kind":"other""#),
            &document(&root, true),
            0,
        );
        assert_eq!(
            failed(&Program::new(&program)),
            "the cryptography dependents: cargo metadata of the workspace: an edge of a kind \
             Cargo does not declare, \"other\""
        );
        cargo(&program, &document(&root, false), &document(&root, true), 0);
        // A table the index does not hold.
        git(&root, &["rm", "-q", "--cached", CRATES]);
        assert_eq!(
            failed(&Program::new(&program)),
            "the cryptography dependents: ci/cryptography-crates.tsv is not in the index, and the \
             audit reads it"
        );
        // An object the index names and the repository has not: the
        // tables', then a member's file.
        let missing = "1111111111111111111111111111111111111111";
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{missing},{CRATES}"),
            ],
        );
        assert!(
            failed(&Program::new(&program))
                .starts_with("the cryptography dependents: the index could not be read: "),
        );
        staged(&root, CRATES, "openssl\tpolicy\tOpenSSL\n");
        git(
            &root,
            &[
                "update-index",
                "--cacheinfo",
                &format!("100644,{missing},crates/atomos-x/src/lib.rs"),
            ],
        );
        assert!(
            failed(&Program::new(&program))
                .starts_with("the cryptography dependents: the index could not be read: "),
        );
    }

    /// Verifies: REQ-CI-12. Technique: state-transition. Oracle: specification.
    /// Cargo is ended once the job is asked to end, and the
    /// job is cancelled, never a pass or a finding.
    #[test]
    fn cargo_is_ended_once_the_job_is_asked_to_end() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir(&root).expect("made");
        repository(&root, ROWS);
        let program = directory.path().join("cargo");
        atomos_testkit::executable::write(&program, "#!/bin/sh\nexec sleep 60\n", 0o755);
        let began = std::time::Instant::now();
        let (lines, outcome) = audited(
            &root,
            &Program::new(&program),
            &Arc::new(AtomicBool::new(true)),
        );
        assert_eq!(outcome, Outcome::Cancelled, "{lines:?}");
        assert_eq!(
            lines.last().map(String::as_str),
            Some("        cargo metadata was ended: the job was asked to end")
        );
        assert!(began.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration());
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification
    /// (`cargo metadata`'s format 1). The graph is Cargo's: each package
    /// with its categories, absent ones none, and `links`, its directory
    /// from the root, every edge under the name the dependent gives it and
    /// each kind it is declared under; a kind Cargo does not declare, an
    /// edge declared under none and a member outside the repository are
    /// refused, each said.
    #[test]
    fn the_graph_is_what_cargo_resolved_and_another_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let of = |document: &str| {
            graph(
                &metadata::read(document.as_bytes()).expect("its form"),
                root,
            )
        };
        let read = of(&document(root, false)).expect("read");
        assert_eq!(read.members, ["x"]);
        assert_eq!(read.packages[0].directory, "crates/atomos-x");
        assert_eq!(read.packages[1].directory, "");
        assert_eq!(read.packages[1].categories, ["cryptography"]);
        assert_eq!(
            read.nodes[0].dependencies[0].kinds,
            [Kind::Normal, Kind::Dev]
        );
        assert_eq!(read.nodes[0].dependencies[0].name, "openssl");
        // What the manifest declares, for the audit's feature `audit`.
        assert_eq!(read.packages[0].dependencies.len(), 1);
        assert_eq!(read.packages[0].dependencies[0].name, "openssl");
        assert_eq!(read.packages[0].dependencies[0].rename, None);
        assert_eq!(read.packages[0].dependencies[0].features, ["v3"]);
        assert_eq!(read.packages[0].features["default"], ["openssl/v3"]);
        assert!(read.packages[1].dependencies.is_empty() && read.packages[1].features.is_empty());
        let fuzz = of(&document(root, true)).expect("read");
        assert_eq!(fuzz.packages[0].directory, "fuzz");
        assert_eq!(fuzz.packages[0].categories, Vec::<String>::new());
        let built = r#"{"packages":[],"workspace_members":[],"resolve":{"nodes":[{"id":"a","deps":[{"pkg":"b","name":"b","dep_kinds":[{"kind":"build"}]}]}]}}"#;
        assert_eq!(
            of(built).expect("read").nodes[0].dependencies[0].kinds,
            [Kind::Build]
        );
        for (document, wanted) in [
            (
                &built.replace("build", "other") as &str,
                "an edge of a kind Cargo does not declare, \"other\"",
            ),
            (
                &built.replace(r#"{"kind":"build"}"#, "") as &str,
                "an edge to b declared under no kind",
            ),
            (
                r#"{"packages":[{"id":"x","name":"x","version":"1","source":null,"manifest_path":"/elsewhere/x/Cargo.toml","links":null}],"workspace_members":["x"],"resolve":{"nodes":[]}}"#,
                "its member x lies outside the repository, at /elsewhere/x/Cargo.toml",
            ),
        ] {
            let said = of(document).expect_err("refused").to_string();
            assert!(said.starts_with(wanted), "{said}");
        }
    }
}
