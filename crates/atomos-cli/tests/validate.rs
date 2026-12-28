// SPDX-License-Identifier: Apache-2.0

//! The `validate` command, end to end.
//!
//! These run the built binary rather than calling the library, because the
//! thing being tested is what a person sees: the exit code and the text.
//!
//! Its network is one of its own (`atomos_testkit::network_namespace`,
//! CONTRIBUTING §5d rule 33), entered by `main` before any thread is made:
//! the resolvers the fixtures, the examples and the reference project name,
//! which `validate` asks, are stand-ins of the target's own there
//! (`common::RESOLVERS`), and nothing past the loopback is reached.

use std::process::ExitCode;

use atomos_testkit::network_namespace::Test;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

#[expect(
    dead_code,
    reason = "the fixtures, their forms and the shared administrator alone: this target runs \
              `validate`"
)]
mod common;

/// `atomos` as the shared administrator, within [`Timeout::Start`]: what
/// opens the administrator's key derives it first, an Argon2id derivation.
fn atomos() -> Run {
    common::atomos()
        .env(
            "ATOMOS_ADMIN_KEY",
            concat!(
                env!("CARGO_TARGET_TMPDIR"),
                "/validate-administrator/id_atomos"
            ),
        )
        .timeout(Timeout::Start)
}

/// A project of one machine, `name`, in `at`: its file says `text`, and the
/// project the networks the tests' machines are on. The machine's file.
fn one(at: &std::path::Path, name: &str, text: &str) -> std::path::PathBuf {
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: test\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: wan\n    \
             internet: exposed\n  - name: lte\n    internet: none\nmachines:\n  - name: {name}\n    instances: one\n"
        ),
    )
    .expect("a project");
    let file = at.join(format!("{name}.atomos.yaml"));
    std::fs::write(&file, text).expect("a machine");
    atomos_config::recommended::write(&file).expect("its choices written");
    file
}

/// As [`one`], the machine's file then given `using` -- its `variables` and
/// what uses them -- after its choices: what writes them reads the file
/// without its variables' values, which a `${name}` in it needs.
fn one_using(at: &std::path::Path, name: &str, using: &str) -> std::path::PathBuf {
    let file = one(at, name, "");
    let choices = std::fs::read_to_string(&file).expect("its choices");
    std::fs::write(&file, format!("{choices}{using}")).expect("its variables");
    file
}

/// The pipeline's runner, assembled from its project as `validate` does.
fn runner() -> atomos_config::schema::Config {
    use atomos_config::project;
    let at = |file: &str| format!("../../examples/ci/{file}");
    let read = |file: &str| std::fs::read_to_string(at(file)).expect("the example");
    let ci = project::read(&at(project::FILE), &read(project::FILE)).expect("it reads");
    let entry = &ci.machines[0];
    let machine = project::image(&at(&entry.file()), &read(&entry.file())).expect("read");
    project::assemble_every(
        &ci,
        &at(project::FILE),
        vec![(entry, at(&entry.file()), machine)],
    )
    .expect("it assembles")
    .remove(0)
    .2
}

fn the_worked_example_validates() {
    let out = atomos()
        .args(["validate", "../../examples/office"])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Configuration valid"), "{stdout}");
    assert!(stdout.contains("\u{2502} Expectations  464"), "{stdout}");
}

/// Every example under `examples/` and the reference project, as a person
/// takes one up: `atomos validate` of the project refuses nothing and says
/// each machine valid -- a stateless image among them binding each network
/// it is on to a socket, as its build refuses one bound nowhere (Q-119).
/// Technique: every member of the set. Oracle: each project's own claim to
/// be a configuration atomos builds as it is.
fn every_example_and_the_reference_validates() {
    let mut projects: Vec<std::path::PathBuf> = std::fs::read_dir("../../examples")
        .expect("the examples")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.join(atomos_config::project::FILE).is_file())
        .collect();
    projects.sort();
    projects.push(std::path::PathBuf::from("../../docs/schema/reference"));
    assert!(projects.len() >= 7, "the examples are found: {projects:?}");
    let refused: Vec<String> = projects
        .iter()
        .filter_map(|project| {
            validates(project, machines_of(project).len())
                .err()
                .map(|why| format!("{}:\n{why}", project.display()))
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n\n"));
}

fn the_studio_validates_each_machine_told_of_the_others() {
    // The example of machines referring to each other (M3.8): four machines
    // read together, the router told of the servers by the addresses their
    // names lead to, and what the internet reaches said once for all.
    let out = atomos()
        .args(["validate", "../../examples/studio"])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for machine in ["router", "files", "intranet", "desk"] {
        assert!(
            stdout.contains(&format!("examples/studio/{machine}.atomos.yaml")),
            "{machine}: {stdout}"
        );
    }
    assert_eq!(stdout.matches("Configuration valid").count(), 4, "{stdout}");
    for named in [
        "on servers: files as",
        "192.168.20.14; intranet as",
        "192.168.20.150",
        "\u{2502} router  WireGuard into remote on udp/51820, and nothing else",
    ] {
        assert!(stdout.contains(named), "{named}: {stdout}");
    }
}

/// The reference project, the one every page of the schema's documentation
/// points to: by the path ci/affected.py reads to run this target again
/// when it changes.
const REFERENCE: &str = "../../docs/schema/reference";

/// The directory of the example projects, by the path ci/affected.py reads
/// to run this target again when one of them changes.
const EXAMPLES: &str = "../../examples";

/// A project's file, as far as it lists its machines.
#[derive(serde::Deserialize)]
struct ProjectFile {
    machines: Vec<MachineEntry>,
}

/// A machine's entry in its project's file.
#[derive(serde::Deserialize)]
struct MachineEntry {
    name: String,
    file: Option<String>,
}

/// The files of the machines the project in `project` lists: each its
/// `file`, or `<name>.atomos.yaml` where it names none, as the schema says
/// of the key (docs/schema/reference/atomos.project.yaml, `machines`). Read
/// from the project's file by a type of this test's own, not by the
/// project reader under test; the YAML beneath both is the one reader
/// atomos has (`atomos-yaml`), so a defect of that reader that loses a
/// list's item would be shared, and is the YAML suites' to find.
fn machine_files(project: &std::path::Path) -> Vec<String> {
    let file = project.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&file)
        .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
    let read: ProjectFile = atomos_yaml::read(&text)
        .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
    read.machines
        .into_iter()
        .map(|machine| {
            machine
                .file
                .unwrap_or_else(|| format!("{}.atomos.yaml", machine.name))
        })
        .collect()
}

/// The reference project and every directory of `examples/`: the list read
/// from the tree, so that a project added later is run with no edit here.
fn documented_projects() -> Vec<std::path::PathBuf> {
    let mut examples: Vec<std::path::PathBuf> = std::fs::read_dir(EXAMPLES)
        .expect("the examples")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    examples.sort();
    std::iter::once(std::path::PathBuf::from(REFERENCE))
        .chain(examples)
        .collect()
}

/// The note `validate` says of a resolver that did not answer from where it
/// runs (`atomos-config`'s advisories). The suites' network stands in for
/// every resolver a documented project names, each answering
/// (`common::RESOLVERS`): this note of such a project says the stand-ins
/// are wrong, never that the project is.
const RESOLVER_SILENT: &str = "note[resolver-silent-from-here]";

/// Whether every line of `stderr` is one `validate` says of a project it
/// finds valid in a network where each resolver it names answers (decision
/// 0028: the status on standard error): a machine's route
/// (`Validate <file> · <n> steps`), a step that ended well
/// (` ✓ [1/6] ...`), or a finding the route notes (`warning[...]`,
/// `note[...]`, but [`RESOLVER_SILENT`]) with its later lines under its
/// first, indented.
fn only_routes_steps_and_findings(stderr: &str) -> Result<(), String> {
    let mut in_finding = false;
    for line in stderr.lines() {
        if line.starts_with(RESOLVER_SILENT) {
            return Err(format!(
                "a resolver the project names did not answer, where every one has a stand-in \
                 that answers (common::RESOLVERS): {line:?}"
            ));
        }
        let finding = line.starts_with("warning[") || line.starts_with("note[");
        let owed = finding
            || line.starts_with("Validate ")
            || line.starts_with(" \u{2713} [")
            || (in_finding && line.starts_with("  "));
        if !owed {
            return Err(format!("no route, step or finding: {line:?}"));
        }
        in_finding = finding || (in_finding && line.starts_with("  "));
    }
    Ok(())
}

/// Verifies: REQ-CLI-282. Technique: partition. Oracle: specification.
///
/// What [`only_routes_steps_and_findings`] takes and refuses, a class each:
/// a route, a step, a warning and a note with a later line under it, taken;
/// a resolver's silence, an error, a line indented under no finding and a
/// panic's line, refused.
fn standard_error_holds_routes_steps_and_findings_and_no_resolver_s_silence() {
    let route = "Validate ../../examples/office/gw01.atomos.yaml \u{b7} 6 steps\n \u{2713} [1/6] \
                 Read configuration and resolve variables  0.0 s\n";
    let findings = "warning[unbuilt-journal-sealing]: the journal's seal is not built yet\n\
                    note[no-vault-to-check-against]: the secrets' names would be checked\n\
                    \x20                              from dns.upstream:62\n";
    assert_eq!(
        only_routes_steps_and_findings(&format!("{route}{findings}")),
        Ok(())
    );
    for refused in [
        "note[resolver-silent-from-here]: 94.140.14.14 did not answer from this machine\n",
        "error[schema-mismatch]: gw01.atomos.yaml:37:1: unknown field `no_such_key`\n",
        "   from dns.upstream:62\n",
        "thread 'main' panicked at crates/atomos-cli/src/reading/mod.rs:833:5:\n",
    ] {
        assert!(
            only_routes_steps_and_findings(&format!("{route}{refused}")).is_err(),
            "{refused:?} taken"
        );
    }
}

/// `Ok` where `validate` judged the project in `project` as a person who
/// runs it is owed, else what it said: it ends 0; each machine the
/// project's file lists has one route of its own, naming the machine's
/// file; and standard error holds nothing but routes, steps and findings
/// ([`only_routes_steps_and_findings`]). Standard output, the summaries'
/// form, is left to the report's own tests: a block changes it (roadmap
/// M14.61).
fn judged_whole(project: &std::path::Path) -> Result<(), String> {
    let mut wanted: Vec<String> = machine_files(project)
        .iter()
        .map(|file| project.join(file).display().to_string())
        .collect();
    wanted.sort();
    let out = atomos()
        .args(["validate"])
        .args([project])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let said = || {
        format!(
            "{:?}\n{}{stderr}",
            out.status,
            String::from_utf8_lossy(&out.stdout)
        )
    };
    if !out.status.success() {
        return Err(format!("it did not succeed: {}", said()));
    }
    let mut routes: Vec<&str> = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("Validate "))
        .map(|route| route.split_once(" \u{b7} ").map_or(route, |(file, _)| file))
        .collect();
    routes.sort_unstable();
    if routes != wanted {
        return Err(format!(
            "routes of {routes:?}, where {wanted:?}: {}",
            said()
        ));
    }
    only_routes_steps_and_findings(&stderr).map_err(|why| format!("{why}: {}", said()))
}

/// Verifies: REQ-CLI-282, REQ-DOCS-267. Technique: scenario. Oracle: specification.
///
/// The built `atomos validate`, as a person runs it, on the reference
/// project and on every example project, as they are written (roadmap
/// M14.61): the libraries' tests read them short of the program -- its
/// command line, its route, its output -- and a panic of the program on
/// the reference project passed every gate once. The machines each must
/// judge are those its own file lists ([`machine_files`]).
fn the_reference_and_every_example_project_validate_with_each_machine_judged() {
    let projects = documented_projects();
    let not_projects: Vec<String> = projects
        .iter()
        .filter(|project| !project.join("atomos.project.yaml").is_file())
        .map(|project| project.display().to_string())
        .collect();
    assert!(
        not_projects.is_empty(),
        "every directory of examples/ is a project, and these hold none: {not_projects:?}"
    );
    assert!(
        projects.len() > 1,
        "the reference project and the examples read: {projects:?}"
    );
    let refused: Vec<String> = projects
        .iter()
        .filter_map(|project| {
            judged_whole(project)
                .err()
                .map(|why| format!("{}: {why}", project.display()))
        })
        .collect();
    assert!(refused.is_empty(), "{}", refused.join("\n\n"));
}

/// Technique: golden comparison of the lines that matter, end to end.
/// Oracle: decision 0100 and roadmap M5.87 -- the studio's wiki and its
/// entries are said once, after the machines, each line with the line of
/// the project file it follows from, and what they raise is said with the
/// project's acknowledgement.
fn the_studio_s_workloads_are_said_once_with_their_lines() {
    let out = atomos()
        .args(["validate", "../../examples/studio"])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(
        stdout
            .matches("Workloads and the entries that keep their data")
            .count(),
        1,
        "{stdout}"
    );
    for line in [
        "\u{2502} workload wiki             runs                   2 to 6 copies, as their processor and \
         memory    \u{2502}",
        "\u{2502} workload wiki             placement              spread by the scheduler",
        "\u{2502} database cluster wiki-db  placement              on files, intranet (line 137)",
        "\u{2502} bucket wiki-attachments   placement              across the object storage's \
         servers",
    ] {
        assert!(stdout.contains(line), "{line}:\n{stdout}");
    }
    let said = format!("{stdout}{stderr}");
    assert!(
        said.contains("warning[unbuilt-workloads] acknowledged: the wiki's lines are checked now"),
        "{said}"
    );
}

/// The studio copied into a directory of `name`'s, its project file
/// changed by `change`: the project's directory.
fn studio_changed(
    name: &str,
    change: impl Fn(&str) -> String,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let at = directory(name);
    let project = copied(
        std::path::Path::new("../../examples/studio"),
        &at.path().join("studio"),
        None,
    );
    let file = project.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&file).expect("the project");
    let changed = change(&text);
    assert_ne!(changed, text, "the change changes the project");
    std::fs::write(&file, changed).expect("written");
    (at, project)
}

/// Technique: equivalence partitioning, end to end. Oracle: decision 0154
/// -- a finding of the project's own lines its file does not acknowledge
/// holds `validate`, said at the project file's line with the lines to
/// write, as a machine's is.
fn a_finding_of_the_project_s_workloads_holds_validate_until_acknowledged() {
    let (_at, project) = studio_changed("unacknowledged-workloads", |text| {
        without_acknowledgement(text, "unbuilt-workloads")
    });
    let out = atomos()
        .args(["validate"])
        .args([&project])
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("warning[unbuilt-workloads] holds the build until it is acknowledged"),
        "{said}"
    );
    assert!(said.contains("the project's file, line"), "{said}");
}

/// `text`, a project's file, without the item of its `acknowledge` list
/// that names the finding `warning`, wherever the list is in the file: the
/// item's lines, from its `- warning:` to the next item or the list's end.
fn without_acknowledgement(text: &str, warning: &str) -> String {
    let (before, list) = text
        .split_once("\nacknowledge:\n")
        .expect("the file acknowledges");
    let opening = format!("  - warning: {warning}");
    let mut within = false;
    let kept: Vec<&str> = list
        .lines()
        .filter(|line| {
            if line.starts_with("  - ") || !line.starts_with("  ") {
                within = *line == opening;
            }
            !within
        })
        .collect();
    assert!(
        kept.len() < list.lines().count(),
        "the file acknowledges {warning}"
    );
    // The list's last item taken out: the key goes with it.
    if kept.first().is_none_or(|line| !line.starts_with("  ")) {
        format!("{before}\n{}\n", kept.join("\n"))
    } else {
        format!("{before}\nacknowledge:\n{}\n", kept.join("\n"))
    }
}

/// The office's example copied into a directory of `name`'s, its project
/// file changed by `change`: the project's directory.
fn office_changed(
    name: &str,
    change: impl Fn(&str) -> String,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let at = directory(name);
    let project = copied(
        std::path::Path::new("../../examples/office"),
        &at.path().join("office"),
        None,
    );
    let file = project.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&file).expect("the project");
    let changed = change(&text);
    assert_ne!(changed, text, "the change changes the project");
    std::fs::write(&file, changed).expect("written");
    (at, project)
}

/// What `atomos validate` of the project in `project` said, both streams,
/// held to have been refused.
fn refused(project: &std::path::Path) -> String {
    let out = atomos()
        .args(["validate"])
        .args([project])
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    said
}

/// The digest of the facts of `unlock-key-without-escrow` in the project
/// `office`: the framed digest (`digest::framed`, domain "atomos finding
/// facts") of "unlock-key-without-escrow", no subject, and "vault.unlock:
/// tpm; recovery: none; project: office", as Python's hashlib over the
/// length-prefixed fields computes it.
const OFFICE_ESCROWED_NOWHERE: &str =
    "91a13496d11a0283e357acf69c51fa97c83d220c82b7482dc4fe374e15d777a7";

/// Verifies: REQ-VAULT-340. Technique: equivalence partitioning, end to
/// end. Oracle: specification -- the office, whose gateway its TPM opens
/// and which has no recovery key, held by `atomos validate` once its
/// acknowledgement is taken out: at its machine's entry in the project's
/// file, with the digest to write.
fn a_machine_its_tpm_opens_holds_validate_where_nothing_escrows_its_key() {
    let (_at, project) = office_changed("unacknowledged-escrow", |text| {
        without_acknowledgement(text, "unlock-key-without-escrow")
    });
    let said = refused(&project);
    let line = std::fs::read_to_string(project.join("atomos.project.yaml"))
        .expect("the project")
        .lines()
        .position(|line| line == "  - name: gw01")
        .expect("gw01's entry")
        + 1;
    for words in [
        "warning[unlock-key-without-escrow] holds the build until it is acknowledged",
        &format!("--> the project's file, line {line}, machines.name"),
        &format!("digest: {OFFICE_ESCROWED_NOWHERE}"),
    ] {
        assert!(said.contains(words), "{words}:\n{said}");
    }
}

/// Verifies: REQ-VAULT-340. Technique: equivalence partitioning, end to
/// end. Oracle: the coordinator's rule of 2026-12-26 (fix round 1 of
/// keyrefusal) -- a finding raised at a line of the project's file names
/// the project among its facts, so the office's acknowledgement, copied
/// with its file into a project of another name, answers nothing there:
/// the finding holds it again, its facts said to have changed.
fn the_office_s_acknowledgement_copied_into_another_project_answers_nothing_there() {
    let (_at, project) = office_changed("copied-elsewhere", |text| {
        text.replacen("\nname: office\n", "\nname: elsewhere\n", 1)
    });
    let said = refused(&project);
    for words in [
        "warning[unlock-key-without-escrow] holds the build until it is acknowledged",
        "the facts it was given for have changed",
    ] {
        assert!(said.contains(words), "{words}:\n{said}");
    }
}

/// Technique: equivalence partitioning of an image reference, end to end.
/// Oracle: research `platform-services.md` §4.3 -- `image` is a reference
/// pinned by its digest: one named by a tag, and one no registry could
/// name, are refused at the line, through atomos-oci's reader.
fn a_workload_s_image_is_pinned_by_its_digest() {
    for (case, image, said) in [
        (
            "tagged",
            "registry.example.org/wiki:1.4",
            "an image named by a tag",
        ),
        (
            "unnamed",
            "registry.example.org/wiki@sha256:abc",
            "no image reference",
        ),
    ] {
        let (_at, project) = studio_changed(case, |text| {
            let (before, after) = text.split_once("    image: ").expect("the wiki's image");
            let (_, rest) = after.split_once('\n').expect("a line");
            format!("{before}    image: {image}\n{rest}")
        });
        let out = atomos()
            .args(["validate"])
            .args([&project])
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{case}: {stderr}");
        assert!(stderr.contains("workloads.image"), "{case}: {stderr}");
        assert!(stderr.contains(said), "{case}: {stderr}");
    }
}

/// Verifies: REQ-CONFIG-709. Technique: scenario. Oracle: specification.
fn a_stateless_network_bound_nowhere_is_refused_as_its_build_refuses_it_and_settings_bind_it() {
    // Requirement: what a build of the files refuses, `validate` refuses
    // (Q-119; the benchgate measurement of 2026-12-22, where `validate`
    // passed a desk its build then refused): a stateless image's network
    // that neither its file nor the settings bind, at its line, the remedy
    // naming the slot a class binds by and `--settings`; and the settings
    // named with `--settings` bind it, as the build's do. Technique: state
    // transition -- the same files, without the settings and with them.
    // Oracle: Q-119's rule as the build states it
    // (`machine::every_network_is_bound`), whose refusal is the build's.
    let temporary = directory("unbound");
    let at = temporary.path();
    one(
        at,
        "gw",
        "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      password: \
         vault:isp\nvault:\n  unlock: passphrase\n",
    );
    let validated = |arguments: &[&str]| {
        let out = atomos()
            .args(["validate", "gw.atomos.yaml"])
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (valid, said) = validated(&[]);
    assert!(!valid, "{said}");
    assert!(
        said.contains("error[contradiction]: the network wan is bound to no socket")
            && said.contains(" --> ./gw.atomos.yaml:2:14")
            && said.contains("this image is stateless")
            && said.contains("pci-0000:00:10.0")
            && said.contains("`--settings`"),
        "{said}"
    );
    assert!(!said.contains("Configuration valid"), "{said}");
    std::fs::write(
        at.join("gw.settings.yaml"),
        "hostname: gw\nnetworks:\n  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: \
         false\n",
    )
    .expect("the settings");
    let (valid, said) = validated(&["--settings", "gw.settings.yaml"]);
    assert!(valid, "{said}");
    assert_eq!(said.matches("Configuration valid").count(), 1, "{said}");
}

/// Verifies: REQ-CONFIG-709. Technique: scenario. Oracle: specification.
fn a_settings_file_named_alone_is_checked_alone_also_in_a_project_s_directory() {
    // Requirement: ruling (b) of the setupinstall fold -- `validate
    // --settings` with no configuration named checks the file alone, by the
    // one reader and its refusals, also in a project's directory, and says
    // so in one line; `--expectations` and `--plan`, which a file alone has
    // neither of, are refused with it. Technique: example of each, in the
    // directory of a project whose machine the file does not bind. Oracle:
    // the file's own meaning, the project left unread.
    let temporary = directory("settings-alone");
    let at = temporary.path();
    one(at, "gw", "networks:\n  - network: lte\n");
    std::fs::write(at.join("gw.settings.yaml"), "hostname: gw\n").expect("the settings");
    let validated = |arguments: &[&str]| {
        let out = atomos()
            .args(["validate"])
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (valid, said) = validated(&["--settings", "gw.settings.yaml"]);
    assert!(valid, "{said}");
    assert!(
        said.contains("Settings usable")
            && said.contains("the settings file alone; name a configuration to check it against")
            && !said.contains("bound to no socket")
            && !said.contains("Configuration valid"),
        "{said}"
    );
    for asked in ["--expectations", "--plan"] {
        let (valid, said) = validated(&[asked, "--settings", "gw.settings.yaml"]);
        assert!(!valid, "{asked}: {said}");
        assert!(
            said.contains(&format!(
                "{asked} lists what a build of a configuration expects"
            )) && said.contains("name the configuration it is for"),
            "{asked}: {said}"
        );
    }
    // Named with the configuration, the two are bound as the build binds
    // them: the file binds nothing, and the stateless machine's network is
    // refused.
    let (valid, said) = validated(&["gw.atomos.yaml", "--settings", "gw.settings.yaml"]);
    assert!(!valid, "{said}");
    assert!(
        said.contains("the network lte is bound to no socket"),
        "{said}"
    );
}

/// A project of two stateless machines, `gw` and `files`, each with one
/// network `lan` it names no socket for, so that each is refused unbound;
/// a settings file for each and for `nas`, which the project has not,
/// binding `lan` to a slot of its own; a second file naming `gw`
/// (`again`), and one naming no machine (`class`). For the scenarios of
/// roadmap M3.198.
fn per_machine(name: &str) -> tempfile::TempDir {
    let temporary = directory(name);
    let at = temporary.path();
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: test\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: lan\n    \
         internet: none\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
         instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "files"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "networks:\n  - network: lan\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    for (machine, slot) in [("gw", "10"), ("files", "11"), ("nas", "12")] {
        std::fs::write(
            at.join(format!("{machine}.settings.yaml")),
            format!(
                "hostname: {machine}\nnetworks:\n  - network: lan\n    socket: \
                 pci-0000:00:{slot}.0\n    tagged: false\n"
            ),
        )
        .expect("the settings");
    }
    std::fs::write(at.join("again.settings.yaml"), "hostname: gw\n").expect("the settings");
    std::fs::write(at.join("class.settings.yaml"), "networks: []\n").expect("the settings");
    temporary
}

/// `atomos` run with `words` in `at`: whether it succeeded, and all it
/// said.
fn ran_in(at: &std::path::Path, words: &[&str]) -> (bool, String) {
    let out = atomos().args(words).current_dir(at).output().expect("run");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Verifies: REQ-CONFIG-712. Technique: scenario. Oracle: specification.
fn each_machine_of_a_project_is_bound_by_the_settings_file_that_names_it() {
    // Requirement: roadmap M3.198 -- `--settings` given once for each
    // machine, each file to the machine its `hostname` names. Technique:
    // scenario over a project of two stateless machines, each refused
    // unbound ([`per_machine`]): no file, both (in another order than the
    // project's), one, several files named alone, one machine named.
    // Oracle: what each machine is bound by, as `validate` says it.
    let temporary = per_machine("per-machine");
    let at = temporary.path();
    let ran = |words: &[&str]| ran_in(at, words);
    // No file: the first machine's network is bound nowhere, and the
    // refusal names the file that would bind it.
    let (valid, said) = ran(&["validate", "."]);
    assert!(!valid, "{said}");
    assert!(
        said.contains("the network lan is bound to no socket")
            && said.contains("the settings file whose `hostname` is gw"),
        "{said}"
    );
    // A file for each, given in another order than the machines': each
    // machine bound by its own.
    let (valid, said) = ran(&[
        "validate",
        ".",
        "--settings",
        "files.settings.yaml",
        "--settings",
        "gw.settings.yaml",
    ]);
    assert!(valid, "{said}");
    assert_eq!(said.matches("Configuration valid").count(), 2, "{said}");
    // One file: its machine bound, the other refused as bound by none --
    // never by the other's.
    let (valid, said) = ran(&["validate", ".", "--settings", "gw.settings.yaml"]);
    assert!(!valid, "{said}");
    assert!(
        said.contains("the network lan is bound to no socket")
            && said.contains("the settings file whose `hostname` is files"),
        "{said}"
    );
    // Files named alone, several: each checked by itself, every refusal
    // said and the command failing.
    std::fs::write(at.join("broken.settings.yaml"), "hostname: [gw\n").expect("broken");
    std::fs::write(at.join("misnamed.settings.yaml"), "hostname: Gw_1\n").expect("misnamed");
    let (valid, said) = ran(&[
        "validate",
        "--settings",
        "broken.settings.yaml",
        "--settings",
        "gw.settings.yaml",
        "--settings",
        "misnamed.settings.yaml",
    ]);
    assert!(!valid, "{said}");
    assert!(
        said.matches("Settings usable").count() == 1
            && said.contains("broken.settings.yaml:")
            && said.contains("Gw_1"),
        "{said}"
    );
    // One machine named: a file of another machine of the project is no
    // file of this command's, and is refused as one, naming the machine.
    let (valid, said) = ran(&["validate", "gw", "--settings", "files.settings.yaml"]);
    assert!(!valid, "{said}");
    assert!(
        said.contains(
            "files.settings.yaml is the settings of files, as its `hostname` says: a machine of \
             the project that this command does not build -- it builds and binds gw alone"
        ),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-712. Technique: scenario. Oracle: specification.
fn a_settings_file_of_no_machine_or_of_one_bound_already_is_refused_before_anything_is_built() {
    // Requirement: roadmap M3.198 -- the match happens before anything is
    // built or bound, in `validate`, `build` and `test` alike, and refuses
    // a file naming no machine of the command's, two for one machine, and
    // one naming none where several are built. Technique: scenario over
    // the project of [`per_machine`], each refusal in each command, then
    // one machine tested and an image built already. Oracle: the
    // refusals' sentences, and nothing read before them.
    let temporary = per_machine("per-machine-refused");
    let at = temporary.path();
    let ran = |words: &[&str]| ran_in(at, words);
    let refusals = [
        (
            "nas.settings.yaml",
            "nas.settings.yaml is the settings of nas, as its `hostname` says, and the project \
             has no machine of that name: this command binds gw, files"
                .to_owned(),
        ),
        (
            "again.settings.yaml",
            "gw.settings.yaml and again.settings.yaml are both the settings of gw, and a machine \
             is bound by one: give --settings one file for each machine"
                .to_owned(),
        ),
        (
            "class.settings.yaml",
            "class.settings.yaml names no machine -- it has no `hostname` -- and this command \
             binds several: gw, files."
                .to_owned(),
        ),
    ];
    for command in [&["validate", "."][..], &["build"], &["test", "--yes"]] {
        for (file, refusal) in &refusals {
            let mut words = command.to_vec();
            words.extend(["--settings", "gw.settings.yaml", "--settings", file]);
            let (passed, said) = ran(&words);
            assert!(!passed, "{words:?}: {said}");
            assert!(said.contains(refusal.as_str()), "{words:?}: {said}");
            assert!(
                !said.contains("Validate ") && !said.contains("Build "),
                "{words:?}: nothing is read before: {said}"
            );
        }
    }
    // One machine of the project tested: every machine is built, the
    // others to be booted beside it, so a file without a `hostname` names
    // none of them; and an image built already takes no settings.
    let (passed, said) = ran(&["test", "gw", "--yes", "--settings", "class.settings.yaml"]);
    assert!(!passed, "{said}");
    assert!(
        said.contains(
            "class.settings.yaml names no machine -- it has no `hostname` -- and this \
                       command binds several: gw, files."
        ),
        "{said}"
    );
    std::fs::write(at.join("gw.efi"), b"MZ\0\0an image").expect("an image");
    let (passed, said) = ran(&["test", "gw.efi", "--yes", "--settings", "gw.settings.yaml"]);
    assert!(!passed, "{said}");
    assert!(
        said.contains("--settings gw.settings.yaml binds a configuration as it is built, and ")
            && said.contains(
                "gw.efi is an image built already, bound by the settings its build was given"
            ),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-709. Technique: differential. Oracle: specification.
fn what_a_build_refuses_of_a_configuration_and_its_settings_validate_refuses_in_its_words() {
    // Requirement: ruling (b) of the setupinstall fold -- a configuration
    // named with `--settings` is bound by the one function `atomos build
    // --settings` binds it with, so what the build refuses of the two files
    // `validate` refuses in the same words. Technique: differential, over a
    // partition of the files the binding refuses -- one that contradicts
    // itself, one tagging the machine's network on a socket that carries no
    // network untagged (Q-121), one binding a network the configuration
    // does not declare, one leaving a stateless machine's network bound
    // nowhere. Oracle: `atomos build --settings` of the same
    // files, stopped before anything is fetched; and the file at fault,
    // which the refusal names -- the settings file, or for a network bound
    // nowhere the configuration -- since no step of the route names the
    // binding.
    let temporary = directory("settings-differential");
    let at = temporary.path();
    one(at, "gw", "networks:\n  - network: lte\n");
    let said = |arguments: Vec<String>| {
        let out = atomos()
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // What refused it: every line of its error, the causes under it.
        let refused: Vec<String> = said
            .lines()
            .skip_while(|line| !line.starts_with("error"))
            .map(str::to_owned)
            .collect();
        (out.status.success(), refused, said)
    };
    let slot = "socket: pci-0000:00:10.0\n    tagged: false\n";
    let (file, configuration) = ("gw.settings.yaml", "gw.atomos.yaml");
    for (case, settings, at_fault) in [
        ("contradicts itself", "hostname: GW\n".to_owned(), file),
        (
            "tagged on a socket of no network",
            "hostname: gw\nnetworks:\n  - network: lte\n    socket: pci-0000:00:10.0\n    \
             tagged: true\n"
                .to_owned(),
            file,
        ),
        (
            "an undeclared network",
            format!(
                "hostname: gw\nnetworks:\n  - network: lte\n    {slot}  - network: wan\n    \
                 socket: pci-0000:00:11.0\n    tagged: false\n"
            ),
            file,
        ),
        ("bound nowhere", "hostname: gw\n".to_owned(), configuration),
    ] {
        std::fs::write(at.join(file), settings).expect("the settings");
        let given = ["--settings".to_owned(), "gw.settings.yaml".to_owned()];
        // Every program its modules may run, and the init not there: a
        // build that passed the binding stops at it, before it fetches.
        let programs = common::stand_ins_but(at, &["atomos-init"]);
        let (built, by_the_build, whole) = said(
            [
                "--yes",
                "build",
                "gw.atomos.yaml",
                "--programs",
                &programs,
                "--cache",
                "cache",
            ]
            .into_iter()
            .map(str::to_owned)
            .chain(given.clone())
            .collect(),
        );
        assert!(!built, "{case}: {whole}");
        assert!(!at.join("cache").exists(), "{case}: fetched: {whole}");
        assert!(!by_the_build.is_empty(), "{case}: no refusal: {whole}");
        // Refused by the binding, not where a build stops later on without
        // its init.
        assert!(
            !by_the_build.iter().any(|line| line.contains("not-there")),
            "{case}: the build went past the binding: {whole}"
        );
        assert!(
            by_the_build.iter().any(|line| line.contains(at_fault)),
            "{case}: the refusal names no {at_fault}: {whole}"
        );
        let (valid, by_validate, whole) = said(
            ["validate".to_owned(), "gw.atomos.yaml".to_owned()]
                .into_iter()
                .chain(given)
                .collect(),
        );
        assert!(
            !valid,
            "{case}: validate took what the build refused, {by_the_build:?}: {whole}"
        );
        assert_eq!(by_validate, by_the_build, "{case}");
    }
}

/// Verifies: REQ-VAULT-244. Technique: fault-injection. Oracle: specification.
fn a_malformed_instance_root_is_refused_by_validate_and_the_shows_naming_its_file() {
    // Requirement: the internal CA's root a machine trusts is bound before its
    // claims are derived, by `validate`, `protection show` and `coverage show`
    // alike (`claiming::bound`), and a file there that is not the one
    // certificate the build writes is refused naming the file and `atomos key
    // rotate ca-root`, which makes it anew -- said by the error, since no step
    // of the route names the binding. Technique: fault injection, the gateway
    // fixture (which serves NTS by the internal CA, so trusts its root) with
    // no root, then with a root file that is no certificate. Oracle: the
    // file's name and the refusal's words, as the remedy the requirement
    // names. Its `updates` line is left out: the project admits no
    // administrator here, which a push needs.
    let temporary = directory("malformed-root");
    let at = temporary.path();
    every_file_copied(std::path::Path::new("data/machines/gateway"), at);
    let machine = at.join("gateway.atomos.yaml");
    let unpushed: String = std::fs::read_to_string(&machine)
        .expect("the machine")
        .lines()
        .filter(|line| !line.starts_with("updates:"))
        .flat_map(|line| [line, "\n"])
        .collect();
    std::fs::write(&machine, unpushed).expect("the machine written");
    let said = |arguments: &[&str]| {
        let out = atomos()
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let show: &[&str] = &["protection", "show", "-p", ".", "-m", "gateway"];
    let (shown, whole) = said(show);
    assert!(shown, "no root is no refusal: {whole}");
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("the project's keys");
    std::fs::write(
        at.join("atomos.project.keys/ca-root.crt"),
        "a root that is no certificate\n",
    )
    .expect("the root");
    let covered: &[&str] = &["coverage", "show", "-p", ".", "-m", "gateway"];
    for arguments in [show, covered, &["validate", "gateway.atomos.yaml"][..]] {
        let (passed, whole) = said(arguments);
        assert!(!passed, "{arguments:?}: {whole}");
        assert!(
            whole.contains(
                "atomos.project.keys/ca-root.crt is not the one certificate the build writes of \
                 the internal CA's root"
            ) && whole.contains("`atomos key rotate ca-root`"),
            "{arguments:?}: {whole}"
        );
    }
}

fn a_site_s_backup_is_pulled_by_the_machine_whose_pool_holds_it() {
    // Q-454: the pool that `holds: [backups]` makes its machine the site's
    // hub, which pulls every other machine of the site with a pool, and
    // each machine says who pulls it. Its machines take the versions an
    // administrator pushes, so it is read as its tests build it: with one
    // admitted.
    let temporary = directory("backup");
    let administrator = an_administrator(temporary.path());
    let project = copied(
        std::path::Path::new("data/machines/backup"),
        &temporary.path().join("backup"),
        Some(&administrator),
    );
    let out = atomos()
        .args(["validate"])
        .args([&project])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout.matches("Configuration valid").count(), 2, "{stdout}");
    // Read as words: a table's columns are as wide as its longest key; the
    // findings are said on standard error.
    let said = format!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
    let words = said.split_whitespace().collect::<Vec<_>>().join(" ");
    for said in [
        "backup the pool backups holds the",
        "backup pulled by keeper every 1 d, as",
        "warning[backups-held-once] acknowledged: a test's hub, whose backups are thrown away \
         with it",
    ] {
        assert!(words.contains(said), "{said}: {words}");
    }
}

/// A directory of one test's own, gone when the test is.
fn directory(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-cli-validate-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// An administrator admitted to a project, as `atomos admin init` writes
/// one into the project's file, with a key of its own made in `at`: the
/// lines from `administrators:` on, to put into another project's file.
fn an_administrator(at: &std::path::Path) -> String {
    let project = copied(
        std::path::Path::new("data/machines/tested"),
        &at.join("administered"),
        None,
    );
    common::administrator::admitted_at(
        &at.join("administrator/id_atomos"),
        project.as_os_str(),
        "a passphrase for a test of the fixtures",
    );
    let file = std::fs::read_to_string(project.join("atomos.project.yaml")).expect("the project");
    let (_, administrators) = file
        .split_once("\nadministrators:")
        .expect("the administrator admitted");
    format!("\nadministrators:{administrators}")
}

/// Every file below `from` copied to the same place below `to`: a project's
/// files, and the directories it keeps beside them -- the sources its
/// tests place (roadmap M3.151) among them.
fn every_file_copied(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("a directory for the project");
    for entry in std::fs::read_dir(from).expect("the fixture") {
        let path = entry.expect("an entry").path();
        let copy = to.join(path.file_name().expect("a name"));
        if path.is_dir() {
            every_file_copied(&path, &copy);
        } else {
            std::fs::copy(&path, &copy).expect("copied");
        }
    }
}

/// The fixture project in `fixture` copied into `at`, every file of it,
/// with `administrator` -- [`an_administrator`] -- admitted where one is
/// given, as the acceptance tests admit theirs: the project's directory.
fn copied(
    fixture: &std::path::Path,
    at: &std::path::Path,
    administrator: Option<&str>,
) -> std::path::PathBuf {
    every_file_copied(fixture, at);
    if let Some(administrator) = administrator {
        let file = at.join("atomos.project.yaml");
        let project = std::fs::read_to_string(&file).expect("the project");
        assert!(
            !project.contains("\nadministrators:"),
            "{} admits one already",
            fixture.display()
        );
        std::fs::write(&file, format!("{project}{administrator}")).expect("written");
    }
    at.to_owned()
}

/// `atomos validate` of the project in `project`, which holds `machines`
/// machines: each said valid, or what it said.
fn validates(project: &std::path::Path, machines: usize) -> Result<(), String> {
    let out = atomos()
        .args(["validate"])
        .args([project])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && stdout.matches("Configuration valid").count() == machines {
        Ok(())
    } else {
        Err(format!("{stdout}{}", String::from_utf8_lossy(&out.stderr)))
    }
}

/// The lobby's kiosk as the kiosks' tests build it, in `at`, with no
/// administrator: root reaching it over SSH, acknowledged as `atomos
/// validate` raises it ([`common::fixtures::lobby_kiosk_reached_as_root`]),
/// and its one network bound to a card of its own by the settings it is
/// built with, as a stateless image's must be -- validated, or what
/// refused it.
fn the_lobby_s_kiosk_validates(at: &std::path::Path) -> Result<(), String> {
    let lobby = at.join("lobby");
    std::fs::create_dir_all(&lobby).expect("a directory for the lobby");
    let kiosk = common::fixtures::office_left_to_the_settings(
        &std::fs::read_to_string(common::fixtures::KIOSK_CONFIGURATION).expect("the lobby's kiosk"),
    );
    let file = common::fixtures::lobby_kiosk_reached_as_root(
        &lobby,
        &format!("{kiosk}\n{}", common::fixtures::ROOT_OVER_SSH),
    );
    // Its office and the intranet its tests join it to, each the settings',
    // as the kiosks' tests build it.
    let settings = common::fixtures::settings_binding_slots(
        at,
        "kiosk01",
        &["office", common::fixtures::INTRANET],
    );
    machine_validates(&file, Some(&at.join(settings)))
}

/// `atomos validate` of the fixture `fixture`, copied into `project` with
/// its `machines`, as its tests build it: the whole project at once, where
/// they build no machine of it with a settings file; and otherwise each
/// machine alone, one they build with settings given them as `--settings`
/// ([`common::fixtures::built_with_settings`]) -- a project's build takes no
/// machine's settings, so a fixture whose machine needs them is built, and
/// validated, machine by machine.
fn validates_as_built(
    project: &std::path::Path,
    fixture: &str,
    machines: &[String],
) -> Result<(), String> {
    let settings: Vec<(&str, String)> = common::fixtures::built_with_settings()
        .into_iter()
        .filter(|(of, _, _)| *of == fixture)
        .map(|(_, machine, text)| (machine, text))
        .collect();
    if settings.is_empty() {
        return validates(project, machines.len());
    }
    for machine in machines {
        let given = settings
            .iter()
            .find(|(named, _)| named == machine)
            .map(|(_, text)| {
                // Beside the project, as a settings file is no file of it.
                let file =
                    std::path::PathBuf::from(format!("{}.{machine}.settings", project.display()));
                std::fs::write(&file, text).expect("the machine's settings");
                file
            });
        machine_validates(&project.join(machine), given.as_deref())
            .map_err(|why| format!("{machine}: {why}"))?;
    }
    Ok(())
}

/// `atomos validate` of the one machine `machine`, bound by the settings
/// file `settings` where one is given (`--settings`) -- or what refused it.
fn machine_validates(
    machine: &std::path::Path,
    settings: Option<&std::path::Path>,
) -> Result<(), String> {
    let mut arguments = vec![machine.as_os_str().to_owned()];
    if let Some(file) = settings {
        arguments.extend(["--settings".into(), file.as_os_str().to_owned()]);
    }
    let out = atomos()
        .args(["validate"])
        .args(&arguments)
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && stdout.matches("Configuration valid").count() == 1 {
        Ok(())
    } else {
        Err(format!("{stdout}{}", String::from_utf8_lossy(&out.stderr)))
    }
}

/// The machines' files of the project in `project`.
fn machines_of(project: &std::path::Path) -> Vec<String> {
    let mut machines: Vec<String> = std::fs::read_dir(project)
        .expect("the project")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".atomos.yaml"))
        .collect();
    machines.sort();
    machines
}

fn every_machine_built_with_settings_is_a_fixture_s() {
    // Requirement: the settings the acceptance tests bind a machine with
    // are of a machine a fixture keeps, so that validating the fixtures
    // validates what those tests build. Technique: every row of the list.
    // Oracle: the fixture's file, there.
    for (fixture, machine, _) in common::fixtures::built_with_settings() {
        assert!(
            std::path::Path::new("data/machines")
                .join(fixture)
                .join(machine)
                .is_file(),
            "{fixture}/{machine} is no fixture's machine"
        );
    }
}

fn every_acceptance_fixture_validates_as_its_tests_build_it() {
    // A fixture a stage-3 test builds is checked here, in seconds: with an
    // administrator admitted -- as most of those tests admit one, and as
    // decision 0098 has every machine of such a project take pushed
    // versions, one no network reaches them on refused until acknowledged,
    // which three fixtures were at stage 3 (2026-12-17) -- but those built
    // without one; and as it is, as other tests read it (atomos-config's
    // breakers, every fixture, which admit an administrator where the
    // fixture writes `updates`); and as each test changes it before it
    // builds it ([`common::fixtures::FORMS`]), admitted.
    use common::fixtures::{FORMS, built_without_an_administrator};

    let temporary = directory("fixtures");
    let administrator = an_administrator(temporary.path());
    let mut fixtures: Vec<std::path::PathBuf> = std::fs::read_dir("data/machines")
        .expect("the fixtures")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    fixtures.sort();
    let name = |fixture: &std::path::Path| {
        fixture
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name")
            .to_owned()
    };
    let unadministered = built_without_an_administrator();
    assert!(!unadministered.is_empty(), "the list is read");
    for (alone, project_name, _) in &unadministered {
        let project = std::fs::read_to_string(format!("data/machines/{alone}/atomos.project.yaml"))
            .unwrap_or_else(|_| panic!("{alone} is no fixture"));
        assert!(
            project.contains(&format!("\nname: {project_name}\n")),
            "{alone}'s project is not called {project_name}"
        );
    }
    let mut refused = Vec::new();
    for fixture in &fixtures {
        let machines = machines_of(fixture);
        let alone = unadministered
            .iter()
            .any(|(alone, _, _)| *alone == name(fixture));
        let pushed = machines.iter().any(|machine| {
            std::fs::read_to_string(fixture.join(machine))
                .expect("the machine")
                .contains("\nupdates:")
        });
        for (state, admitted) in [("as it is", false), ("admitted", true)] {
            if (admitted && alone) || (!admitted && pushed) {
                continue;
            }
            let project = copied(
                fixture,
                &temporary.path().join(format!("{}-{state}", name(fixture))),
                admitted.then_some(administrator.as_str()),
            );
            if let Err(why) = validates_as_built(&project, &name(fixture), &machines) {
                refused.push(format!("{} {state}:\n{why}", fixture.display()));
            }
        }
    }
    for (index, form) in FORMS.iter().enumerate() {
        let project = copied(
            &std::path::Path::new("data/machines").join(form.fixture),
            &temporary.path().join(format!("form-{index}")),
            Some(administrator.as_str()),
        );
        if let Some((machine, change)) = form.machine {
            let file = project.join(machine);
            let text = std::fs::read_to_string(&file).expect("the machine");
            std::fs::write(&file, change(&text)).expect("the machine, changed");
        }
        if let Some(change) = form.project {
            let file = project.join("atomos.project.yaml");
            let text = std::fs::read_to_string(&file).expect("the project");
            std::fs::write(&file, change(&text)).expect("the project, changed");
        }
        match form.machine {
            Some((machine, _)) => {
                common::administrator::acknowledging(&project, machine, form.acknowledges);
            }
            None => assert!(
                form.acknowledges.is_empty(),
                "{}: what it acknowledges is of no machine's file",
                form.name
            ),
        }
        if let Err(why) = validates(&project, machines_of(&project).len()) {
            refused.push(format!("{}:\n{why}", form.name));
        }
    }
    if let Err(why) = the_lobby_s_kiosk_validates(temporary.path()) {
        refused.push(format!("the lobby's kiosk, read as root:\n{why}"));
    }
    // The prober's, which is no project's: the one machine of a project
    // that declares nothing else, as the tests build it.
    let prober = temporary.path().join("prober");
    std::fs::create_dir_all(&prober).expect("a directory for the prober");
    std::fs::write(
        prober.join("atomos.project.yaml"),
        // The facts a project a person wrote holds (Q-504), which the
        // project a machine is read in alone never asks for.
        format!(
            "{}organisation: Example Studio\ntitle: The prober's machine\nlanguage: en\n",
            atomos_config::project::alone_s("prober")
        ),
    )
    .expect("its project");
    std::fs::copy("data/prober.atomos.yaml", prober.join("prober.atomos.yaml"))
        .expect("the prober");
    if let Err(why) = validates(&prober, 1) {
        refused.push(format!("the prober:\n{why}"));
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// One change to the office: the file, its line as it is and the line
/// instead; a line of nothing removes the file.
type Change = (&'static str, &'static str, &'static str);

/// The office broken each way a person breaks a configuration (archreview
/// r68, strand C1): `examples/office` copied, one or more of its lines
/// changed, and `atomos validate .` run in the copy -- each case by its name
/// and its changes.
const BROKEN: &[(&str, &[Change])] = &[
    (
        "projectkey",
        &[(
            "atomos.project.yaml",
            "domain: office.example.com\n",
            "domian: office.example.com\n",
        )],
    ),
    (
        "kind",
        &[(
            "gw01.atomos.yaml",
            "    service: false\n",
            "    service: maybe\n",
        )],
    ),
    (
        "netname",
        &[(
            "gw01.atomos.yaml",
            "  - network: admin\n",
            "  - network: admn\n",
        )],
    ),
    ("nofile", &[("files.atomos.yaml", "", "")]),
    (
        "removed",
        &[(
            "gw01.atomos.yaml",
            "keyboard: de\n",
            "keyboard: de\njournal:\n  keep: 30d\n",
        )],
    ),
    (
        "cross",
        &[(
            "files.atomos.yaml",
            "    address: 192.168.10.5\n",
            "    address: 192.168.10.1\n",
        )],
    ),
    (
        "two",
        &[
            (
                "gw01.atomos.yaml",
                "    service: false\n",
                "    service: maybe\n",
            ),
            ("gw01.atomos.yaml", "keyboard: de\n", "keybord: de\n"),
            (
                "files.atomos.yaml",
                "    address: 192.168.10.5\n",
                "    adress: 192.168.10.5\n",
            ),
        ],
    ),
    (
        "secret",
        &[(
            "gw01.atomos.yaml",
            "      password: vault:pppoe-isp\n",
            "      password: XYZZY-S3cret-Passw0rd\n",
        )],
    ),
    (
        "secretref",
        &[(
            "gw01.atomos.yaml",
            "      password: vault:pppoe-isp\n",
            "      password: vault:pppoe isp XYZZY\n",
        )],
    ),
    (
        "secretkey",
        &[(
            "gw01.atomos.yaml",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n  feeds_key: XYZZY-abuse-ch-key\n",
        )],
    ),
    (
        "secretkind",
        &[(
            "gw01.atomos.yaml",
            "      password: vault:pppoe-isp\n",
            "      password: [XYZZY-in-a-list]\n",
        )],
    ),
    // One mistake in each of two machines, each found only once its
    // machine is assembled: both said, the count two.
    (
        "twomachines",
        &[
            (
                "gw01.atomos.yaml",
                "locale: de_DE.UTF-8\n",
                "locale: de_DE\n",
            ),
            (
                "files.atomos.yaml",
                "locale: C.UTF-8  # messages and formats; a person's language where people use it\n",
                "locale: C  # messages and formats; a person's language where people use it\n",
            ),
        ],
    ),
];

/// Verifies: REQ-CONFIG-708. Technique: partition. Oracle: approved.
///
/// Each transcript read as the person reads it and approved
/// (`tests/golden/refusals/`), and the secret's text -- `XYZZY` -- in none
/// of them.
///
/// The partition is the refusal's kind: a key nobody knows in the project's
/// file and in a machine's, a value of another kind, a reference to a name
/// the project does not have, a file missing, a removed key, a
/// contradiction between two files, three mistakes in two files, and a
/// secret where a reference belongs -- written out, as a reference whose
/// entry is no name, under a key nobody knows, and as a list. Every
/// refusal shows its line with every value masked and what it is about
/// marked; the three mistakes are three refusals, and the count after them.
fn every_kind_of_refusal_is_shown_with_its_line_its_place_and_its_mend() {
    let office = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/refusals");
    for (case, changes) in BROKEN {
        let at = tempfile::Builder::new()
            .prefix("atomos-validate-refusals-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        for file in std::fs::read_dir(&office).expect("the office") {
            let file = file.expect("a file of the office").path();
            let name = file.file_name().expect("a name");
            std::fs::copy(&file, at.path().join(name)).expect("copied");
        }
        for (file, line, broken) in *changes {
            let path = at.path().join(file);
            if line.is_empty() {
                std::fs::remove_file(&path).expect("removed");
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("the file");
            assert_eq!(text.matches(line).count(), 1, "{case}: {line:?} in {file}");
            std::fs::write(&path, text.replacen(line, broken, 1)).expect("broken");
        }
        let out = atomos()
            .args(["validate", "."])
            .current_dir(at.path())
            .output()
            .expect("it runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{case}: {said}");
        assert!(!said.contains("XYZZY"), "{case}: a secret said:\n{said}");
        atomos_testkit::golden::held(golden.join(format!("{case}.txt")), seconds_elided(&said));
    }
}

/// `said` with each step's time, which differs from run to run, as `[..]`:
/// a line that ends with a number of seconds ends with `[..] s` after one
/// space.
fn seconds_elided(said: &str) -> String {
    said.lines()
        .map(|line| {
            let Some(before) = line.strip_suffix(" s") else {
                return line.to_owned();
            };
            let (rest, last) = before.rsplit_once(' ').unwrap_or(("", before));
            if last.parse::<f64>().is_ok() {
                format!("{} [..] s", rest.trim_end())
            } else {
                line.to_owned()
            }
        })
        .map(|line| line + "\n")
        .collect()
}

fn a_missing_file_says_which_file() {
    let out = atomos()
        .args(["validate", "nowhere/absent.yaml"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nowhere/absent.yaml"), "{stderr}");
    assert!(stderr.contains("cannot read"), "{stderr}");
}

fn expectations_can_be_listed() {
    let out = atomos()
        .args([
            "validate",
            "../../examples/office/gw01.atomos.yaml",
            "--expectations",
        ])
        .output()
        .expect("run");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("system:hostname/live"), "{stdout}");
    assert!(stdout.contains("users:no_password/nick"), "{stdout}");
    assert!(
        stdout.contains("(default)"),
        "a defaulted claim must say so rather than point at a line: {stdout}"
    );
}

fn validate_checks_the_inputs_too() {
    // The third level: `validate` answers "would this build run through here
    // and now", not "is this text well formed". There is no switch to skip it.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-cli-inputs-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let dir = temporary.path();
    let config = one(dir, "gw", "files:\n  - from: ./absent\n    to: /etc/motd\n");

    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    assert!(!out.status.success(), "a missing source must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("the source is not there"), "{stderr}");
}

fn a_source_the_build_cannot_read_is_found_before_anything_says_valid() {
    // A socket is there to look at and not there to copy. The look the third
    // level takes passes it; the build's own reading refuses it -- and that
    // refusal has to come before the line a script greps for, not after it.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-cli-socket-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let dir = temporary.path();
    // Bound through the directory's open descriptor, as its path may be
    // longer than a socket's address holds (108 bytes) where the checkout
    // lies deep.
    let open = std::fs::File::open(dir).expect("the directory opened");
    let _socket = std::os::unix::net::UnixListener::bind(format!(
        "/proc/self/fd/{}/motd",
        std::os::fd::AsRawFd::as_raw_fd(&open)
    ))
    .expect("a socket");
    let config = one(dir, "gw", "files:\n  - from: ./motd\n    to: /etc/motd\n");

    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a socket is no source: {stdout}");
    assert!(!stdout.contains("valid"), "{stdout}");
    assert!(
        stderr.contains("not a file, a directory or a link"),
        "{stderr}"
    );
}

fn a_value_a_variable_put_in_is_refused_at_its_place_in_the_file() {
    // Decision 0282 T1 and T5: a value is put into the file as read, never
    // into its text, so the third level's refusal of it names the line and
    // column of its `${` in the file as written. Technique: error guessing (a
    // source path that is not there, given by a variable); oracle: the
    // refusal, and the place of `${motd}` found in the file itself.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-cli-substituted-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let dir = temporary.path();
    let config = one_using(
        dir,
        "gw",
        "variables:\n  - name: motd\n    value: ./absent\n\
         files:\n  - from: \"${motd}\"\n    to: /etc/motd\n",
    );
    let written = std::fs::read_to_string(&config).expect("the machine's file");
    let (line, column) = written
        .lines()
        .enumerate()
        .find_map(|(index, line)| line.find("${motd}").map(|at| (index + 1, at + 1)))
        .expect("the line that uses the variable");

    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("the source is not there"), "{stderr}");
    assert!(
        stderr.contains("error[value-refused]: files.from: the source is not there"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("gw.atomos.yaml:{line}:{column}\n")),
        "{stderr}"
    );
    // The place is marked from the `${` to the value's end: what was written
    // there, never what was put in.
    assert!(
        stderr.contains(&format!("{}^^^^^^^\n", " ".repeat(column - 1))),
        "{stderr}"
    );
}

/// A test's own directory, beneath the target's.
fn own(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// Verifies: CONTRIBUTING §14b (every variable resolved once), REQ-BUILD-717.
fn each_variable_is_said_with_where_its_value_came_from() {
    // Technique: partition of a variable's sources -- a literal and a
    // command's output. Oracle: the summary's Variables section as the
    // resolution phase specifies it: the name and where its value came
    // from, never the value (decision 0282 T5, amended 2026-12-26); and
    // the description with both values substituted.
    let temporary = own("atomos-cli-variables-");
    let config = one_using(
        temporary.path(),
        "gw",
        "variables:\n  - name: release\n    value: 2.4.1\n  - name: revision\n    command: \
         [/bin/echo, abc123]\ndescription: \"gateway ${release} (${revision})\"\n",
    );
    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let line = |words: &[&str]| {
        stdout.lines().any(|line| {
            let line: Vec<&str> = line
                .trim_matches(|c: char| c == '\u{2502}' || c.is_whitespace())
                .split_whitespace()
                .collect();
            line == words
        })
    };
    assert!(line(&["release", "a", "literal"]), "{stdout}");
    assert!(
        line(&["revision", "printed", "by", "/bin/echo", "abc123"]),
        "{stdout}"
    );
    assert!(
        line(&["Description", "gateway", "2.4.1", "(abc123)"]),
        "{stdout}"
    );
}

/// Verifies: CONTRIBUTING §6 (an error's shape), on the schema's rule that a
/// locale names its codeset, UTF-8.
fn a_locale_without_its_codeset_is_refused_at_its_line_with_what_was_expected() {
    // Technique: boundary -- a locale one part short of the form. Oracle:
    // an error's specified shape (CONTRIBUTING §6): its identifier, file,
    // line and column, the field, what was expected against what was
    // found, and what to do; the route stopped at the step that failed.
    let temporary = own("atomos-cli-codeset-");
    let config = one(temporary.path(), "gw", "keyboard: de\nlocale: de_DE\n");
    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    for said in [
        "error[value-refused]: locale: missing the codeset".to_owned(),
        format!(" --> {}:2:9", config.display()),
        "expected: language_TERRITORY.UTF-8".to_owned(),
        "found:    \"de_DE\"".to_owned(),
        "a codeset is required, and it must be UTF-8".to_owned(),
        "[2/6] Check schema and coherence".to_owned(),
    ] {
        assert!(stderr.contains(&said), "{said} is not said:\n{stderr}");
    }
}

/// Verifies: Q-336 (a service is judged by what it speaks, never by a port).
fn an_administration_interface_the_internet_reaches_holds_the_build_until_acknowledged() {
    // Technique: partition of what a service reachable from the internet
    // speaks -- ordinary pages and an administration interface. Oracle:
    // the catalogue's judgement of `administration/<port>` and the held
    // finding's specified form: the warning, the line it is at, and the
    // acknowledgement to write, with its subject. Neither service has a
    // behaviour of its own to test, so both are acknowledged untested (decision
    // 0277 §9, `application-without-tests`) so that the finding asked of here
    // is the one held: the digests of their facts are the framed digests
    // (`digest::framed`, domain "atomos finding facts") of
    // "application-without-tests", "pages", "services.pages: port tcp/80
    // wan; port tcp/443 wan; port udp/443 wan; unit pages.service", and of
    // "application-without-tests", "console", "services.console: port
    // tcp/9090 wan; unit console.service", as Python's hashlib over the
    // length-prefixed fields computes them.
    let temporary = own("atomos-cli-public-");
    let config = one(
        temporary.path(),
        "web",
        "networks:\n  - network: wan\nservices:\n  - name: pages\n    package: nginx\n    \
         command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [http, https, http3]\n    \
         reachable_from: [wan]\n  - name: console\n    command: [/usr/bin/console, --listen, \
         \"0.0.0.0:9090\"]\n    speaks: [administration/9090]\n    reachable_from: [wan]\n\
         acknowledge:\n  - warning: application-without-tests\n    subject: pages\n    \
         digest: 3ec233404e500e804582de70b89355c881943cd3ef6c49c7cc89b90a02af86b7\n    \
         because: ordinary pages, which serve nothing of the project's own\n  \
         - warning: application-without-tests\n    subject: console\n    \
         digest: ed0535e3e43c6857aa15c84da2070ef5bdbc14e75029e901e1a55fb74ce4b572\n    \
         because: a stand-in that answers nothing has no behaviour to test\n",
    );
    let out = atomos()
        .args(["validate", config.to_str().expect("utf-8 path")])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    for said in [
        "error[finding-not-acknowledged]:",
        "warning[reached-from-the-internet] holds the build until it is acknowledged",
        "the service \"console\" speaks to the internet what has no business there",
        "administration/9090 on tcp/9090",
        "- warning: reached-from-the-internet",
        "subject: service console",
    ] {
        assert!(stderr.contains(said), "{said} is not said:\n{stderr}");
    }
    assert!(
        !stderr.contains("service pages"),
        "pages are an ordinary public service: {stderr}"
    );
}

fn the_plan_shows_the_beginning_of_each_key() {
    // The beginning, because that is what finds the whole key in the
    // manifest; a slice from the middle matches nothing there.
    let path = "../../examples/ci/runner.atomos.yaml";
    let out = atomos()
        .args(["validate", path, "--plan"])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // `│   1.  firewall  418a94c270ab  Configure firewall (nftables): …`
    let shown: Vec<&str> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("\u{2502} "))
        .filter_map(|row| {
            let mut words = row.split_whitespace();
            words.next()?.strip_suffix('.')?.parse::<u32>().ok()?;
            words.next()?;
            words.next()
        })
        .collect();

    let config = runner();
    let registry = atomos_modules::registry().expect("it registers");
    let aux = atomos_engine::plan::gather(
        &config,
        &registry,
        &atomos_modulekit::sources::Sources::new("../../examples/ci"),
        &atomos_modulekit::material::Generated::unknown(),
    )
    .expect("gathered");
    let plan = atomos_engine::plan::derive(&config, &registry, &aux).expect("a plan");

    assert_eq!(shown.len(), plan.len(), "one line per step:\n{stdout}");
    for (shown, planned) in shown.iter().zip(&plan.steps) {
        assert!(
            planned.key.to_string().starts_with(shown),
            "{shown} is not the beginning of {}",
            planned.key
        );
    }
}

fn a_disturbance_left_out_of_a_build_that_tests_nothing_is_refused_and_one_unknown_too() {
    // --leave-out says what a test leaves out: a build that is not tested
    // has nothing to leave out, and a word that is no disturbance is a typo
    // that would leave out nothing.
    let out = atomos()
        .args([
            "build",
            "../../examples/ci/runner.atomos.yaml",
            "--leave-out",
            "cables",
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--test"), "{stderr}");

    let out = atomos()
        .args([
            "test",
            "../../examples/ci/runner.atomos.yaml",
            "--leave-out",
            "cable",
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    for known in [
        "disturbing",
        "cables",
        "provider",
        "dhcp",
        "dns",
        "reset",
        "reboot",
    ] {
        assert!(stderr.contains(known), "{known}: {stderr}");
    }
}

/// Verifies: REQ-ENGINE-1. Technique: boundary. Oracle: specification
/// (`atomos build`'s own refusal of a version asked, and its failure's
/// status, 1).
fn a_version_asked_in_a_year_before_any_moment_is_refused_in_the_build_s_own_words() {
    // The year 0000's January: a date whose day count once went below the
    // calendar's first year, which aborted the build.
    let out = atomos()
        .args(["build", "../../examples/ci/runner.atomos.yaml"])
        .env("ATOMOS_BUILD_VERSION", "00000101t0000z")
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr.lines().last(),
        Some(
            "error: ATOMOS_BUILD_VERSION=00000101t0000z: a version is a moment to the minute, \
             written as 20261214t0517z"
        ),
        "{stderr}"
    );
}

/// Verifies: REQ-BUILD-717. Technique: error guessing -- the value of a
/// variable a file fills, the form a key takes in a CI log, looked for in
/// every line `validate --verbose` says: every line logged at debug level
/// among them. Oracle: decision 0282 T5 as the coordinator amended it on
/// 2026-12-26 -- `validate` names each variable and where its value came
/// from, never its value. The one line that holds the value is the
/// description it was put into, which is the configuration said: the
/// breaker in the test itself, which shows the search finds the value
/// where a line holds it.
fn a_value_read_from_a_file_is_in_no_line_validate_says_of_its_variable() {
    const VALUE: &str = "zqx-a-value-no-log-holds-7f3a";
    let temporary =
        atomos_testkit::shallow::directory("file-value").expect("a directory of the test's own");
    let at = temporary.path();
    std::fs::write(at.join("KEY"), VALUE).expect("the variable's file");
    one_using(
        at,
        "gw",
        "variables:\n  - name: key\n    file: KEY\ndescription: ${key}\n",
    );
    let out = atomos()
        .args(["--verbose", "validate", "gw.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("it runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    let words = |line: &str| {
        line.trim_matches(['\u{2502}', ' '])
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // At debug level: the engine's logged lines are among what it says.
    assert!(
        said.lines()
            .any(|line| words(line).get(1).map(String::as_str) == Some("debug")),
        "{said}"
    );
    // The variable named, and where its value came from: that whole.
    let row = said
        .lines()
        .find(|line| {
            line.trim_start_matches(['\u{2502}', ' '])
                .starts_with("key ")
        })
        .unwrap_or_else(|| panic!("the variable is not said:\n{said}"));
    assert_eq!(words(row), ["key", "read", "from", "the", "file", "KEY"]);
    // The value: in the description alone.
    let holding: Vec<Vec<String>> = said
        .lines()
        .filter(|line| line.contains(VALUE))
        .map(words)
        .collect();
    assert_eq!(holding, [["Description", VALUE]], "{said}");
}

/// Verifies: REQ-ENGINE-1. Technique: boundary (a memory-lock limit of
/// 64 KiB, which a check of one page of secret memory let pass, and below
/// the 8 MiB a build runs under). Oracle: specification (decision 0156's
/// amendment of 2026-12-27: a host that cannot keep a build's secrets is
/// refused by name before the build's first step, with what to change; its
/// failure's status, 1).
fn a_memory_lock_limit_too_low_for_a_build_s_secrets_is_refused_before_its_first_step() {
    let out = Run::new("prlimit")
        .args(["--memlock=65536:65536"])
        .args([common::released::alone()])
        .args(["build", "../../examples/ci/runner.atomos.yaml"])
        .env(atomos_testkit::run::STATE_HOME, common::state())
        .timeout(Timeout::Start)
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    // Below systemd's default the limit is said with its bytes; where the
    // person's other processes already hold the 64 KiB -- the kernel counts
    // a person's secret memory over all of them since Linux 6.12.113 --
    // the first page is refused, and said so. Either says what to raise.
    let last = stderr.lines().last().unwrap_or_default();
    assert!(
        last.starts_with("error: this host's memory-lock limit ")
            && last.contains("raise RLIMIT_MEMLOCK"),
        "{stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("Build ") && !stderr.contains("Build "),
        "no step began: {stdout}{stderr}"
    );
}

fn a_configuration_named_without_a_directory_runs_its_commands_where_it_is() {
    // `atomos validate gw.yaml`, as the pages show it: the configuration's
    // directory was the empty path, and a command asked to run there did not
    // run at all.
    // A shallow directory, not CARGO_TARGET_TMPDIR, which lies
    // deep in the checkout (§5d rule 31): the summary's frame cuts a value at
    // its width, and what `pwd` says has to be read whole -- from the
    // description it is put into, as no line says a variable's value
    // (REQ-BUILD-717).
    let temporary =
        atomos_testkit::shallow::directory("bare-name").expect("a directory of the test's own");
    let at = temporary.path();
    one_using(
        at,
        "gw",
        "variables:\n  - name: here\n    command: [/usr/bin/pwd]\ndescription: ${here}\n",
    );
    let out = atomos()
        .args(["validate", "gw.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("it runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let here = std::fs::canonicalize(at).expect("the directory");
    assert!(out.status.success(), "{said}");
    // And there, not somewhere that merely exists: what `pwd` said is the
    // configuration's directory.
    let said_of = |name: &str| {
        said.lines()
            .find(|line| line.trim_start_matches(['\u{2502}', ' ']).starts_with(name))
            .unwrap_or_else(|| panic!("{name} is not said:\n{said}"))
    };
    let line = said_of("Description ");
    assert!(
        line.contains(&here.display().to_string()),
        "it ran elsewhere: {line}"
    );
    // The variable's row says its name and where its value came from, and
    // that whole: no value beside them.
    let row = said_of("here ");
    assert_eq!(
        row.trim_matches(['\u{2502}', ' '])
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["here", "printed", "by", "/usr/bin/pwd"],
        "{row}"
    );
}

fn the_secrets_are_counted_by_name_and_said_under_the_file_they_are_in() {
    // One secret two fields refer to is one secret; and what is said about it
    // comes after the line saying which file this is, not before it.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-secrets-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    one(
        at,
        "gw",
        "networks:\n  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    \
         pppoe:\n      username: ISP-user\n      password: vault:shared\n  - network: lte\n    \
         socket: pci-0000:00:11.0\n    tagged: false\n    pppoe:\n      username: LTE-user\n      \
         password: vault:shared\nvault:\n  unlock: passphrase\n",
    );
    let out = atomos()
        .args(["validate", "gw.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("it runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{said}");
    let row = |name: &str| {
        said.lines()
            .position(|line| line.starts_with(&format!("\u{2502} {name} ")))
            .unwrap_or_else(|| panic!("no {name}:\n{said}"))
    };
    assert!(row("File") < row("Secrets"), "{said}");
    let secrets = said.lines().nth(row("Secrets")).unwrap_or_default();
    assert!(
        secrets.contains(" 1 named; no vault at ./atomos.project.vault"),
        "{said}"
    );
    assert!(
        said.lines()
            .nth(row("File"))
            .is_some_and(|line| line.contains(" ./gw.atomos.yaml "))
    );
    // And how that vault opens, beside them (Q-123).
    let vault = said.lines().nth(row("Vault")).unwrap_or_default();
    assert!(vault.contains("typed at the console"), "{said}");
    // That atomos Setup does not make the device's own key yet is said and
    // goes on, held on the TPM's way alone (the ruling of 2026-12-28).
    said_and_not_held(&out.stderr, "passphrase");
}

/// What a build of a machine whose vault opens at boot by `way` says on
/// standard error, `stderr`, where it went on: `unbuilt-tpm-staging`, said
/// with what does not work yet on that way, and not holding the build.
fn said_and_not_held(stderr: &[u8], way: &str) {
    let stderr = String::from_utf8_lossy(stderr);
    for shown in [
        format!("warning[unbuilt-tpm-staging]: vault: unlock: {way} is not built yet:"),
        "Said, and not held as on the TPM's way".to_owned(),
    ] {
        assert!(
            common::says_whole(&stderr, &shown),
            "{way}: {shown} is not said:\n{stderr}"
        );
    }
    assert!(
        !stderr.contains("warning[unbuilt-tpm-staging] holds"),
        "{way}: {stderr}"
    );
}

/// Verifies: REQ-CONFIG-194. Technique: decision-table -- with
/// [`the_secrets_are_counted_by_name_and_said_under_the_file_they_are_in`]'s
/// passphrase, the ways a build goes on by. Oracle: the coordinator's ruling
/// of 2026-12-28.
fn a_vault_a_hypervisor_opens_says_so_and_what_it_costs() {
    // Q-120, Q-123: by name, and the memory, so that a very small virtual
    // machine is not built unawares.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-qemu-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    one(
        at,
        "runner",
        "target: vm
networks:
  - network: wan
    socket: pci-0000:00:10.0
    tagged: false
    pppoe:
      username: isp
      password: vault:isp
vault:
  unlock: hypervisor
",
    );
    let out = atomos()
        .args(["validate", "runner.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("it runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{said}");
    assert!(said.contains("opened by the hypervisor"), "{said}");
    assert!(said.contains("128 MiB"), "{said}");
    said_and_not_held(&out.stderr, "hypervisor");
}

fn a_configuration_with_no_project_beside_it_is_refused_with_what_makes_one() {
    // Q-271: every machine is one of a project. Nothing named, in a
    // directory that is no project's, is said with what makes one; a file
    // that is no machine of a project -- a configuration of a single file --
    // is refused, saying the same.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-found-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let validated = |arguments: &[&str]| {
        let out = atomos()
            .args(["validate"])
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    };
    let (ok, said) = validated(&[]);
    assert!(
        !ok && said.contains("holds no atomos.project.yaml"),
        "{said}"
    );
    assert!(said.contains("atomos init"), "and what makes one: {said}");
    std::fs::write(at.join("gw.atomos.yaml"), "name: gw\n").expect("written");
    let (ok, said) = validated(&[]);
    assert!(!ok && said.contains("atomos init"), "{said}");
    let (ok, said) = validated(&["gw.atomos.yaml"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("gw.atomos.yaml has no atomos.project.yaml beside it")
            && said.contains("Q-271")
            && said.contains("atomos init"),
        "{said}"
    );
    // Nor a machine named by its name.
    let (ok, said) = validated(&["gw"]);
    assert!(
        !ok && said.contains("holds no atomos.project.yaml"),
        "{said}"
    );
}

/// The digest the stop of `machine`, of the project in `at`, says to copy
/// for its finding `id`: as a person copies it into the acknowledgement.
fn digest_said(at: &std::path::Path, machine: &str, id: &str) -> String {
    let out = atomos()
        .args(["validate", machine])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    said.split(&format!("- warning: {id}\n"))
        .nth(1)
        .and_then(|block| {
            block
                .lines()
                .find_map(|line| line.trim().strip_prefix("digest: "))
        })
        .unwrap_or_else(|| panic!("no digest of {id} said: {said}"))
        .to_owned()
}

/// A project of a router and a server, written into a directory of its own:
/// one of each test's, which `test` names. The router acknowledges its
/// state in memory, by the digest its stop says.
fn office_project(test: &str) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-project-{test}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let router = "networks:\n  - network: lan\n    role: provider\n    socket: pci-0000:00:10.0\n    \
                  tagged: false\n  - network: uplink\n    role: consumer\n    address: dhcp\n    \
                  socket: pci-0000:00:11.0\n    tagged: false\ndns:\n  upstream: [9.9.9.9, \
                  149.112.112.112]\nvault:\n  unlock: passphrase\n";
    for (file, text) in [
        (
            "atomos.project.yaml",
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
             instances: one\n",
        ),
        ("gw.atomos.yaml", router),
        (
            "files.atomos.yaml",
            "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n    \
             socket: pci-0000:00:10.0\n    tagged: false\n",
        ),
    ] {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let digest = digest_said(at, "gw", "state-in-memory");
    let gw = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        format!(
            "{gw}acknowledge:\n  - warning: state-in-memory\n    digest: {digest}\n    because: \
             the router fetches its feeds again at every start\n"
        ),
    )
    .expect("written");
    temporary
}

/// Requirement: one machine validated is read with every machine of its
/// project, since what it needs in its project may be on another (Q-464;
/// the review of moduleclosure, finding 1), and a machine that does not
/// read is said by a machine's own validation, with its route, never by the
/// project's check of needs ahead of it. Technique: fault injection, a
/// machine's file broken, partitioned by whether it is the one given.
/// Oracle: the refusal names the broken file, after the route of the
/// machine given, and nothing is said valid.
fn one_machine_validated_reads_every_machine_and_each_says_its_own_fault() {
    let temporary = office_project("needs");
    let at = temporary.path();
    std::fs::write(at.join("gw.atomos.yaml"), "networks: [\n").expect("a broken machine");
    for given in ["files", "gw"] {
        let out = atomos()
            .args(["validate", given])
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{given}: {said}");
        let route = said
            .find("Validate ")
            .unwrap_or_else(|| panic!("{given}: no route of its own: {said}"));
        let named = said
            .rfind("gw.atomos.yaml")
            .unwrap_or_else(|| panic!("{given}: the broken file unnamed: {said}"));
        assert!(route < named, "{given}: {said}");
        assert!(!said.contains("Configuration valid"), "{given}: {said}");
    }
}

fn a_project_validates_machine_by_machine_or_one_by_its_name() {
    let temporary = office_project("named");
    let at = temporary.path();
    let every = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&every.stdout);
    assert!(
        every.status.success(),
        "{}",
        String::from_utf8_lossy(&every.stderr)
    );
    assert!(
        said.contains("gw.atomos.yaml") && said.contains("files.atomos.yaml"),
        "{said}"
    );

    let one = atomos()
        .args(["validate", "files"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&one.stdout);
    assert!(
        one.status.success(),
        "{}",
        String::from_utf8_lossy(&one.stderr)
    );
    assert!(!said.contains("gw.atomos.yaml"), "{said}");

    let unknown = atomos()
        .args(["validate", "printer"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&unknown.stderr);
    assert!(!unknown.status.success());
    assert!(
        said.contains(
            "\"printer\" is no file here, and ./atomos.project.yaml has no machine called so"
        ) && said.contains("gw, files"),
        "{said}"
    );
    // An image named before the build that makes it: no machine of that
    // name, nor a file, which is said as well.
    let image = atomos()
        .args(["validate", "gw.qcow2"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&image.stderr);
    assert!(!image.status.success());
    assert!(said.contains("\"gw.qcow2\" is no file here"), "{said}");

    let named = atomos()
        .args(["build", "--output", "x"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&named.stderr);
    assert!(!named.status.success());
    assert!(
        said.contains("--output names one machine's files"),
        "{said}"
    );
}

fn a_machine_s_file_is_read_as_its_project_reads_it() {
    // Alone, a machine's file has neither a name nor the networks it is on:
    // named, it is the machine of the project beside it that it describes.
    let temporary = office_project("file");
    let at = temporary.path();
    let file = atomos()
        .args(["validate", "files.atomos.yaml", "--expectations"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&file.stdout);
    assert!(
        file.status.success(),
        "{}",
        String::from_utf8_lossy(&file.stderr)
    );
    assert!(said.contains("system:hostname/live"), "{said}");
    assert!(!said.contains("gw.atomos.yaml"), "{said}");

    std::fs::write(at.join("printer.atomos.yaml"), "packages: [cups]\n").expect("written");
    let stray = atomos()
        .args(["validate", "printer.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&stray.stderr);
    assert!(!stray.status.success());
    assert!(
        said.contains("describes none of its machines")
            && said.contains("gw.atomos.yaml, files.atomos.yaml"),
        "{said}"
    );
}

fn a_zone_this_copy_of_tzdata_does_not_have_is_noticed_and_not_refused() {
    // Never an error: a zone newer than the copy is real, and the build
    // decides against the image's own zoneinfo. Said, with where it is set.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-unknown-zone-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let file = one_using(
        at,
        "gw",
        "variables:\n  - name: here\n    command: [/usr/bin/pwd]\ndescription: ${here}\n",
    );
    let project = at.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        written.replace("timezone: UTC", "timezone: Mars/Olympus_Mons"),
    )
    .expect("written");
    let out = atomos()
        .args(["validate"])
        .args([&file])
        .output()
        .expect("it runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(
        said.contains("Mars/Olympus_Mons is not a zone tzdata") && said.contains("from timezone"),
        "{said}"
    );
}

fn every_machine_of_a_project_held_by_its_findings_is_said_in_one_run() {
    // Decision 0154: the router keeps its threat feeds in memory and the
    // file server keeps data nothing backs up, neither acknowledged -- both
    // said, the second machine read although the first was held.
    let temporary = office_project("held");
    let at = temporary.path();
    let gw = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("written");
    let (unacknowledged, _) = gw
        .split_once("\nacknowledge:\n  - warning: state-in-memory\n")
        .expect("the router acknowledges its state in memory");
    std::fs::write(at.join("gw.atomos.yaml"), unacknowledged).expect("written");
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!(
            "{files}pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
             path: /srv\n"
        ),
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let out = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    for held in [
        "./gw.atomos.yaml: warning[state-in-memory] holds the build until it is acknowledged",
        "./files.atomos.yaml: warning[data-without-backup] holds the build until it is acknowledged",
    ] {
        assert!(said.contains(held), "{held}: {said}");
    }
}

fn a_finding_of_the_project_s_lines_is_said_once_however_many_machines_raise_it() {
    // Requirement: one finding per root cause (Q-617), said once per run
    // (the review's finding 1): a large project of one owner -- 300 people
    // -- raises its one owner on every machine, at the project's line, with
    // one digest; `atomos validate` of the whole project says it once.
    // Technique: state of two machines, both held by it, the second by it
    // alone. Oracle: the count of its stop in what the command said, and
    // the second machine's own held finding said where it is not answered.
    let temporary = office_project("said-once");
    let at = temporary.path();
    let administrator = an_administrator(at);
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    // Its site's people, as the recommended choices wrote them, become 300.
    let grown: String = project
        .lines()
        .map(|line| match line.split_once("people: ") {
            Some((indent, _)) => format!("{indent}people: 300\n"),
            None => format!("{line}\n"),
        })
        .collect();
    assert!(grown.contains("people: 300\n"), "{project}");
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!("{grown}{administrator}"),
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let whole = || {
        let out = atomos()
            .args(["validate"])
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{said}");
        assert_eq!(
            said.matches(
                "warning[sole-owner-at-organisation-scale] holds the build until it is \
                 acknowledged"
            )
            .count(),
            1,
            "{said}"
        );
        said
    };
    // The file server is held by its own receiver too, said beside it.
    let said = whole();
    assert!(
        said.contains("./files.atomos.yaml: warning[unbuilt-receiver] holds the build"),
        "{said}"
    );
    // Its receiver acknowledged (the digest of its facts, its one
    // `administrators: pushed versions`), the project's finding is all
    // that holds it, and said once still.
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!(
            "{files}acknowledge:\n  - warning: unbuilt-receiver\n    digest: \
             0f889928ee61906d388d8e4dd7b074e5b256199a89329e9352409d8bba06c179\n    because: the \
             file server takes its versions by stick\n"
        ),
    )
    .expect("written");
    let said = whole();
    assert!(!said.contains("warning[unbuilt-receiver]"), "{said}");
    // Each machine raises it alike: either alone says it.
    for machine in ["gw", "files"] {
        let out = atomos()
            .args(["validate", machine])
            .current_dir(at)
            .output()
            .expect("run");
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("warning[sole-owner-at-organisation-scale] holds the build"),
            "{machine}"
        );
    }
}

fn a_machine_held_is_said_although_a_later_one_is_refused_otherwise() {
    // The router, read first, is held by its state in memory; the file
    // server after it is refused for a source it does not have. Both are
    // said.
    let temporary = office_project("held-then-refused");
    let at = temporary.path();
    let gw = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("written");
    let (unacknowledged, _) = gw
        .split_once("\nacknowledge:\n  - warning: state-in-memory\n")
        .expect("the router acknowledges its state in memory");
    std::fs::write(at.join("gw.atomos.yaml"), unacknowledged).expect("written");
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!("{files}files:\n  - from: ./absent\n    to: /etc/motd\n"),
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let out = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains(
            "./gw.atomos.yaml: warning[state-in-memory] holds the build until it is acknowledged"
        ),
        "{said}"
    );
    assert!(said.contains("absent"), "{said}");
}

fn validate_refuses_an_acknowledgement_nothing_answers_as_build_does() {
    // Decision 0154, one path: root over SSH, which nothing of this file
    // raises, is refused here as the build refuses it; the machine's memory
    // is shown by its hardware alone, and left to what reads it.
    let temporary = office_project("stale");
    let at = temporary.path();
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("written");
    let acknowledged = |stale: &str| {
        std::fs::write(
            at.join("files.atomos.yaml"),
            format!(
                "{files}acknowledge:\n{stale}  - warning: below-recommended-memory\n    \
                 because: a router of little memory, measured enough\n"
            ),
        )
        .expect("written");
        let out = atomos()
            .args(["validate", "files"])
            .current_dir(at)
            .output()
            .expect("run");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (valid, said) =
        acknowledged("  - warning: root-over-ssh\n    because: the console is remote\n");
    assert!(!valid, "{said}");
    assert!(
        said.contains("error[acknowledged-but-not-raised]: ./files.atomos.yaml:")
            && said.contains("\"root-over-ssh\" is acknowledged"),
        "{said}"
    );
    assert!(!said.contains("\"below-recommended-memory\""), "{said}");
    let (valid, said) = acknowledged("");
    assert!(valid, "{said}");
}

fn the_project_s_acknowledgements_answer_its_own_lines_and_one_nothing_answers_is_said() {
    // `lan` lets its clients reach each other, which the router raises at
    // the project's line and the project acknowledges; its DNSSEC is the
    // router's line, which the project cannot answer for.
    let temporary = office_project("acknowledged");
    let at = temporary.path();
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            // The digest: the framed digest (`digest::framed`, domain "atomos finding facts") of
            // "clients-not-isolated", "lan", "networks.isolation: none; project: office" -- the
            // project's name among the facts of a finding of its file's line -- as an independent
            // implementation (Python's hashlib over the length-prefixed fields) computes it.
            "{}acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    digest: \
             f01a7457a27e5d618fb14a15838d0b5eca0ef3f63cf29f93b1baf128b84dca1d\n    because: the \
             phones of the VLAN call each other\n  - warning: dns-without-dnssec\n    because: \
             the provider's resolvers are trusted here\n",
            project.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n")
        ),
    )
    .expect("written");
    let validated = |named: &[&str], valid: bool| {
        let out = atomos()
            .args(["validate"])
            .args(named)
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), valid, "{said}");
        said
    };
    // The whole project is refused at the acknowledgement nothing answers
    // (decision 0154), once, and every machine's own said before it.
    let every = validated(&[], false);
    assert!(
        every.contains("warning[clients-not-isolated] acknowledged:"),
        "{every}"
    );
    assert!(
        every.contains("the phones of the VLAN call each other"),
        "{every}"
    );
    assert_eq!(
        every.matches("error[acknowledged-but-not-raised]").count(),
        1,
        "{every}"
    );
    assert!(
        every.contains(
            "\"dns-without-dnssec\" is acknowledged (./atomos.project.yaml: acknowledge, line 36)"
        ),
        "{every}"
    );
    // One machine cannot say what the others raise.
    let one = validated(&["gw"], true);
    assert!(
        one.contains("warning[clients-not-isolated] acknowledged:"),
        "{one}"
    );
    assert!(!one.contains("acknowledged-but-not-raised"), "{one}");
}

fn a_router_pair_is_refused_until_something_holds_its_addresses() {
    // Decision 0128: a pair's members are read and assembled, and refused
    // where they would be built -- the VRRP engine that holds the pair's
    // virtual addresses is not built yet (roadmap M21.11), nor the
    // failover gated on it (M5.5) -- by the pair's name, by a member's, and
    // among every machine of the project.
    let temporary = directory("pair");
    let at = temporary.path();
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n    dhcp: \
         192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: pair\n  - name: \
         desk\n    instances: one\nplane: desk\n",
    )
    .expect("a project");
    for (name, text) in [
        (
            "gw",
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
             consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
             passphrase\n",
        ),
        (
            "desk",
            "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n",
        ),
    ] {
        let file = at.join(format!("{name}.atomos.yaml"));
        std::fs::write(&file, text).expect("a machine");
        atomos_config::recommended::write(&file).expect("its choices written");
    }
    for arguments in [&["gw"][..], &["gw-b"], &[]] {
        let out = atomos()
            .args(["validate"])
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{arguments:?}: {said}");
        assert!(
            said.contains("machines.instances")
                && said.contains("roadmap M21.11")
                && said.contains("roadmap M5.5")
                && said.contains("atomos.project.yaml"),
            "{arguments:?}: {said}"
        );
    }
}

/// The count gate on the synthetic heavy user project's plan (decision
/// 0279 section 4, STD-PERF-03; ci/budgets.tsv, its row
/// synthetic-steps-exponent): the project written at scales 1 and 2, each
/// validated whole and planned, and the exponent of its steps' growth held
/// to the row's bound -- a plan that grows faster than the project is a
/// cost every heavy user pays.
fn the_synthetic_project_validates_and_its_plan_grows_no_faster_than_it() {
    // Technique: metamorphic, the scale doubled. Oracle: the project
    // validates at every scale (it raises no finding to acknowledge,
    // M0.288), and the row's bound on the exponent of its steps.
    let at = directory("synthetic");
    let points: Vec<(f64, f64)> = [1_u32, 2]
        .into_iter()
        .map(|scale| {
            let project = at.path().join(format!("scale-{scale}"));
            for (path, text) in atomos_synthetic::project(usize::try_from(scale).expect("a scale"))
            {
                let file = project.join(path);
                std::fs::create_dir_all(file.parent().expect("a file's directory"))
                    .expect("its directory");
                std::fs::write(&file, text).expect("a file of the project");
            }
            let out = atomos()
                .args(["validate".as_ref(), project.as_os_str(), "--plan".as_ref()])
                .output()
                .expect("run");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "scale {scale}: {stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let steps = atomos_synthetic::steps_planned(&stdout);
            assert!(steps > 0, "scale {scale}: no plan said: {stdout}");
            let steps = u32::try_from(steps).expect("steps a u32 holds");
            (f64::from(scale), f64::from(steps))
        })
        .collect();
    let bound = common::budgets::bound("synthetic-steps-exponent");
    assert!(
        matches!(
            atomos_synthetic::growth(&points, bound),
            atomos_synthetic::Growth::Within(_)
        ),
        "the plan's steps grew as {:?} at scales 1 and 2 ({points:?}): beyond the bound of \
         ci/budgets.tsv, an exponent of {bound}",
        atomos_synthetic::exponent(&points)
    );
}

/// What `validate` said of a machine, the way a golden copy holds it: the
/// exit code, then standard output and standard error, the project's
/// directory as `<project>` and each step's seconds as `[..]`.
fn as_golden(at: &std::path::Path, out: &std::process::Output) -> String {
    let directory = at.display().to_string();
    let timed = |line: &str| -> String {
        let Some(rest) = line.strip_suffix(" s") else {
            return line.to_owned();
        };
        match rest.rsplit_once(' ') {
            Some((before, seconds))
                if !seconds.is_empty()
                    && seconds.chars().all(|c| c.is_ascii_digit() || c == '.') =>
            {
                format!("{before} [..] s")
            }
            _ => line.to_owned(),
        }
    };
    let lines = |bytes: &[u8]| -> String {
        String::from_utf8_lossy(bytes)
            .replace(&directory, "<project>")
            .lines()
            .map(|line| timed(line) + "\n")
            .collect()
    };
    format!(
        "exit: {}\n--- standard output\n{}--- standard error\n{}",
        out.status
            .code()
            .map_or_else(|| "none".to_owned(), |code| code.to_string()),
        lines(&out.stdout),
        lines(&out.stderr)
    )
}

fn the_storage_design_s_examples_validate_as_their_golden_copies_say() {
    // The storage design's §5.2, its storage parts as `atomos validate`
    // says them to a person: the exit, the decision of each pool's
    // redundancy, and every finding it is held to -- a lowering
    // acknowledged and one not. `ATOMOS_BLESS=1` writes the golden copies
    // under tests/golden/storage again, for their diff to be read. The
    // examples are the schema's documentation, not a machine this crate
    // keeps: some are refused on purpose.
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/storage");
    let goldens = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/storage");
    let mut examples: Vec<std::path::PathBuf> = std::fs::read_dir(&fixtures)
        .expect("the examples")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    examples.sort();
    assert_eq!(examples.len(), 8, "{examples:?}");
    for example in examples {
        let name = example
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".atomos.yaml"))
            .expect("an example's file")
            .to_owned();
        let temporary = directory(&format!("storage-{name}"));
        let at = temporary.path();
        one(
            at,
            "box",
            &std::fs::read_to_string(&example).expect("the example"),
        );
        let out = atomos()
            .args(["validate", "box.atomos.yaml"])
            .current_dir(at)
            .output()
            .expect("it runs");
        atomos_testkit::golden::held(goldens.join(format!("{name}.txt")), as_golden(at, &out));
    }
}

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&common::RESOLVERS, TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[
    Test {
        name: "a_stateless_network_bound_nowhere_is_refused_as_its_build_refuses_it_and_settings_bind_it",
        body: a_stateless_network_bound_nowhere_is_refused_as_its_build_refuses_it_and_settings_bind_it,
    },
    Test {
        name: "a_settings_file_named_alone_is_checked_alone_also_in_a_project_s_directory",
        body: a_settings_file_named_alone_is_checked_alone_also_in_a_project_s_directory,
    },
    Test {
        name: "each_machine_of_a_project_is_bound_by_the_settings_file_that_names_it",
        body: each_machine_of_a_project_is_bound_by_the_settings_file_that_names_it,
    },
    Test {
        name: "a_settings_file_of_no_machine_or_of_one_bound_already_is_refused_before_anything_is_built",
        body: a_settings_file_of_no_machine_or_of_one_bound_already_is_refused_before_anything_is_built,
    },
    Test {
        name: "what_a_build_refuses_of_a_configuration_and_its_settings_validate_refuses_in_its_words",
        body: what_a_build_refuses_of_a_configuration_and_its_settings_validate_refuses_in_its_words,
    },
    Test {
        name: "a_malformed_instance_root_is_refused_by_validate_and_the_shows_naming_its_file",
        body: a_malformed_instance_root_is_refused_by_validate_and_the_shows_naming_its_file,
    },
    Test {
        name: "the_worked_example_validates",
        body: the_worked_example_validates,
    },
    Test {
        name: "every_example_and_the_reference_validates",
        body: every_example_and_the_reference_validates,
    },
    Test {
        name: "the_studio_validates_each_machine_told_of_the_others",
        body: the_studio_validates_each_machine_told_of_the_others,
    },
    Test {
        name: "standard_error_holds_routes_steps_and_findings_and_no_resolver_s_silence",
        body: standard_error_holds_routes_steps_and_findings_and_no_resolver_s_silence,
    },
    Test {
        name: "the_reference_and_every_example_project_validate_with_each_machine_judged",
        body: the_reference_and_every_example_project_validate_with_each_machine_judged,
    },
    Test {
        name: "the_studio_s_workloads_are_said_once_with_their_lines",
        body: the_studio_s_workloads_are_said_once_with_their_lines,
    },
    Test {
        name: "a_finding_of_the_project_s_workloads_holds_validate_until_acknowledged",
        body: a_finding_of_the_project_s_workloads_holds_validate_until_acknowledged,
    },
    Test {
        name: "a_machine_its_tpm_opens_holds_validate_where_nothing_escrows_its_key",
        body: a_machine_its_tpm_opens_holds_validate_where_nothing_escrows_its_key,
    },
    Test {
        name: "the_office_s_acknowledgement_copied_into_another_project_answers_nothing_there",
        body: the_office_s_acknowledgement_copied_into_another_project_answers_nothing_there,
    },
    Test {
        name: "a_workload_s_image_is_pinned_by_its_digest",
        body: a_workload_s_image_is_pinned_by_its_digest,
    },
    Test {
        name: "a_site_s_backup_is_pulled_by_the_machine_whose_pool_holds_it",
        body: a_site_s_backup_is_pulled_by_the_machine_whose_pool_holds_it,
    },
    Test {
        name: "every_machine_built_with_settings_is_a_fixture_s",
        body: every_machine_built_with_settings_is_a_fixture_s,
    },
    Test {
        name: "every_acceptance_fixture_validates_as_its_tests_build_it",
        body: every_acceptance_fixture_validates_as_its_tests_build_it,
    },
    Test {
        name: "every_kind_of_refusal_is_shown_with_its_line_its_place_and_its_mend",
        body: every_kind_of_refusal_is_shown_with_its_line_its_place_and_its_mend,
    },
    Test {
        name: "a_missing_file_says_which_file",
        body: a_missing_file_says_which_file,
    },
    Test {
        name: "expectations_can_be_listed",
        body: expectations_can_be_listed,
    },
    Test {
        name: "validate_checks_the_inputs_too",
        body: validate_checks_the_inputs_too,
    },
    Test {
        name: "a_source_the_build_cannot_read_is_found_before_anything_says_valid",
        body: a_source_the_build_cannot_read_is_found_before_anything_says_valid,
    },
    Test {
        name: "a_value_a_variable_put_in_is_refused_at_its_place_in_the_file",
        body: a_value_a_variable_put_in_is_refused_at_its_place_in_the_file,
    },
    Test {
        name: "each_variable_is_said_with_where_its_value_came_from",
        body: each_variable_is_said_with_where_its_value_came_from,
    },
    Test {
        name: "a_locale_without_its_codeset_is_refused_at_its_line_with_what_was_expected",
        body: a_locale_without_its_codeset_is_refused_at_its_line_with_what_was_expected,
    },
    Test {
        name: "an_administration_interface_the_internet_reaches_holds_the_build_until_acknowledged",
        body: an_administration_interface_the_internet_reaches_holds_the_build_until_acknowledged,
    },
    Test {
        name: "the_plan_shows_the_beginning_of_each_key",
        body: the_plan_shows_the_beginning_of_each_key,
    },
    Test {
        name: "a_disturbance_left_out_of_a_build_that_tests_nothing_is_refused_and_one_unknown_too",
        body: a_disturbance_left_out_of_a_build_that_tests_nothing_is_refused_and_one_unknown_too,
    },
    Test {
        name: "a_version_asked_in_a_year_before_any_moment_is_refused_in_the_build_s_own_words",
        body: a_version_asked_in_a_year_before_any_moment_is_refused_in_the_build_s_own_words,
    },
    Test {
        name: "a_value_read_from_a_file_is_in_no_line_validate_says_of_its_variable",
        body: a_value_read_from_a_file_is_in_no_line_validate_says_of_its_variable,
    },
    Test {
        name: "a_memory_lock_limit_too_low_for_a_build_s_secrets_is_refused_before_its_first_step",
        body: a_memory_lock_limit_too_low_for_a_build_s_secrets_is_refused_before_its_first_step,
    },
    Test {
        name: "a_configuration_named_without_a_directory_runs_its_commands_where_it_is",
        body: a_configuration_named_without_a_directory_runs_its_commands_where_it_is,
    },
    Test {
        name: "the_secrets_are_counted_by_name_and_said_under_the_file_they_are_in",
        body: the_secrets_are_counted_by_name_and_said_under_the_file_they_are_in,
    },
    Test {
        name: "a_vault_a_hypervisor_opens_says_so_and_what_it_costs",
        body: a_vault_a_hypervisor_opens_says_so_and_what_it_costs,
    },
    Test {
        name: "a_configuration_with_no_project_beside_it_is_refused_with_what_makes_one",
        body: a_configuration_with_no_project_beside_it_is_refused_with_what_makes_one,
    },
    Test {
        name: "a_project_validates_machine_by_machine_or_one_by_its_name",
        body: a_project_validates_machine_by_machine_or_one_by_its_name,
    },
    Test {
        name: "one_machine_validated_reads_every_machine_and_each_says_its_own_fault",
        body: one_machine_validated_reads_every_machine_and_each_says_its_own_fault,
    },
    Test {
        name: "a_machine_s_file_is_read_as_its_project_reads_it",
        body: a_machine_s_file_is_read_as_its_project_reads_it,
    },
    Test {
        name: "a_zone_this_copy_of_tzdata_does_not_have_is_noticed_and_not_refused",
        body: a_zone_this_copy_of_tzdata_does_not_have_is_noticed_and_not_refused,
    },
    Test {
        name: "every_machine_of_a_project_held_by_its_findings_is_said_in_one_run",
        body: every_machine_of_a_project_held_by_its_findings_is_said_in_one_run,
    },
    Test {
        name: "a_machine_held_is_said_although_a_later_one_is_refused_otherwise",
        body: a_machine_held_is_said_although_a_later_one_is_refused_otherwise,
    },
    Test {
        name: "validate_refuses_an_acknowledgement_nothing_answers_as_build_does",
        body: validate_refuses_an_acknowledgement_nothing_answers_as_build_does,
    },
    Test {
        name: "the_project_s_acknowledgements_answer_its_own_lines_and_one_nothing_answers_is_said",
        body: the_project_s_acknowledgements_answer_its_own_lines_and_one_nothing_answers_is_said,
    },
    Test {
        name: "a_router_pair_is_refused_until_something_holds_its_addresses",
        body: a_router_pair_is_refused_until_something_holds_its_addresses,
    },
    Test {
        name: "a_finding_of_the_project_s_lines_is_said_once_however_many_machines_raise_it",
        body: a_finding_of_the_project_s_lines_is_said_once_however_many_machines_raise_it,
    },
    Test {
        name: "the_synthetic_project_validates_and_its_plan_grows_no_faster_than_it",
        body: the_synthetic_project_validates_and_its_plan_grows_no_faster_than_it,
    },
    Test {
        name: "the_storage_design_s_examples_validate_as_their_golden_copies_say",
        body: the_storage_design_s_examples_validate_as_their_golden_copies_say,
    },
];
