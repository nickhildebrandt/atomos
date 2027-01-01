// SPDX-License-Identifier: Apache-2.0

//! Every workload observed by its declaration (roadmap M5.167, decision
//! 0278): `metrics` and `dashboards` on a native service and a workload
//! of the cluster, what they refuse and raise, the observation plan
//! derived from them -- folder, data sources, vmauth's routes, the scrape,
//! the generated dashboard, the people's dashboards -- and the files
//! Grafana is given, held to their approved copies. Until the stack that
//! reads them is built (roadmap M5.168), `metrics` and `dashboards` are
//! refused as not built when a machine is assembled: the plan is derived
//! here from a machine's file as read, its lines checked as `atomos
//! validate` checks them.
//!
//! Each test names the requirement it verifies, its technique and its
//! oracle: decision 0278's sections, written here as expected values.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_config::error::Error;
use atomos_config::observation::sections::{Presence, Section};
use atomos_config::observation::{self, Observed, Said, Signal};
use atomos_config::project::ImageFile;
use atomos_config::schema::observation::Metrics;
use atomos_config::schema::services::Service;
use atomos_config::warnings::Warning;
use proptest::prelude::*;

use common::projects::on;
use common::refusals::{each_of, expect_secret_refused};

/// The project's domain, its networks, and how its machine is on them.
const BLOCKS: &str = "domain: home.example.org\nnetworks:\n  - name: home\n    internet: \
                      outbound\n    range: 192.168.1.0/24\n";

/// The names the generated services are drawn by: each begins with
/// [`NO_ACCOUNT_S`], which no account's name of a Debian image begins with,
/// so that none is refused as an account the machine has -- `wims`, drawn
/// by the plain `w[a-z0-9]{0,8}` this replaced, is a package's account.
const DRAWN_NAME: &str = "w--[a-z0-9]{1,8}";

/// The beginning of every drawn name ([`DRAWN_NAME`]): two hyphens, which
/// no account's name of base-passwd's or of Debian's packages' holds
/// ([`no_account_s_name_begins_as_a_drawn_service_s`]).
const NO_ACCOUNT_S: &str = "w--";

/// The machine on `home`.
const MACHINE: &str = "networks:\n  - network: home\n";

/// The machine's file with `services`, its vault opened by its passphrase
/// where a service's bearer token is kept there.
fn machine_file(services: &str) -> String {
    let vault = if services.contains("vault:") {
        "vault:\n  unlock: passphrase\n"
    } else {
        ""
    };
    format!("{MACHINE}{services}{vault}")
}

/// The smart home's service: Home Assistant's metrics behind a bearer
/// token, and two dashboards of the household's.
const HOME: &str = "services:\n  - name: home\n    command: [/usr/bin/home-assistant, --config, \
                    /srv/home]\n    speaks: [tcp/8123]\n    reachable_from: [home]\n    metrics:\n      port: 8124\n      path: /api/prometheus\n      \
                    bearer_token: vault:home-assistant-metrics\n    dashboards:\n      - \
                    dashboards/home/climate.json\n      - dashboards/home/energy.json\n";

/// The fixture's directory: the smart home's repository.
fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/observation/home")
}

/// The machine of `services`, its file as read: each of its lines checked
/// as `atomos validate` checks them, the machine assembled refused where a
/// service writes `metrics` or `dashboards` -- for nothing but that
/// observation, which is not built yet (`part-not-built`) -- and taken
/// where none does.
fn machine_checked(services: &str) -> ImageFile {
    let file = machine_file(services);
    let observed = ["metrics:", "dashboards:"]
        .iter()
        .any(|key| services.contains(&format!("\n    {key}")));
    match on(BLOCKS, &file) {
        Ok(_) => assert!(!observed, "taken with its observation:\n{services}"),
        Err(error) => {
            assert!(observed, "refused:\n{}", atomos_error::said(&error));
            assert!(
                each_of(&error)
                    .iter()
                    .all(|one| matches!(one, Error::Unbuilt(refused) if refused.row == "M5.168")),
                "refused for more than its observation:\n{}",
                atomos_error::said(&error)
            );
        }
    }
    atomos_config::project::image(common::projects::FILE, &file)
        .unwrap_or_else(|error| panic!("read:\n{}", atomos_error::said(&error)))
}

/// One service `one`, with `fields` after its command.
fn service_one(fields: &str) -> String {
    format!("services:\n  - name: one\n    command: [/usr/bin/one]\n{fields}")
}

/// The refusal of the service `one` with `fields`: the field and the
/// problem.
fn metrics_refusal(fields: &str) -> (String, String) {
    let error = on(BLOCKS, &machine_file(&service_one(fields))).expect_err(fields);
    let Some(Error::Invalid(invalid)) = each_of(&error).first().copied() else {
        panic!("{fields}: {}", atomos_error::said(&error));
    };
    (invalid.field.clone(), invalid.problem.clone())
}

/// What `file`'s services raise of their observation, by identifier.
fn raised_of_observation(file: &ImageFile) -> Vec<&'static str> {
    Observed::services("gw", "gw.atomos.yaml", &file.services)
        .iter()
        .flat_map(|one| observation::raised(one, "services"))
        .map(|finding| finding.id())
        .collect()
}

/// Verifies: REQ-APPOBS-4. Technique: partition, boundary. Oracle: specification.
/// Each field by its classes and boundaries. Decision 0278 section 1: a port of 1 to 65535, an absolute
/// path of an endpoint, a vault reference, a series limit other than none and the standard, and
/// each dashboard a JSON file of the repository, once.
#[test]
fn each_field_of_metrics_and_dashboards_is_refused_outside_its_domain() {
    let cases = [
        (
            "    metrics: { port: 0 }\n",
            "services.metrics.port",
            "no port",
        ),
        (
            "    metrics: { port: 9100, path: metrics }\n",
            "services.metrics.path",
            "not the path of an endpoint",
        ),
        (
            "    metrics: { port: 9100, path: /a/../b }\n",
            "services.metrics.path",
            "not the path of an endpoint",
        ),
        (
            "    metrics: { port: 9100, path: \"/metrics?x=1\" }\n",
            "services.metrics.path",
            "not the path of an endpoint",
        ),
        (
            "    metrics: { port: 9100, series_limit: 0 }\n",
            "services.metrics.series_limit",
            "a limit that keeps nothing",
        ),
        (
            "    metrics: { port: 9100, series_limit: 20000 }\n",
            "services.metrics.series_limit",
            "the standard written out",
        ),
        (
            "    dashboards: [/srv/climate.json]\n",
            "services.dashboards",
            "not the path of a dashboard file of the project's",
        ),
        (
            "    dashboards: [../climate.json]\n",
            "services.dashboards",
            "not the path of a dashboard file of the project's",
        ),
        (
            "    dashboards: [climate.yaml]\n",
            "services.dashboards",
            "not the path of a dashboard file of the project's",
        ),
        (
            "    dashboards: [.json]\n",
            "services.dashboards",
            "not the path of a dashboard file of the project's",
        ),
        (
            "    dashboards: [a.json, a.json]\n",
            "services.dashboards",
            "the same dashboard twice",
        ),
    ];
    for (fields, field, problem) in cases {
        assert_eq!(
            metrics_refusal(fields),
            (field.to_owned(), problem.to_owned()),
            "{fields}"
        );
    }
    // A token written out where its reference belongs: refused as the file
    // is read, at the value, and never said (`VaultRef`).
    let (path, at) = expect_secret_refused(
        on(
            BLOCKS,
            &machine_file(&service_one(
                "    metrics: { port: 9100, bearer_token: s3cret }\n",
            )),
        )
        // The value's refusal first, `metrics` not built after it (roadmap
        // M5.168).
        .map_err(|error| match error {
            atomos_config::error::Error::Refusals(mut each) if !each.is_empty() => each.remove(0),
            other => other,
        }),
        "s3cret",
    );
    assert_eq!(
        (path.as_str(), at.line, at.column),
        ("gw.atomos.yaml", 6, 42)
    );
    for fields in [
        "    metrics: { port: 1 }\n",
        "    metrics: { port: 65535, path: /a/b-c_d.e~f, series_limit: 1 }\n",
        "    metrics: { port: 9100, series_limit: 19999 }\n",
        "    metrics: { port: 9100, series_limit: 20001 }\n",
        "    dashboards: [a/b.json]\n",
    ] {
        machine_checked(&service_one(fields));
    }
    let config = machine_checked(&service_one("    metrics: { port: 9100 }\n"));
    let metrics = config.services[0]
        .metrics
        .as_ref()
        .map(|metrics| &metrics.value);
    assert_eq!(metrics.map(Metrics::path), Some("/metrics"));
    assert_eq!(metrics.map(Metrics::series_limit), Some(20_000));
}

/// Verifies: REQ-APPOBS-8. Technique: decision-table. Oracle: specification.
/// An independence pair per condition -- the bearer token written or not, the limit above or below
/// the standard, the port the one its login guards or another. Decision 0278 sections 1 and 5: each
/// held finding raised iff its condition holds, about the workload, at its line.
#[test]
fn each_held_finding_is_raised_iff_its_condition_holds() {
    let cases = [
        ("", vec![]),
        ("    metrics: { port: 9100 }\n", vec![]),
        ("    dashboards: [a.json]\n", vec![]),
        (
            "    metrics: { port: 9100, bearer_token: vault:one-metrics }\n",
            vec!["metrics-bearer-token"],
        ),
        (
            "    metrics: { port: 9100, series_limit: 20001 }\n",
            vec!["metrics-series-limit-raised"],
        ),
        ("    metrics: { port: 9100, series_limit: 19999 }\n", vec![]),
    ];
    for (fields, expected) in cases {
        let config = machine_checked(&service_one(fields));
        let mut found = raised_of_observation(&config);
        found.sort_unstable();
        assert_eq!(found, expected, "{fields}");
    }
    let config = machine_checked(&service_one(
        "    metrics: { port: 8123, bearer_token: vault:one-metrics }\n",
    ));
    let mut observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
    let token = observation::raised(&observed[0], "services");
    assert_eq!(token.len(), 1);
    assert_eq!(token[0].subject.as_deref(), Some("one"));
    assert_eq!(
        token[0].at.as_ref().map(|(field, _)| field.as_str()),
        Some("services.metrics.bearer_token")
    );
    // The login's guard is no block's yet (roadmap M5.95): the pair is
    // made by the value a block will give.
    observed[0].guarded = Some(8123);
    let guarded: Vec<&str> = observation::raised(&observed[0], "services")
        .iter()
        .map(Warning::id)
        .collect();
    assert_eq!(guarded, ["metrics-bypasses-login", "metrics-bearer-token"]);
    observed[0].guarded = Some(8124);
    let other: Vec<&str> = observation::raised(&observed[0], "services")
        .iter()
        .map(Warning::id)
        .collect();
    assert_eq!(other, ["metrics-bearer-token"]);
}

/// Verifies: REQ-APPOBS-1. Technique: partition. Oracle: specification.
/// Decision 0278 section 2: a native service of one name on two machines is one workload, observed
/// one way; observed two ways, it is refused at the second.
#[test]
fn a_service_on_two_machines_is_one_workload_observed_one_way() {
    let config = machine_checked(&service_one("    metrics: { port: 9100 }\n"));
    let other = machine_checked(&service_one("    metrics: { port: 9101 }\n"));
    let one = Observed::services("gw", "gw.atomos.yaml", &config.services);
    let two = Observed::services("nas", "nas.atomos.yaml", &config.services);
    let merged = observation::merged(one.iter().cloned().chain(two).collect())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(merged.len(), 1);
    let names: Vec<&str> = merged[0]
        .machines
        .iter()
        .map(|machine| machine.name)
        .collect();
    assert_eq!(names, ["gw", "nas"]);
    // One scrape of both machines: each target's series carry its own
    // machine and instance, so that the two never become one series.
    let scrape = observation::scrape(&merged[0]).unwrap_or_else(|| panic!("no scrape"));
    assert!(!scrape.served_labels_win);
    let given = |target: &observation::Target, name: &str| {
        target
            .labels()
            .iter()
            .find_map(|(label, value)| match value {
                observation::Label::Given(value) if *label == name => Some(value.clone()),
                _ => None,
            })
    };
    let instances: Vec<Option<String>> = scrape
        .targets
        .iter()
        .map(|target| given(target, "instance"))
        .collect();
    assert_eq!(
        instances,
        [Some("gw:9100".to_owned()), Some("nas:9100".to_owned())]
    );
    let machines: Vec<Option<String>> = scrape
        .targets
        .iter()
        .map(|target| given(target, "machine"))
        .collect();
    assert_eq!(machines, [Some("gw".to_owned()), Some("nas".to_owned())]);
    // No site where none is known; a machine at a site of the project's
    // has its series carry the site.
    assert_eq!(given(&scrape.targets[0], "site"), None);
    let at = observation::Machine {
        name: "gw",
        site: Some("home"),
    };
    let sited = Observed::services(at, "gw.atomos.yaml", &config.services);
    let scrape = observation::scrape(&sited[0]).unwrap_or_else(|| panic!("no scrape"));
    assert_eq!(given(&scrape.targets[0], "site"), Some("home".to_owned()));
    let apart = Observed::services("nas", "nas.atomos.yaml", &other.services);
    let said = observation::merged(one.into_iter().chain(apart).collect())
        .err()
        .map_or_else(String::new, |error| atomos_error::said(&error));
    assert!(said.contains("observed apart"), "{said}");
    // The whole declaration is compared: its token and its dashboards too.
    let full = "    metrics: { port: 9100, bearer_token: vault:one-metrics }\n    dashboards: [dashboards/one.json]\n";
    let first = machine_checked(&service_one(full));
    let second = machine_checked(&service_one(&full.replace("one.json", "two.json")));
    let alike = Observed::services("gw", "gw.atomos.yaml", &first.services)
        .into_iter()
        .chain(Observed::services(
            "nas",
            "nas.atomos.yaml",
            &first.services,
        ));
    assert!(observation::merged(alike.collect()).is_ok());
    let unlike = Observed::services("gw", "gw.atomos.yaml", &first.services)
        .into_iter()
        .chain(Observed::services(
            "nas",
            "nas.atomos.yaml",
            &second.services,
        ));
    assert!(observation::merged(unlike.collect()).is_err());
}

/// The smart home's plan, its people's dashboards read from the fixture.
fn smart_home() -> (observation::Plan, Vec<observation::dashboards::Read>) {
    let config = machine_checked(HOME);
    let observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
    let plan = observation::plan(&observed[0], "home.example.org");
    let read = observation::dashboards::read(
        &observed[0],
        "services",
        &fixture(),
        Some("home.example.org"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (plan, read)
}

/// `written` held to its approved copy under `tests/golden/observation/`,
/// file by file (`atomos_testkit::golden::held`): a difference is a
/// failure, unless `ATOMOS_BLESS=1` says the new is the right one, for its
/// diff to be read. The copies there are then the files written and no
/// other: a file no longer written is a failure that names it.
fn approved(case: &str, files: &[(String, Vec<u8>)]) {
    // Each copy by its path and `.golden`: a copy of a file Grafana reads as
    // YAML is no YAML of the repository's, which its differential reads.
    fn kept_as(path: &str) -> String {
        format!("{path}.golden")
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/observation")
        .join(case);
    for (path, bytes) in files {
        atomos_testkit::golden::held(root.join(kept_as(path)), bytes);
    }
    let mut kept = BTreeSet::new();
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("{}: {}", root.display(), atomos_error::said(&error)))
            .flatten()
        {
            if entry.path().is_dir() {
                directories.push(entry.path());
            } else if let Ok(relative) = entry.path().strip_prefix(&root) {
                kept.insert(relative.display().to_string());
            }
        }
    }
    let written: BTreeSet<String> = files.iter().map(|(path, _)| kept_as(path)).collect();
    assert_eq!(
        kept, written,
        "the files of {case}: a copy no longer written is taken out of the tree"
    );
}

/// Verifies: REQ-APPOBS-1, REQ-APPOBS-5, REQ-APPOBS-11. Technique: scenario. Oracle: approved.
/// The smart home's data sources, provider, generated dashboard, the two people's dashboards
/// rewritten, and what `validate` prints of them; the reference that reads them is Grafana itself,
/// in roadmap M5.168's acceptance, which loads every file without an error in its log.
#[test]
fn the_smart_home_s_files_are_its_approved_copies() {
    let (plan, read) = smart_home();
    let mut files = observation::files(std::slice::from_ref(&plan));
    files.extend(observation::people_files(&plan, &read));
    let said = observation::said(&plan)
        .iter()
        .fold(String::new(), line_by_line);
    files.push(("validate.txt".to_owned(), said.into_bytes()));
    approved("home", &files);
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].checked.title(), "Climate");
    assert_eq!(read[1].checked.title(), "Energy");
    assert_eq!(plan.row.link, format!("/d/{}", plan.dashboard.uid));
    assert_eq!(plan.row.verdict.source.uid, plan.sources[0].uid);
}

/// Verifies: REQ-APPOBS-1, REQ-APPOBS-5. Technique: scenario. Oracle: approved.
/// The examples' projects. The studio's native service and its workload of the cluster, observed
/// alike.
#[test]
fn the_studio_s_files_are_its_approved_copies() {
    let plans = studio_plans(|source| source);
    let names: Vec<&str> = plans.iter().map(|plan| plan.name.as_str()).collect();
    assert_eq!(names, ["intranet", "wiki"]);
    let mut written = observation::files(&plans);
    let said = plans
        .iter()
        .flat_map(observation::said)
        .fold(String::new(), |text, line| line_by_line(text, &line));
    written.push(("validate.txt".to_owned(), said.into_bytes()));
    approved("studio", &written);
}

/// Verifies: REQ-APPOBS-5, REQ-APPOBS-6. Technique: partition. Oracle: specification.
/// What a dashboard's file can be on the disk. Decision 0278 section 7: a file the check refuses is
/// refused at its YAML line and its JSON path, a file that is not there or larger than a dashboard
/// may take at its line, and two files of one title in one folder at the second.
#[test]
fn a_dashboard_file_is_refused_at_its_line_and_its_json_path() {
    let directory =
        tempfile::TempDir::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let write = |name: &str, text: &str| {
        std::fs::write(directory.path().join(name), text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    write(
        "canvas.json",
        r#"{"title": "Board", "panels": [{"type": "canvas"}]}"#,
    );
    write("first.json", r#"{"title": "Same", "panels": []}"#);
    write("second.json", r#"{"title": "Same", "panels": []}"#);
    write("generated.json", r#"{"title": "one", "panels": []}"#);
    // A link out of the directory, to a dashboard the check would accept.
    let outside =
        tempfile::TempDir::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let elsewhere = outside.path().join("elsewhere.json");
    std::fs::write(&elsewhere, r#"{"title": "Elsewhere", "panels": []}"#)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::os::unix::fs::symlink(&elsewhere, directory.path().join("link.json"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A directory of the name, which is no file to read.
    std::fs::create_dir(directory.path().join("folder.json"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // One byte more than a dashboard may take, refused as it is read.
    let largest = u64::try_from(atomos_grafana::checked::LARGEST).unwrap_or(u64::MAX);
    std::fs::File::create(directory.path().join("large.json"))
        .and_then(|file| file.set_len(largest + 1))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let cases = [
        (
            "canvas.json",
            "canvas.json, at $['panels'][0]['type']: a panel of type \"canvas\"",
        ),
        ("missing.json", "missing.json"),
        (
            "link.json",
            "outside the directory of the file that names it",
        ),
        ("folder.json", "it is no regular file"),
        (
            "large.json",
            "large.json: the source holds more than the 4194304 bytes it is read to",
        ),
        (
            "first.json, second.json",
            "second.json: \"Same\", the title of first.json too",
        ),
        (
            "generated.json",
            "generated.json: \"one\", the title of the workload's generated dashboard too",
        ),
    ];
    for (dashboards, found) in cases {
        let config = machine_checked(&service_one(&format!("    dashboards: [{dashboards}]\n")));
        let observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
        let error = observation::dashboards::read(&observed[0], "services", directory.path(), None)
            .err()
            .unwrap_or_else(|| panic!("{dashboards} refused"));
        let atomos_config::error::Error::Invalid(invalid) = &error else {
            panic!("{}", atomos_error::said(&error));
        };
        assert_eq!(invalid.field, "services.dashboards", "{dashboards}");
        // The machine's two lines, then `services:`, the name, the command,
        // and `dashboards` on the sixth.
        assert_eq!(invalid.location.line, 6, "{dashboards}");
        assert!(
            invalid.found.contains(found),
            "{dashboards}: {}",
            invalid.found
        );
    }
}

/// What a native service writes: its `metrics` -- the port, whether the
/// path is written, whether a bearer token is -- and how many dashboards.
fn any_service() -> impl Strategy<Value = (Option<(u16, bool, bool)>, usize)> {
    (
        prop::option::of((1..=65535_u16, any::<bool>(), any::<bool>())),
        0..3_usize,
    )
}

/// `text` with `line` and its end appended, as `validate` prints it.
fn line_by_line(mut text: String, line: &Said) -> String {
    text.push_str(&line.to_string());
    text.push('\n');
    text
}

/// A service drawn: its name, its metrics (port, path written, token
/// written) if any, and how many dashboards it names.
type Drawn = (String, Option<(u16, bool, bool)>, usize);

/// The machine of `services`, as its file writes them.
fn machine_of(services: &[Drawn]) -> String {
    let mut source = vec!["services:".to_owned()];
    for (name, metrics, dashboards) in services {
        source.push(format!("  - name: {name}"));
        source.push(format!("    command: [/usr/bin/{name}]"));
        if let Some((port, path, token)) = metrics {
            source.push("    metrics:".to_owned());
            source.push(format!("      port: {port}"));
            if *path {
                source.push("      path: /api/metrics".to_owned());
            }
            if *token {
                source.push(format!("      bearer_token: vault:{name}-metrics"));
            }
        }
        if *dashboards > 0 {
            source.push("    dashboards:".to_owned());
            source.extend(
                (0..*dashboards).map(|index| format!("      - dashboards/{name}/{index}.json")),
            );
        }
    }
    let mut text = source.join("\n");
    text.push('\n');
    text
}

/// One plan held to decision 0278 sections 2, 4 and 5, its uids gathered
/// into `uids`, each of which must be new there.
fn holds(
    plan: &observation::Plan,
    one: &Observed<'_>,
    uids: &mut BTreeSet<String>,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(&plan.folder.0, &format!("Workloads / {}", one.name));
    prop_assert_eq!(plan.sources.len(), 2);
    let own: BTreeSet<&str> = plan
        .sources
        .iter()
        .map(|source| source.uid.text())
        .collect();
    let every = plan
        .sources
        .iter()
        .map(|source| &source.uid)
        .chain([&plan.folder.1, &plan.dashboard.uid])
        .chain(plan.people.iter().map(|(_, uid)| uid));
    for uid in every {
        let text = uid.text();
        prop_assert!(text.len() <= atomos_grafana::uid::LONGEST);
        prop_assert!(
            text.chars()
                .all(|character| character.is_ascii_alphanumeric() || "_-".contains(character))
        );
        prop_assert!(uids.insert(text.to_owned()), "{} twice", text);
    }
    for (_, panel) in plan.dashboard.panels() {
        let companion = panel.companion.iter().map(|companion| &companion.query);
        for query in panel.queries.iter().chain(companion) {
            prop_assert!(
                own.contains(query.source.uid.text()),
                "{}",
                query.expression
            );
        }
    }
    if let Some(scrape) = &plan.scrape {
        // decision 0278 section 5: attribution is the collector's.
        prop_assert!(!scrape.served_labels_win);
        let mut seen = BTreeSet::new();
        for target in &scrape.targets {
            let names: BTreeSet<&str> = target.labels().iter().map(|(name, _)| *name).collect();
            for name in ["workload", "job", "machine", "instance"] {
                prop_assert!(names.contains(name), "{} unset", name);
            }
            prop_assert!(
                target
                    .labels()
                    .contains(&("workload", observation::Label::Given(one.name.to_owned())))
            );
            prop_assert!(
                seen.insert(format!("{:?}", target.labels())),
                "two targets alike"
            );
        }
    }
    for route in &plan.routes {
        let names: Vec<&str> = route.arguments.iter().map(|(name, _)| *name).collect();
        let (expected, endpoints): (&[&str], &[&str]) = match route.signal {
            Signal::Metrics => (
                &["extra_label", "extra_filters", "extra_filters[]"],
                observation::METRICS_ENDPOINTS,
            ),
            Signal::Logs => (
                &[
                    "extra_filters",
                    "extra_filters[]",
                    "extra_stream_filters",
                    "extra_stream_filters[]",
                ],
                observation::LOGS_ENDPOINTS,
            ),
            Signal::Traces => (&[], &[]),
        };
        prop_assert_eq!(names.as_slice(), expected);
        prop_assert_eq!(route.src_paths.len(), endpoints.len());
        prop_assert!(!endpoints.is_empty(), "no workload exports traces");
        for (path, endpoint) in route.src_paths.iter().zip(endpoints) {
            prop_assert_eq!(path, &format!("{}{endpoint}", route.prefix));
        }
    }
    sections_hold(plan, one)
}

/// `plan`'s dashboard holds a row for each section whose producer exists,
/// and keeps the place of the exposed metrics iff `one` writes `metrics`.
fn sections_hold(plan: &observation::Plan, one: &Observed<'_>) -> Result<(), TestCaseError> {
    let rows: Vec<&str> = plan
        .dashboard
        .rows
        .iter()
        .map(|row| row.title.as_str())
        .collect();
    let present: Vec<&str> = plan
        .sections
        .iter()
        .filter(|(_, presence)| *presence == Presence::Present)
        .map(|(section, _)| section.title())
        .collect();
    prop_assert_eq!(rows, present);
    let exposed = plan
        .sections
        .iter()
        .find(|(section, _)| *section == Section::Exposed)
        .map(|(_, presence)| *presence);
    prop_assert_eq!(
        matches!(exposed, Some(Presence::Reserved(_))),
        one.metrics.is_some()
    );
    prop_assert_eq!(plan.scrape.is_some(), one.metrics.is_some());
    Ok(())
}

/// The plans of the native services of `config`, the machine `gw`.
fn plans_of(services: &[Service]) -> Vec<observation::Plan> {
    Observed::services("gw", "gw.atomos.yaml", services)
        .iter()
        .map(|one| observation::plan(one, "home.example.org"))
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-APPOBS-1, REQ-APPOBS-2. Technique: property. Oracle: specification.
    /// Generated declarations. Decision 0278 sections 2, 4 and 5: one folder and a data source per
    /// signal per workload, every uid unique across the project and within Grafana's 40 characters;
    /// every query of every generated dashboard names the workload's own sources alone; every route
    /// sets both spellings of its filter and admits listed endpoints alone; a section appears iff
    /// its producer exists; the same declaration gives the same bytes.
    #[test]
    fn every_plan_names_its_own_sources_alone_and_its_uids_once(
        services in prop::collection::btree_map(DRAWN_NAME, any_service(), 1..5)
    ) {
        let services: Vec<_> = services
            .into_iter()
            .map(|(name, (metrics, dashboards))| (name, metrics, dashboards))
            .collect();
        let config = machine_checked(&machine_of(&services));
        let observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
        let plans = plans_of(&config.services);
        let mut uids = BTreeSet::new();
        for (plan, one) in plans.iter().zip(&observed) {
            holds(plan, one, &mut uids)?;
        }
        let again = plans_of(&machine_checked(&machine_of(&services)).services);
        prop_assert_eq!(observation::files(&plans), observation::files(&again));
    }
}

/// Verifies: REQ-APPOBS-1. Technique: exhaustive. Oracle: specification.
/// The accounts' lists the configuration knows -- base-passwd's and those
/// Debian's packages create -- hold no name that begins as a drawn
/// service's ([`NO_ACCOUNT_S`]), so that a list written again cannot bring
/// a drawn name's refusal back without this test saying so.
#[test]
fn no_account_s_name_begins_as_a_drawn_service_s() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
    for (list, separator) in [
        ("package-accounts.tab", '\t'),
        ("base-passwd/passwd.master", ':'),
        ("base-passwd/group.master", ':'),
    ] {
        let text = std::fs::read_to_string(data.join(list)).expect("the list");
        let names: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .filter_map(|line| line.split(separator).next())
            .collect();
        assert!(!names.is_empty(), "{list} names accounts");
        let begun: Vec<&&str> = names
            .iter()
            .filter(|name| name.starts_with(NO_ACCOUNT_S))
            .collect();
        assert_eq!(begun, Vec::<&&str>::new(), "{list}");
    }
}

/// Verifies: REQ-APPOBS-1. Technique: partition. Oracle: specification.
/// The URL arguments vmauth is given. RFC 3986's percent-encoding of everything but the unreserved
/// characters, so that the filter is one argument whatever it holds.
#[test]
fn a_route_s_arguments_are_percent_encoded() {
    let config = machine_checked(&service_one(""));
    let observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
    let routes = observation::routes(&observed[0]);
    assert_eq!(
        routes[0].query(),
        "extra_label=workload%3Done&extra_filters=%7Bworkload%3D%22one%22%7D&extra_filters%5B%5D=%7Bworkload%3D%22one%22%7D"
    );
    assert_eq!(routes[0].prefix, "/workloads/one/metrics/");
    assert_eq!(routes[1].prefix, "/workloads/one/logs/");
    assert!(observation::route(&observed[0], Signal::Traces).is_none());
    assert_eq!(Signal::Traces.word(), "traces");
    assert_eq!(Signal::Traces.plugin().word(), "jaeger");
    let project = atomos_config::project::read(
        atomos_config::project::FILE,
        &common::projects::project_of(""),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let without = observation::of_project(&project, atomos_config::project::FILE, &[]);
    assert!(matches!(without, Ok(None)));
}

/// The studio's wiki, which the example lost when workloads were refused
/// as not built (roadmap M5.35): its pages in a database cluster with an
/// instance on each server, its attachments in a bucket, and the wiki
/// itself from its maker's image, two copies at the fewest and up to six.
/// The commit that builds workloads puts it back into the example.
const WIKI: &str = "database_clusters:\n  - name: wiki-db\n    machines: [files, intranet]\n    \
                    memory: 1GiB\n    databases:\n      - name: wiki\nbuckets:\n  - name: \
                    wiki-attachments\nworkloads:\n  - name: wiki\n    image: \
                    registry.example.org/wiki@sha256:\
                    3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b\n    \
                    minimum_replicas: 2\n    maximum_replicas: 6\n    memory: 512MiB\n    \
                    database: wiki\n    migrations: { command: [/app/bin/migrate] }\n    \
                    buckets: [wiki-attachments]\n";

/// The plans of the studio example's project and its wiki ([`WIKI`]), its
/// file read through `edit`.
fn studio_plans(edit: impl Fn(String) -> String) -> Vec<observation::Plan> {
    use atomos_config::project;
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/studio");
    let shown = format!("studio/{}", project::FILE);
    let example = std::fs::read_to_string(directory.join(project::FILE)).unwrap_or_default();
    let source = edit(format!("{example}{WIKI}"));
    let read = common::variables::project(&directory, &shown, &source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let machines: Vec<(&project::Entry, String, project::ImageFile)> = read
        .project
        .machines
        .iter()
        .map(|entry| {
            let at = format!("studio/{}", entry.file());
            let source = std::fs::read_to_string(directory.join(entry.file())).unwrap_or_default();
            let machine = common::variables::machine(&directory, &at, &source, &read)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (entry, at, machine)
        })
        .collect();
    let files: Vec<(&project::Entry, &str, &project::ImageFile)> = machines
        .iter()
        .map(|(entry, at, machine)| (*entry, at.as_str(), machine))
        .collect();
    observation::of_project(&read.project, &shown, &files)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .unwrap_or_default()
}

/// Verifies: REQ-APPOBS-1, REQ-APPOBS-3. Technique: partition. Oracle: specification.
/// A workload of the cluster that says its metrics' port alone. Decision 0278 sections 3 and 4:
/// its pods are scraped at that port, at the assumed `/metrics`, and `validate` says both.
#[test]
fn a_workload_s_pods_are_scraped_at_the_assumed_path() {
    let plans = studio_plans(|source| {
        source.replace(
            "  - name: wiki\n    image:",
            "  - name: wiki\n    metrics: { port: 9100 }\n    image:",
        )
    });
    let wiki = plans
        .iter()
        .find(|plan| plan.name == "wiki")
        .unwrap_or_else(|| panic!("no plan of wiki"));
    let scrape: Vec<String> = observation::said(wiki)
        .iter()
        .filter(|line| line.aspect == "scrape")
        .map(ToString::to_string)
        .collect();
    assert_eq!(scrape.len(), 1, "{scrape:?}");
    assert!(
        scrape[0].contains("the pods of wiki, port 9100 at /metrics (assumed)"),
        "{}",
        scrape[0]
    );
}

/// Verifies: REQ-APPOBS-3. Technique: partition. Oracle: specification.
/// A section whose producer is not built, given as present all the same. Decision 0278 section 5:
/// its row is kept in the page's order, with no panel until the producer's row fills it.
#[test]
fn a_section_without_its_producer_has_an_empty_row() {
    let config = machine_checked(&service_one(""));
    let observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
    let dashboard = observation::sections::dashboard(
        &observed[0],
        &[
            (Section::Traffic, Presence::Present),
            (Section::Backups, Presence::Absent("not built")),
        ],
    );
    assert_eq!(dashboard.rows.len(), 1);
    assert_eq!(dashboard.rows[0].title, Section::Traffic.title());
    assert_eq!(dashboard.rows[0].panels, []);
}

/// Verifies: REQ-APPOBS-2. Technique: partition -- a workload whose load
/// decides its copies, one of a fixed count. Oracle: decision 0431 ("the
/// monitoring shows each change and says when the bound is reached") and
/// decision 0278 section 4 as it amends it: both, whose autoscaler holds
/// their copies, have a row of them -- how many run and are asked for
/// between the fewest and the most, whether its load asks for more than
/// its most, and how many the scheduler cannot place -- every query of its
/// own series.
#[test]
fn a_workload_whose_load_decides_its_copies_shows_them_and_its_bounds() {
    let plans = studio_plans(|source| source);
    let wiki = plans
        .iter()
        .find(|plan| plan.name == "wiki")
        .unwrap_or_else(|| panic!("no plan of wiki"));
    let row = wiki
        .dashboard
        .rows
        .iter()
        .find(|row| row.title == Section::Copies.title())
        .unwrap_or_else(|| panic!("no row of copies: {:?}", wiki.dashboard.rows));
    let titles: Vec<&str> = row
        .panels
        .iter()
        .map(|panel| panel.title.as_str())
        .collect();
    assert_eq!(titles, ["Copies", "At its most", "Copies without room"]);
    let legends: Vec<Option<&str>> = row.panels[0]
        .queries
        .iter()
        .map(|query| query.legend.as_deref())
        .collect();
    assert_eq!(
        legends,
        [
            Some("running"),
            Some("asked for"),
            Some("fewest"),
            Some("most")
        ]
    );
    for (panel, series) in row.panels.iter().zip([
        "kube_horizontalpodautoscaler_status_current_replicas",
        "kube_horizontalpodautoscaler_status_target_metric",
        "kube_pod_status_unschedulable",
    ]) {
        assert!(
            panel.queries[0].expression.contains(series),
            "{}: {}",
            panel.title,
            panel.queries[0].expression
        );
        for query in &panel.queries {
            assert!(
                query.expression.contains("workload=\"wiki\""),
                "{}",
                query.expression
            );
        }
        let companion = panel.companion.as_ref().expect("a companion");
        assert_eq!(companion.producer, "kube-state-metrics");
    }
    // At its most: all its most copies running, and a use measured above
    // the target its autoscaler keeps it at by more than Kubernetes'
    // tolerance of a tenth -- each measure against its own target, so an
    // idle fixed count, clamped up to its fewest, which is its most, says
    // 0, and a use within the tolerance, which adds no copy, says 0 too.
    let at_most = &row.panels[1].queries[0].expression;
    for part in [
        "max(kube_horizontalpodautoscaler_status_current_replicas{workload=\"wiki\"}) >= bool \
         max(kube_horizontalpodautoscaler_spec_max_replicas{workload=\"wiki\"})",
        "kube_horizontalpodautoscaler_status_target_metric{workload=\"wiki\"}) > bool on \
         (metric_name, metric_target_type)",
        "(max by (metric_name, metric_target_type) \
         (kube_horizontalpodautoscaler_spec_target_metric{workload=\"wiki\"}) * 110 / 100)",
    ] {
        assert!(at_most.contains(part), "{part}\n{at_most}");
    }
    // Fixed, its autoscaler holds the count all the same: the row, whose
    // copies without room say the machines' bound below the project's.
    let fixed = studio_plans(|source| source.replace("maximum_replicas: 6", "maximum_replicas: 2"));
    let wiki = fixed
        .iter()
        .find(|plan| plan.name == "wiki")
        .unwrap_or_else(|| panic!("no plan of wiki"));
    let copies = wiki
        .sections
        .iter()
        .find(|(section, _)| *section == Section::Copies)
        .map(|(_, presence)| *presence);
    assert_eq!(copies, Some(Presence::Present));
    let row = wiki
        .dashboard
        .rows
        .iter()
        .find(|row| row.title == Section::Copies.title())
        .unwrap_or_else(|| panic!("no row of copies: {:?}", wiki.dashboard.rows));
    assert_eq!(row.panels.len(), 3);
}

/// Verifies: REQ-APPOBS-2. Technique: partition -- a workload that mounts
/// a volume, a native service. Oracle: decision 0431 and decision 0278
/// section 4 as it amends it: neither has an autoscaler, so neither has a
/// row of copies, each saying why.
#[test]
fn a_workload_that_runs_once_or_on_each_machine_has_no_row_of_copies_and_says_why() {
    // One that mounts a volume runs once, where the volume is.
    let project = atomos_config::project::read(
        atomos_config::project::FILE,
        &common::projects::project_of(
            "domain: home.example.org\nvolumes:\n  - name: index\nworkloads:\n  - name: \
             search\n    image: registry.example.org/search@sha256:\
             9e0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeef\n    memory: \
             1GiB\n    mounts:\n      - volume: index\n        path: /srv/index\n",
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let observed = Observed::workloads(atomos_config::project::FILE, &project.workloads);
    assert_eq!(
        Section::Copies.presence(&observed[0]),
        Presence::Absent("the workload mounts a volume, and runs once, where the volume is")
    );
    // A native service runs once on each machine.
    let config = machine_checked(&service_one(""));
    let observed = Observed::services("gw", "gw.atomos.yaml", &config.services);
    assert_eq!(
        Section::Copies.presence(&observed[0]),
        Presence::Absent("a native service runs once on each of its machines")
    );
}
