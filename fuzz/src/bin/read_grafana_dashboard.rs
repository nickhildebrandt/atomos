// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-APPOBS-6. Technique: fuzz. Oracle: invariant.
//!
//! A person's dashboard file as atomos-grafana reads it (§7: every parser
//! boundary; decision 0278 section 7; roadmap M5.167): any bytes, read as
//! Grafana's classic model or schema v2 against a workload's own data
//! sources and the project's domain. The reader is total -- it accepts or
//! refuses, and a refusal names a place in the file; what it accepts is
//! rewritten into a file that reads again, under atomos's uid and with the
//! same title, and names only sources it was admitted to name.
//!
//! Checksums: none.

use atomos_grafana::checked::{Admission, Model, read};
use atomos_grafana::provisioning::{DataSource, Plugin};
use atomos_grafana::uid::{Kind, Uid};

/// One run.
fn exercise(data: &[u8]) {
    let sources: Vec<DataSource> = [
        ("metrics", Plugin::Prometheus),
        ("logs", Plugin::VictoriaLogs),
    ]
    .into_iter()
    .map(|(signal, plugin)| DataSource {
        name: format!("home {signal}"),
        plugin,
        uid: Uid::derived(Kind::DataSource, &["home", signal]),
        url: format!("https://telemetry.example.org/workloads/home/{signal}/"),
    })
    .collect();
    let admission = Admission {
        sources: &sources,
        domain: Some("example.org"),
    };
    let Ok(checked) = read(data, &admission) else {
        return;
    };
    let uid = Uid::derived(Kind::Dashboard, &["home", "fuzzed.json"]);
    let folder = Uid::derived(Kind::Folder, &["home"]);
    let rewritten = checked.rewritten(&uid, &folder);
    let again = read(&rewritten, &admission)
        .unwrap_or_else(|error| panic!("a rewritten file reads again: {error}"));
    assert_eq!(again.title(), checked.title());
    assert_eq!(again.model(), checked.model());
    let value: atomos_json::Value =
        atomos_json::from_slice(&rewritten).unwrap_or_else(|error| panic!("{error}"));
    let named = match checked.model() {
        Model::Classic => &value["uid"],
        Model::V2 => &value["metadata"]["name"],
    };
    assert_eq!(named.as_str(), Some(uid.text()));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
