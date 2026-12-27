// SPDX-License-Identifier: Apache-2.0

//! Grafana's file provisioning, as atomos writes it (decision 0278 section
//! 2): the one file of data sources and the one file of dashboard
//! providers.
//!
//! Grafana reads both as YAML from its `provisioning/datasources` and
//! `provisioning/dashboards` directories, by the extensions `.yaml` and
//! `.yml`. atomos writes them as JSON, which is YAML too, by one writer,
//! `atomos-json`, so that the same plan gives the same bytes.
//!
//! - **Data sources** are written with `prune: true`: one whose entry
//!   goes is deleted. Each forwards the person's own token from Identity
//!   (`oauthPassThru`), which vmauth verifies (decision 0278 section 5,
//!   rule 3), is reached by Grafana's server (`access: proxy`), never by
//!   the browser, and cannot be edited in Grafana.
//! - **Dashboard providers** are written with `allowUiUpdates: false` and
//!   `disableDeletion: false`: a provisioned dashboard cannot be deleted in
//!   Grafana's interface either way, and only `false` lets Grafana delete
//!   it when its file goes; with `true` Grafana keeps it as an ordinary,
//!   editable dashboard, the Grafana-held state decision 0278 rules out.

use serde::Serialize;

use crate::uid::Uid;

/// The version of the provisioning files' format Grafana reads.
const API_VERSION: u8 = 1;

/// The kind of a data source: the plugin Grafana reads it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Plugin {
    /// Grafana's built-in Prometheus data source, which passes `MetricsQL`
    /// through to `VictoriaMetrics`.
    Prometheus,
    /// The `VictoriaLogs` data source plugin, vendored and pinned with
    /// Grafana (grafana-dashboards §4.3).
    VictoriaLogs,
    /// Grafana's built-in Jaeger data source, which reads
    /// `VictoriaTraces` (roadmap M5.107).
    Jaeger,
}

impl Plugin {
    /// Every plugin, in the order of a workload's signals.
    pub const ALL: [Self; 3] = [Self::Prometheus, Self::VictoriaLogs, Self::Jaeger];

    /// Its plugin's id, as a data source's `type` and a dashboard's
    /// `__inputs` name it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Prometheus => "prometheus",
            Self::VictoriaLogs => "victoriametrics-logs-datasource",
            Self::Jaeger => "jaeger",
        }
    }

    /// The plugin of `id`, where it is one of these.
    #[must_use]
    pub fn of(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|plugin| plugin.word() == id)
    }
}

/// One data source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSource {
    /// Its name, as people see it: `<workload> metrics`.
    pub name: String,
    /// The plugin it is read with.
    pub plugin: Plugin,
    /// Its uid (decision 0278 section 2).
    pub uid: Uid,
    /// Where Grafana's server reaches it.
    pub url: String,
}

/// The one file of data sources.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataSources {
    /// Every data source, in the order written.
    pub sources: Vec<DataSource>,
}

/// One dashboard provider: one folder, read from one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    /// Its name, unique among the providers: the folder's uid's text.
    pub name: String,
    /// The folder's title: `Workloads / <name>`.
    pub folder: String,
    /// The folder's uid.
    pub folder_uid: Uid,
    /// The directory its dashboards' files are read from.
    pub path: String,
}

/// The one file of dashboard providers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Providers {
    /// Every provider, in the order written.
    pub providers: Vec<Provider>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SourceFile<'a> {
    api_version: u8,
    prune: bool,
    datasources: Vec<SourceEntry<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SourceEntry<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    plugin: &'static str,
    uid: &'a Uid,
    access: &'static str,
    url: &'a str,
    is_default: bool,
    editable: bool,
    json_data: SourceSettings,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SourceSettings {
    oauth_pass_thru: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderFile<'a> {
    api_version: u8,
    providers: Vec<ProviderEntry<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderEntry<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    folder: &'a str,
    folder_uid: &'a Uid,
    allow_ui_updates: bool,
    disable_deletion: bool,
    options: ProviderOptions<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderOptions<'a> {
    path: &'a str,
    folders_from_files_structure: bool,
}

/// `value` as the file's bytes: JSON, two spaces deep, and a line's end
/// at its end.
fn bytes(value: &impl Serialize) -> Vec<u8> {
    // A value of these types holds strings, numbers and booleans alone,
    // which atomos-json writes without fail.
    let mut written = atomos_json::to_vec_pretty(value).unwrap_or_default();
    written.push(b'\n');
    written
}

impl DataSources {
    /// The file's bytes: `prune: true`, and each source proxied by
    /// Grafana's server, never the default one, never editable, and
    /// forwarding the person's token.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        bytes(&SourceFile {
            api_version: API_VERSION,
            prune: true,
            datasources: self
                .sources
                .iter()
                .map(|source| SourceEntry {
                    name: &source.name,
                    plugin: source.plugin.word(),
                    uid: &source.uid,
                    access: "proxy",
                    url: &source.url,
                    is_default: false,
                    editable: false,
                    json_data: SourceSettings {
                        oauth_pass_thru: true,
                    },
                })
                .collect(),
        })
    }
}

impl Providers {
    /// The file's bytes: each provider read-only (`allowUiUpdates:
    /// false`), its dashboards deleted with their files
    /// (`disableDeletion: false`), into its one folder.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        bytes(&ProviderFile {
            api_version: API_VERSION,
            providers: self
                .providers
                .iter()
                .map(|provider| ProviderEntry {
                    name: &provider.name,
                    kind: "file",
                    folder: &provider.folder,
                    folder_uid: &provider.folder_uid,
                    allow_ui_updates: false,
                    disable_deletion: false,
                    options: ProviderOptions {
                        path: &provider.path,
                        folders_from_files_structure: false,
                    },
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{DataSource, DataSources, Plugin, Provider, Providers};
    use crate::uid::{Kind, Uid};

    fn read(bytes: &[u8]) -> atomos_json::Value {
        atomos_json::from_slice(bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-APPOBS-1. Technique: partition. Oracle: specification.
    /// One source of each plugin. Decision 0278 sections 2 and 5: `prune: true`, `oauthPassThru`,
    /// proxied, never the default and never editable; Grafana's provisioning keys (provisioning
    /// documentation, "Data sources").
    #[test]
    fn the_data_sources_file_prunes_and_forwards_the_person_s_token() {
        let sources = DataSources {
            sources: Plugin::ALL
                .into_iter()
                .map(|plugin| DataSource {
                    name: format!("home {}", plugin.word()),
                    plugin,
                    uid: Uid::derived(Kind::DataSource, &["home", plugin.word()]),
                    url: "https://telemetry.example.org/workloads/home/metrics/".to_owned(),
                })
                .collect(),
        };
        let written = sources.written();
        assert_eq!(written.last(), Some(&b'\n'));
        let file = read(&written);
        assert_eq!(file["apiVersion"], 1);
        assert_eq!(file["prune"], true);
        let entries = file["datasources"].as_array().cloned().unwrap_or_default();
        assert_eq!(entries.len(), 3);
        for (entry, plugin) in entries.iter().zip(Plugin::ALL) {
            assert_eq!(entry["type"], plugin.word());
            assert_eq!(entry["access"], "proxy");
            assert_eq!(entry["isDefault"], false);
            assert_eq!(entry["editable"], false);
            assert_eq!(entry["jsonData"]["oauthPassThru"], true);
            assert_eq!(Plugin::of(plugin.word()), Some(plugin));
        }
        assert_eq!(Plugin::of("loki"), None);
    }

    /// Verifies: REQ-APPOBS-5. Technique: partition. Oracle: specification.
    /// Decision 0278 section 2: `allowUiUpdates: false`, `disableDeletion: false`, one folder per
    /// provider by its uid.
    #[test]
    fn a_provider_is_read_only_and_lets_a_removed_file_s_dashboard_go() {
        let uid = Uid::derived(Kind::Folder, &["home"]);
        let providers = Providers {
            providers: vec![Provider {
                name: uid.text().to_owned(),
                folder: "Workloads / home".to_owned(),
                folder_uid: uid.clone(),
                path: "/var/lib/grafana/dashboards/home".to_owned(),
            }],
        };
        let file = read(&providers.written());
        let entry = &file["providers"][0];
        assert_eq!(file["apiVersion"], 1);
        assert_eq!(entry["type"], "file");
        assert_eq!(entry["folder"], "Workloads / home");
        assert_eq!(entry["folderUid"], uid.text());
        assert_eq!(entry["allowUiUpdates"], false);
        assert_eq!(entry["disableDeletion"], false);
        assert_eq!(entry["options"]["path"], "/var/lib/grafana/dashboards/home");
        assert_eq!(entry["options"]["foldersFromFilesStructure"], false);
    }
}
