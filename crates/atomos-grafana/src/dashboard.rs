// SPDX-License-Identifier: Apache-2.0

//! A dashboard of Grafana's schema v2, written as the resource file
//! Grafana 13's file provisioning takes for it (decision 0278 section 4;
//! grafana-dashboards §4.3): `apiVersion: dashboard.grafana.app/v2`, `kind:
//! Dashboard`, the uid as `metadata.name` and the folder as its
//! `grafana.app/folder` annotation.
//!
//! The shape is Grafana 13.4.1's (tag `v13.4.1`, commit `fe71560c5b99`):
//! `apps/dashboard/kinds/v2/dashboard_spec.cue`, and the `OpenAPI` document
//! Grafana serves for it, `pkg/tests/apis/openapi_snapshots/
//! dashboard.grafana.app-v2.json` (SHA-256 `2516a3b0280524b5...a32728`),
//! whose `required` lists a test holds every written file to. Neither is
//! vendored: Grafana's files are AGPL-3.0, and nothing copyleft enters the
//! repository (CONTRIBUTING §11).
//!
//! One generator writes every dashboard atomos makes -- a workload's, and
//! the plane's pages of roadmap M7.23 -- from these types:
//!
//! - **rows** of panels, laid out in a grid of 24 columns, each row
//!   titled, never collapsed;
//! - each **panel** of one of [`Visualisation`]'s kinds, reading
//!   [`Query`]s each of one named data source, never of a variable or the
//!   default;
//! - beside a panel's queries, where its producer may send nothing, a
//!   **companion** that turns absence into the verdict unknown, said by
//!   its word with its producer named, so that a panel whose source died
//!   says so and is never hidden (grafana-dashboards §4.3);
//! - a panel of **verdicts** shows each by its step's word in its
//!   colour, mapped from the scale's one table
//!   (`atomos_catalogue::status::Verdict::presentation`), every step, so that the
//!   dashboard says a verdict as `atomos status` does and never as a bare
//!   number.

use atomos_catalogue::status::{Colour, Verdict};
use atomos_json::{Map, Value, json};

use crate::provisioning::Plugin;
use crate::uid::Uid;

/// The resource's version: schema v2, which Grafana 13.4 serves first.
pub const API_VERSION: &str = "dashboard.grafana.app/v2";

/// The grid's width, in Grafana's columns.
const COLUMNS: u32 = 24;

/// A panel's height in the grid, in Grafana's rows of 30 pixels.
const HEIGHT: u32 = 8;

/// The reference id of a panel's companion query.
pub const COMPANION: &str = "unassessable";

/// How a panel shows what it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visualisation {
    /// Values over time.
    TimeSeries,
    /// One value, its state's colour behind it.
    Stat,
    /// Rows of values.
    Table,
    /// Log lines.
    Logs,
}

impl Visualisation {
    /// Its panel plugin's id.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::TimeSeries => "timeseries",
            Self::Stat => "stat",
            Self::Table => "table",
            Self::Logs => "logs",
        }
    }

    /// How many of the grid's columns it takes.
    fn width(self) -> u32 {
        match self {
            Self::Stat => 6,
            Self::TimeSeries | Self::Table => 12,
            Self::Logs => COLUMNS,
        }
    }
}

/// A data source a query reads: by its uid, of its plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Its uid.
    pub uid: Uid,
    /// Its plugin.
    pub plugin: Plugin,
}

/// One query of a panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The source it reads.
    pub source: Source,
    /// Its expression, in the source's language: `MetricsQL` or `LogsQL`.
    pub expression: String,
    /// The legend of each series it gives, where it is not the series'
    /// labels.
    pub legend: Option<String>,
    /// What a `LogsQL` query asks, which chooses the `VictoriaLogs`
    /// plugin's endpoint; none for a query of another language.
    pub logs: Option<LogsQuery>,
}

/// What a `LogsQL` query asks: the `VictoriaLogs` plugin (v0.36.1,
/// `pkg/plugin/query.go`) chooses its endpoint by it, and reads a query
/// without one as `instant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogsQuery {
    /// The lines themselves (`/select/logsql/query`).
    Lines,
    /// Statistics at one moment (`/select/logsql/stats_query`).
    Stats,
    /// Statistics over the dashboard's time range, step by step
    /// (`/select/logsql/stats_query_range`).
    StatsRange,
}

impl LogsQuery {
    /// As the plugin's `queryType` says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Lines => "instant",
            Self::Stats => "stats",
            Self::StatsRange => "statsRange",
        }
    }
}

/// What turns a panel's absent data into the verdict unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Companion {
    /// A query of the panel's source that is 1 while the panel's data is
    /// absent.
    pub query: Query,
    /// What is to send the data: named on the panel while it sends nothing.
    pub producer: String,
}

/// One panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Panel {
    /// Its title.
    pub title: String,
    /// What it shows, in a sentence.
    pub description: String,
    /// How it shows it.
    pub visualisation: Visualisation,
    /// What its numbers are.
    pub values: Values,
    /// Its queries.
    pub queries: Vec<Query>,
    /// What turns its absent data into the verdict unknown, where its
    /// producer may send nothing.
    pub companion: Option<Companion>,
}

/// What a panel's numbers are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Values {
    /// Measurements, in their unit as Grafana names units (`bytes`,
    /// `percentunit`) where they have one.
    Measured(Option<&'static str>),
    /// Verdicts, by their states 0 to 4 (`Verdict::state`): each shown as
    /// its step's word in its colour, by a value mapping of every step
    /// from the scale's one table.
    Verdicts,
}

/// One row of panels, titled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its title.
    pub title: String,
    /// Its panels, laid left to right and down.
    pub panels: Vec<Panel>,
}

/// A link from the dashboard: to another of the project's pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Its title.
    pub title: String,
    /// Where it leads: a path of Grafana's own, never another host.
    pub url: String,
}

/// One dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dashboard {
    /// Its uid: the resource's name.
    pub uid: Uid,
    /// Its folder's uid.
    pub folder: Uid,
    /// Its title.
    pub title: String,
    /// What it answers, in a sentence.
    pub description: String,
    /// Its tags.
    pub tags: Vec<String>,
    /// Its rows, in order.
    pub rows: Vec<Row>,
    /// Its links.
    pub links: Vec<Link>,
}

impl Dashboard {
    /// The panels' element names and the panels, in order: `panel-1`,
    /// `panel-2`, ...; a panel's number is its place.
    pub fn panels(&self) -> impl Iterator<Item = (String, &Panel)> {
        self.rows
            .iter()
            .flat_map(|row| row.panels.iter())
            .enumerate()
            .map(|(index, panel)| (format!("panel-{}", index + 1), panel))
    }

    /// The resource as Grafana's file provisioning reads it.
    #[must_use]
    pub fn resource(&self) -> Value {
        let elements: atomos_json::Map<String, Value> = self
            .panels()
            .enumerate()
            .map(|(index, (name, panel))| (name, element(index + 1, panel)))
            .collect();
        let mut number = 0;
        let rows: Vec<Value> = self
            .rows
            .iter()
            .map(|row| {
                let (mut x, mut y) = (0, 0);
                let items: Vec<Value> = row
                    .panels
                    .iter()
                    .map(|panel| {
                        number += 1;
                        let width = panel.visualisation.width();
                        if x + width > COLUMNS {
                            x = 0;
                            y += HEIGHT;
                        }
                        let item = json!({
                            "kind": "GridLayoutItem",
                            "spec": {
                                "x": x,
                                "y": y,
                                "width": width,
                                "height": HEIGHT,
                                "element": { "kind": "ElementReference", "name": format!("panel-{number}") },
                            },
                        });
                        x += width;
                        item
                    })
                    .collect();
                json!({
                    "kind": "RowsLayoutRow",
                    "spec": {
                        "title": row.title,
                        "collapse": false,
                        "layout": { "kind": "GridLayout", "spec": { "items": items } },
                    },
                })
            })
            .collect();
        let links: Vec<Value> = self
            .links
            .iter()
            .map(|link| {
                json!({
                    "title": link.title,
                    "type": "link",
                    "icon": "dashboard",
                    "tooltip": "",
                    "url": link.url,
                    "tags": [],
                    "asDropdown": false,
                    "targetBlank": false,
                    "includeVars": false,
                    "keepTime": true,
                })
            })
            .collect();
        json!({
            "apiVersion": API_VERSION,
            "kind": "Dashboard",
            "metadata": {
                "name": self.uid.text(),
                "annotations": { "grafana.app/folder": self.folder.text() },
            },
            "spec": {
                "title": self.title,
                "description": self.description,
                "tags": self.tags,
                "editable": false,
                "cursorSync": "Crosshair",
                "preload": false,
                "liveNow": false,
                "links": links,
                "annotations": [],
                "variables": [],
                "timeSettings": {
                    "timezone": "browser",
                    "from": "now-6h",
                    "to": "now",
                    "autoRefresh": "1m",
                    "autoRefreshIntervals": ["1m", "5m", "15m", "30m", "1h"],
                    "hideTimepicker": false,
                    "fiscalYearStartMonth": 0,
                },
                "elements": elements,
                "layout": { "kind": "RowsLayout", "spec": { "rows": rows } },
            },
        })
    }

    /// The resource file's bytes: JSON two spaces deep, as the file
    /// provider reads `.json`, its members in a settled order.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        // A value of atomos-json's own is written without fail.
        let mut written = atomos_json::to_vec_pretty(&self.resource()).unwrap_or_default();
        written.push(b'\n');
        written
    }
}

/// A panel query of `query`, as reference `reference`, shown or hidden.
fn panel_query(query: &Query, reference: &str, hidden: bool) -> Value {
    let mut spec = Map::new();
    spec.insert("refId".to_owned(), reference.into());
    spec.insert("expr".to_owned(), query.expression.as_str().into());
    if let Some(legend) = &query.legend {
        spec.insert("legendFormat".to_owned(), legend.as_str().into());
    }
    if let Some(logs) = query.logs {
        spec.insert("queryType".to_owned(), logs.word().into());
    }
    json!({
        "kind": "PanelQuery",
        "spec": {
            "refId": reference,
            "hidden": hidden,
            "query": {
                "kind": "DataQuery",
                "group": query.source.plugin.word(),
                "version": "v0",
                "datasource": { "name": query.source.uid.text() },
                "spec": spec,
            },
        },
    })
}

/// The value mapping of a panel of verdicts: each step's state shown as its
/// word, in English as Grafana is (Q-475), in its colour -- the word, as on
/// every panel and row; a heading is a page's headline alone (the
/// coordinator, 2026-12-27 21:05).
fn verdicts() -> Value {
    let options: Map<String, Value> = Verdict::ALL
        .into_iter()
        .enumerate()
        .map(|(index, verdict)| {
            let row = verdict.presentation();
            (
                verdict.state().to_string(),
                json!({
                    "text": row.word.english(None),
                    "color": colour(row.colour),
                    "index": index,
                }),
            )
        })
        .collect();
    json!({ "type": "value", "options": options })
}

/// The colour Grafana draws a verdict's colour in: a hue of its palette,
/// which follows the theme -- amber its orange, whose text a light theme
/// still reads, where its yellow fades -- and grey, of which the palette has
/// no hue (its hues are red, orange, yellow, green, blue and purple), as
/// CSS's grey, `#808080`, which Grafana takes as a colour of its own.
fn colour(colour: Colour) -> &'static str {
    match colour {
        Colour::Green => "green",
        Colour::Blue => "blue",
        Colour::Amber => "orange",
        Colour::Grey => "#808080",
        Colour::Red => "red",
    }
}

/// The element of panel number `id`.
fn element(id: usize, panel: &Panel) -> Value {
    let mut queries: Vec<Value> = panel
        .queries
        .iter()
        .enumerate()
        .map(|(index, query)| panel_query(query, &reference(index), false))
        .collect();
    let mut overrides = Vec::new();
    if let Some(companion) = &panel.companion {
        queries.push(panel_query(&companion.query, COMPANION, false));
        let unknown = Verdict::Unknown.word();
        overrides.push(json!({
            "matcher": { "id": "byFrameRefID", "options": COMPANION },
            "properties": [
                { "id": "displayName", "value": unknown },
                {
                    "id": "mappings",
                    "value": [{
                        "type": "value",
                        "options": {
                            "1": {
                                "text": format!("{unknown}: {} sends nothing", companion.producer),
                                "color": colour(Verdict::Unknown.presentation().colour),
                                "index": 0,
                            },
                        },
                    }],
                },
            ],
        }));
    }
    let defaults = match panel.values {
        Values::Measured(Some(unit)) => json!({ "unit": unit }),
        Values::Measured(None) => json!({}),
        Values::Verdicts => json!({ "mappings": [verdicts()] }),
    };
    json!({
        "kind": "Panel",
        "spec": {
            "id": id,
            "title": panel.title,
            "description": panel.description,
            "links": [],
            "data": {
                "kind": "QueryGroup",
                "spec": { "queries": queries, "transformations": [], "queryOptions": {} },
            },
            "vizConfig": {
                "kind": "VizConfig",
                "group": panel.visualisation.word(),
                "version": "",
                "spec": {
                    "options": {},
                    "fieldConfig": { "defaults": defaults, "overrides": overrides },
                },
            },
        },
    })
}

/// The reference id of a panel's query at `index`: `A`, `B`, ... `Z`,
/// then `Q27` and on.
fn reference(index: usize) -> String {
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    letters.get(index).map_or_else(
        || format!("Q{}", index + 1),
        |letter| char::from(*letter).to_string(),
    )
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::status::Verdict;

    use super::{
        API_VERSION, COMPANION, Companion, Dashboard, Link, Panel, Query, Row, Source, Values,
        Visualisation, reference,
    };
    use crate::provisioning::Plugin;
    use crate::uid::{Kind, Uid};

    fn source() -> Source {
        Source {
            uid: Uid::derived(Kind::DataSource, &["home", "metrics"]),
            plugin: Plugin::Prometheus,
        }
    }

    fn panel(visualisation: Visualisation, companion: bool) -> Panel {
        let query = Query {
            source: source(),
            expression: "up{workload=\"home\"}".to_owned(),
            legend: Some("{{instance}}".to_owned()),
            logs: None,
        };
        Panel {
            title: visualisation.word().to_owned(),
            description: "what it shows".to_owned(),
            visualisation,
            values: Values::Measured(Some("bytes")),
            queries: vec![query.clone()],
            companion: companion.then(|| Companion {
                query: Query {
                    legend: None,
                    logs: None,
                    ..query
                },
                producer: "the collector".to_owned(),
            }),
        }
    }

    fn dashboard() -> Dashboard {
        Dashboard {
            uid: Uid::derived(Kind::Dashboard, &["home"]),
            folder: Uid::derived(Kind::Folder, &["home"]),
            title: "home".to_owned(),
            description: "Does home do its job?".to_owned(),
            tags: vec!["workload".to_owned()],
            rows: vec![
                Row {
                    title: "Verdict".to_owned(),
                    panels: vec![
                        panel(Visualisation::Stat, true),
                        panel(Visualisation::TimeSeries, false),
                        panel(Visualisation::Table, false),
                    ],
                },
                Row {
                    title: "Logs".to_owned(),
                    panels: vec![panel(Visualisation::Logs, false)],
                },
            ],
            links: vec![Link {
                title: "Services".to_owned(),
                url: "/d/services".to_owned(),
            }],
        }
    }

    /// Verifies: REQ-APPOBS-1. Technique: partition. Oracle: specification.
    /// One panel of each visualisation. Grafana 13.4.1's v2 schema: the resource's version and
    /// kind, the uid as `metadata.name`, the folder by `grafana.app/folder`, and each required
    /// member of `DashboardSpec`, `PanelSpec`, `DataQueryKind` and `TimeSettingsSpec` as its
    /// `OpenAPI` document lists them.
    #[test]
    fn the_resource_has_every_member_grafana_s_v2_schema_requires() {
        let resource = dashboard().resource();
        assert_eq!(resource["apiVersion"], API_VERSION);
        assert_eq!(resource["kind"], "Dashboard");
        assert_eq!(resource["metadata"]["name"], dashboard().uid.text());
        assert_eq!(
            resource["metadata"]["annotations"]["grafana.app/folder"],
            dashboard().folder.text()
        );
        let spec = &resource["spec"];
        for member in [
            "annotations",
            "cursorSync",
            "elements",
            "layout",
            "links",
            "preload",
            "tags",
            "timeSettings",
            "title",
            "variables",
        ] {
            assert!(spec.get(member).is_some(), "DashboardSpec.{member}");
        }
        for member in [
            "from",
            "to",
            "autoRefresh",
            "autoRefreshIntervals",
            "hideTimepicker",
            "fiscalYearStartMonth",
        ] {
            assert!(
                spec["timeSettings"].get(member).is_some(),
                "TimeSettingsSpec.{member}"
            );
        }
        let elements = spec["elements"].as_object().cloned().unwrap_or_default();
        assert_eq!(elements.len(), 4);
        for (number, (name, element)) in elements.iter().enumerate() {
            assert!(name.starts_with("panel-"), "{name}");
            assert_eq!(element["kind"], "Panel");
            for member in ["id", "title", "links", "data", "vizConfig"] {
                assert!(
                    element["spec"].get(member).is_some(),
                    "PanelSpec.{member} of {number}"
                );
            }
            for query in element["spec"]["data"]["spec"]["queries"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                for member in ["kind", "group", "version", "spec"] {
                    assert!(
                        query["spec"]["query"].get(member).is_some(),
                        "DataQueryKind.{member}"
                    );
                }
                assert_eq!(query["spec"]["query"]["group"], "prometheus");
                assert_eq!(
                    query["spec"]["query"]["datasource"]["name"],
                    source().uid.text()
                );
            }
        }
        let rows = spec["layout"]["spec"]["rows"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["spec"]["title"], "Logs");
        assert_eq!(spec["links"][0]["url"], "/d/services");
    }

    /// Verifies: REQ-APPOBS-1. Technique: boundary. Oracle: specification.
    /// A row that fills the grid's 24 columns, and one past it. Every item lies within the grid,
    /// every element laid once, the next row of panels below the last.
    #[test]
    fn panels_are_laid_within_the_grid_each_once() {
        let resource = dashboard().resource();
        let items =
            resource["spec"]["layout"]["spec"]["rows"][0]["spec"]["layout"]["spec"]["items"]
                .as_array()
                .cloned()
                .unwrap_or_default();
        let placed: Vec<(u64, u64, u64)> = items
            .iter()
            .map(|item| {
                let spec = &item["spec"];
                (
                    spec["x"].as_u64().unwrap_or(99),
                    spec["y"].as_u64().unwrap_or(99),
                    spec["width"].as_u64().unwrap_or(99),
                )
            })
            .collect();
        // A stat of 6 and a time series of 12 fill 18 columns; a table of
        // 12 goes past 24, and to the next line.
        assert_eq!(placed, [(0, 0, 6), (6, 0, 12), (0, 8, 12)]);
        let names: Vec<String> = items
            .iter()
            .map(|item| {
                item["spec"]["element"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(names, ["panel-1", "panel-2", "panel-3"]);
    }

    /// Verifies: REQ-APPOBS-2. Technique: partition. Oracle: specification.
    /// A panel with a companion and one without. Grafana-dashboards §4.3: a companion query beside
    /// the panel's, its value 1 shown as the verdict unknown, by its word and colour, with its
    /// producer named.
    #[test]
    fn a_companion_says_its_producer_where_the_panel_s_data_is_absent() {
        let resource = dashboard().resource();
        let with = &resource["spec"]["elements"]["panel-1"]["spec"];
        let queries = with["data"]["spec"]["queries"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[1]["spec"]["refId"], COMPANION);
        let override_ = &with["vizConfig"]["spec"]["fieldConfig"]["overrides"][0];
        assert_eq!(override_["matcher"]["options"], COMPANION);
        assert_eq!(override_["properties"][0]["value"], "unknown");
        let shown = &override_["properties"][1]["value"][0]["options"]["1"];
        assert_eq!(shown["text"], "unknown: the collector sends nothing");
        assert_eq!(shown["color"], "#808080");
        let without = &resource["spec"]["elements"]["panel-2"]["spec"];
        assert_eq!(
            without["data"]["spec"]["queries"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            without["vizConfig"]["spec"]["fieldConfig"]["defaults"]["unit"],
            "bytes"
        );
        assert_eq!(
            without["data"]["spec"]["queries"][0]["spec"]["query"]["spec"]["legendFormat"],
            "{{instance}}"
        );
    }

    /// Verifies: REQ-STATUS-22. Technique: exhaustive. Oracle: the scale's one table
    /// (`Verdict::presentation`) and Grafana's value mapping (`ValueMapping`, `type: value`).
    ///
    /// A panel of verdicts maps every step's state, and nothing else, to its word in
    /// English and its colour, in the scale's order; it names no unit, and a measurement
    /// without a unit names neither.
    #[test]
    fn a_panel_of_verdicts_says_each_step_by_its_row_of_the_one_table() {
        let mut verdicts = panel(Visualisation::Stat, false);
        verdicts.values = Values::Verdicts;
        let mut unitless = panel(Visualisation::Table, false);
        unitless.values = Values::Measured(None);
        let mut board = dashboard();
        board.rows[0].panels[0] = verdicts;
        board.rows[0].panels[2] = unitless;
        let resource = board.resource();
        assert_eq!(
            resource["spec"]["elements"]["panel-3"]["spec"]["vizConfig"]["spec"]["fieldConfig"]["defaults"],
            atomos_json::json!({})
        );
        let defaults = &resource["spec"]["elements"]["panel-1"]["spec"]["vizConfig"]["spec"]["fieldConfig"]
            ["defaults"];
        assert_eq!(defaults["unit"], atomos_json::Value::Null);
        let mappings = defaults["mappings"].as_array().cloned().unwrap_or_default();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0]["type"], "value");
        let options = mappings[0]["options"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        assert_eq!(
            options.keys().map(String::as_str).collect::<Vec<_>>(),
            ["0", "1", "2", "3", "4"]
        );
        let shown: Vec<(&str, &str, u64)> = Verdict::ALL
            .iter()
            .map(|verdict| {
                let option = &options[&verdict.state().to_string()];
                (
                    option["text"].as_str().unwrap_or_default(),
                    option["color"].as_str().unwrap_or_default(),
                    option["index"].as_u64().unwrap_or(u64::MAX),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("fine", "green", 0),
                ("notice", "blue", 1),
                ("warning", "orange", 2),
                ("unknown", "#808080", 3),
                ("fault", "red", 4)
            ]
        );
        for verdict in Verdict::ALL {
            assert_eq!(
                options[&verdict.state().to_string()]["text"],
                verdict.word()
            );
        }
    }

    /// Verifies: REQ-APPOBS-1. Technique: boundary. Oracle: specification.
    /// The 26th and 27th query. Reference ids `A` to `Z`, then numbered, each unique.
    #[test]
    fn query_references_run_from_a_to_z_and_on_by_number() {
        assert_eq!(reference(0), "A");
        assert_eq!(reference(25), "Z");
        assert_eq!(reference(26), "Q27");
        let written = dashboard().written();
        assert_eq!(written.last(), Some(&b'\n'));
        assert_eq!(written, dashboard().written());
    }
}
