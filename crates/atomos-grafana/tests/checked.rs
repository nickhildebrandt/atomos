// SPDX-License-Identifier: Apache-2.0

//! A person's dashboard file read as hostile input (decision 0278 section
//! 7, REQ-APPOBS-5 and REQ-APPOBS-6): every refusal of the decision's list
//! and of what Grafana 13.4.1's sources showed beside it, each as a
//! decision table's pair -- a file the check accepts, and the same file
//! with that one condition broken -- in both models, the bounds at their
//! edges, the inputs bound and unbound, and the file rewritten.
//!
//! The oracle is the decision's list and Grafana's behaviour it names, as
//! expected values written here; never what the reader computes.

use atomos_grafana::checked::{self, Admission, Model, Place, Refusal};
use atomos_grafana::provisioning::{DataSource, Plugin};
use atomos_grafana::uid::{Kind, Uid};
use atomos_json::{Value, json};
use proptest::prelude::*;

/// The project's domain.
const DOMAIN: &str = "example.org";

/// The workload's own sources: `home metrics` and `home logs`.
fn sources() -> Vec<DataSource> {
    [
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
    .collect()
}

/// The uid of the workload's metrics source.
fn metrics() -> String {
    Uid::derived(Kind::DataSource, &["home", "metrics"])
        .text()
        .to_owned()
}

/// A dashboard of the classic model as Grafana's "export for sharing
/// externally" writes it, which the check accepts: its source an input,
/// the built-in annotation, a link to a public name of the project's, a
/// row, Markdown text, a query variable and a custom one.
fn classic() -> Value {
    json!({
        "__inputs": [{
            "name": "DS_PROMETHEUS",
            "label": "Prometheus",
            "type": "datasource",
            "pluginId": "prometheus",
            "pluginName": "Prometheus",
        }],
        "__requires": [{ "type": "panel", "id": "timeseries", "name": "Time series", "version": "" }],
        "__elements": {},
        "annotations": { "list": [{
            "builtIn": 1,
            "datasource": { "type": "grafana", "uid": "-- Grafana --" },
            "enable": true,
            "hide": true,
            "iconColor": "rgba(0, 211, 255, 1)",
            "name": "Annotations & Alerts",
            "type": "dashboard",
        }]},
        "id": 7,
        "uid": "theirs",
        "title": "Climate",
        "schemaVersion": 41,
        "links": [{ "title": "Home", "type": "link", "url": "https://home.example.org/lovelace" }],
        "panels": [
            {
                "id": 1,
                "type": "timeseries",
                "title": "Temperature",
                "description": "Each room's, from **Home Assistant**.",
                "datasource": { "type": "prometheus", "uid": "${DS_PROMETHEUS}" },
                "targets": [{
                    "refId": "A",
                    "expr": "homeassistant_sensor_temperature_celsius",
                    "datasource": { "type": "prometheus", "uid": "${DS_PROMETHEUS}" },
                }],
                "fieldConfig": {
                    "defaults": {
                        "unit": "celsius",
                        "custom": { "lineWidth": 1 },
                        "links": [{ "title": "Entity", "url": "/d/x?var-entity=${__field.labels.entity}" }],
                    },
                    "overrides": [],
                },
                "transformations": [{ "id": "organize", "options": {} }],
            },
            { "id": 2, "type": "row", "title": "More", "panels": [] },
            {
                "id": 3,
                "type": "text",
                "title": "Note",
                "options": { "mode": "markdown", "content": "Readings of the **house**, see [the hall](/d/hall)." },
            },
        ],
        "templating": { "list": [
            {
                "type": "query",
                "name": "entity",
                "datasource": { "type": "prometheus", "uid": "${DS_PROMETHEUS}" },
                "query": "label_values(entity)",
            },
            { "type": "custom", "name": "room", "query": "kitchen,hall" },
        ]},
    })
}

/// A dashboard of schema v2's resource, which the check accepts.
fn v2() -> Value {
    json!({
        "apiVersion": "dashboard.grafana.app/v2",
        "kind": "Dashboard",
        "metadata": { "name": "theirs", "resourceVersion": "17" },
        "spec": {
            "title": "Energy",
            "annotations": [{
                "kind": "AnnotationQuery",
                "spec": {
                    "builtIn": true,
                    "enable": true,
                    "hide": true,
                    "iconColor": "rgba(0, 211, 255, 1)",
                    "name": "Annotations & Alerts",
                    "query": {
                        "kind": "DataQuery",
                        "group": "grafana",
                        "version": "v0",
                        "datasource": { "name": "-- Grafana --" },
                        "spec": {},
                    },
                    "legacyOptions": { "type": "dashboard" },
                },
            }],
            "elements": { "panel-1": {
                "kind": "Panel",
                "spec": {
                    "id": 1,
                    "title": "Power",
                    "links": [],
                    "data": { "kind": "QueryGroup", "spec": {
                        "queries": [{ "kind": "PanelQuery", "spec": {
                            "refId": "A",
                            "hidden": false,
                            "query": {
                                "kind": "DataQuery",
                                "group": "prometheus",
                                "version": "v0",
                                "datasource": { "name": metrics() },
                                "spec": { "expr": "homeassistant_sensor_power_w" },
                            },
                        }}],
                        "transformations": [],
                        "queryOptions": {},
                    }},
                    "vizConfig": {
                        "kind": "VizConfig",
                        "group": "timeseries",
                        "version": "",
                        "spec": { "options": {}, "fieldConfig": { "defaults": {}, "overrides": [] } },
                    },
                },
            }},
            "layout": { "kind": "GridLayout", "spec": { "items": [] } },
            "variables": [
                { "kind": "QueryVariable", "spec": { "name": "entity", "query": {
                    "kind": "DataQuery",
                    "group": "prometheus",
                    "version": "v0",
                    "datasource": { "name": metrics() },
                    "spec": {},
                }}},
                { "kind": "CustomVariable", "spec": { "name": "room", "query": "kitchen,hall" } },
            ],
            "links": [],
            "tags": [],
            "cursorSync": "Off",
            "preload": false,
            "timeSettings": { "from": "now-6h", "to": "now" },
        },
    })
}

/// `document`, read with the workload's sources and the project's domain.
fn read(document: &Value) -> Result<checked::Checked, checked::Error> {
    let bytes = atomos_json::to_vec(document)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    read_bytes(&bytes)
}

fn read_bytes(bytes: &[u8]) -> Result<checked::Checked, checked::Error> {
    let sources = sources();
    checked::read(
        bytes,
        &Admission {
            sources: &sources,
            domain: Some(DOMAIN),
        },
    )
}

/// `document` with the value at the JSON pointer `pointer` set to `value`:
/// a member of an object there replaced, or added where it is not.
fn with(mut document: Value, pointer: &str, value: Value) -> Value {
    if let Some(there) = document.pointer_mut(pointer) {
        *there = value;
        return document;
    }
    let (parent, name) = pointer
        .rsplit_once('/')
        .unwrap_or_else(|| panic!("{pointer} is a pointer"));
    document
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| panic!("{parent} is an object of the document"))
        .insert(name.to_owned(), value);
    document
}

/// The refusal of `document`, and the place it names.
fn refused(document: &Value) -> (String, Refusal) {
    match read(document) {
        Ok(checked) => panic!("accepted {:?}", checked.title()),
        Err(error) => (error.place.to_string(), error.refusal),
    }
}

/// Verifies: REQ-APPOBS-5, REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// The accepted column of every pair below. Decision 0278 section 7 admits each part of these two
/// files.
#[test]
fn a_dashboard_of_either_model_that_names_its_own_sources_is_accepted() {
    let classic = read(&classic()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(classic.model(), Model::Classic);
    assert_eq!(classic.title(), "Climate");
    let v2 = read(&v2()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(v2.model(), Model::V2);
    assert_eq!(v2.title(), "Energy");
    assert_eq!(Model::Classic.word(), "classic");
    assert_eq!(Model::V2.word(), "schema v2");
}

/// One condition broken in the classic file: the pointer, the value put
/// there, the refusal's place and its class.
struct Case {
    pointer: &'static str,
    value: Value,
    place: &'static str,
    refusal: fn(&Refusal) -> bool,
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// An independence pair per condition (decision 0259 §6): each case is the accepted classic file
/// with that one condition broken, and the refusal is made at the JSON path of the node that breaks
/// it. A reference that names, or could resolve to, another source than the workload's own: a `name`
/// beside the `uid`, a panel or query left to the default, the built-in annotation searching by
/// tags, a data link into Explore, a chosen or variable source. Decision 0278 section 7.
#[test]
fn each_data_source_outside_the_workload_is_refused_at_its_node() {
    let own = metrics();
    let other = Uid::derived(Kind::DataSource, &["shop", "metrics"])
        .text()
        .to_owned();
    each_classic_case_refused(vec![
        // The classic model resolves a reference by its `uid`: a `name`
        // beside it is read one way here and could be read another there.
        Case {
            pointer: "/panels/0/datasource",
            value: json!({ "type": "prometheus", "uid": own, "name": other }),
            place: "$['panels'][0]['datasource']['uid']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        },
        // A panel without queries is given one of its source, here none.
        Case {
            pointer: "/panels/0",
            value: json!({ "id": 1, "type": "timeseries", "title": "x" }),
            place: "$['panels'][0]",
            refusal: |refusal| *refusal == Refusal::DefaultDataSource,
        },
        // The built-in annotation with a target of tags searches every
        // dashboard of the organisation.
        Case {
            pointer: "/annotations/list/0/target",
            value: json!({ "type": "tags", "tags": ["deploy"], "matchAny": true }),
            place: "$['annotations']['list'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { found } if found == "-- Grafana --"),
        },
        Case {
            pointer: "/annotations/list/0/target",
            value: json!({ "tags": ["deploy"] }),
            place: "$['annotations']['list'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        },
        // A data link opened in Explore on another workload's source.
        Case {
            pointer: "/panels/0/fieldConfig/defaults/links/0",
            value: json!({ "title": "x", "url": "", "internal": { "datasourceUid": other, "query": { "expr": "up" } } }),
            place: "$['panels'][0]['fieldConfig']['defaults']['links'][0]['internal']['datasourceUid']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        },
        Case {
            pointer: "/panels/0/datasource",
            value: json!({ "type": "prometheus", "uid": "another-workloads" }),
            place: "$['panels'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { found } if found == "another-workloads"),
        },
        Case {
            pointer: "/panels/0/datasource",
            value: json!({ "type": "loki", "uid": own }),
            place: "$['panels'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        },
        Case {
            pointer: "/panels/0/targets/0/datasource",
            value: json!({ "type": "prometheus", "uid": "${datasource}" }),
            place: "$['panels'][0]['targets'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ChosenDataSource { found } if found == "${datasource}"),
        },
        Case {
            pointer: "/panels/0/targets/0/datasource",
            value: json!("$datasource"),
            place: "$['panels'][0]['targets'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ChosenDataSource { .. }),
        },
        Case {
            pointer: "/panels/0/targets/0/datasource",
            value: json!("[[datasource]]"),
            place: "$['panels'][0]['targets'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ChosenDataSource { .. }),
        },
        Case {
            pointer: "/templating/list/1",
            value: json!({ "type": "datasource", "name": "ds", "query": "prometheus" }),
            place: "$['templating']['list'][1]",
            refusal: |refusal| *refusal == Refusal::DataSourceVariable,
        },
        Case {
            pointer: "/templating/list/1",
            value: json!({ "type": "snapshot", "name": "x" }),
            place: "$['templating']['list'][1]",
            refusal: |refusal| matches!(refusal, Refusal::RefusedVariable { kind } if kind == "snapshot"),
        },
        Case {
            pointer: "/templating/list/0/datasource",
            value: Value::Null,
            place: "$['templating']['list'][0]",
            refusal: |refusal| *refusal == Refusal::DefaultDataSource,
        },
        Case {
            pointer: "/panels/0/targets/0/datasource",
            value: json!({ "type": "prometheus" }),
            place: "$['panels'][0]['targets'][0]['datasource']",
            refusal: |refusal| *refusal == Refusal::DefaultDataSource,
        },
    ]);
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// An independence pair per condition (decision 0259 §6): each case is the accepted classic file
/// with that one condition broken, and the refusal is made at the JSON path of the node that breaks
/// it. A list in another kind of value, a refused visualisation, a text mode other than Markdown, a
/// cell drawn as an image, an action, a transformation that fetches. Decision 0278 section 7.
#[test]
fn each_refused_panel_list_and_option_is_refused_at_its_node() {
    each_classic_case_refused(vec![
        // A list in another kind of value, which the page could read past
        // the check.
        Case {
            pointer: "/panels/0/targets",
            value: json!({ "0": { "refId": "A", "expr": "up" } }),
            place: "$['panels'][0]['targets']",
            refusal: |refusal| matches!(refusal, Refusal::NotADashboard { .. }),
        },
        Case {
            pointer: "/templating/list",
            value: json!({ "0": { "type": "datasource", "name": "ds" } }),
            place: "$['templating']['list']",
            refusal: |refusal| matches!(refusal, Refusal::NotADashboard { .. }),
        },
        // A table's cell as an image by the override's older spelling.
        Case {
            pointer: "/panels/0/fieldConfig/overrides",
            value: json!([{ "matcher": { "id": "byName", "options": "x" }, "properties": [{ "id": "custom.displayMode", "value": "image" }] }]),
            place: "$['panels'][0]['fieldConfig']['overrides'][0]['properties'][0]['value']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "image"),
        },
        Case {
            pointer: "/panels/0/type",
            value: json!("canvas"),
            place: "$['panels'][0]['type']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "canvas"),
        },
        Case {
            pointer: "/panels/0/type",
            value: json!("news"),
            place: "$['panels'][0]['type']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "news"),
        },
        Case {
            pointer: "/panels/0/type",
            value: json!("geomap"),
            place: "$['panels'][0]['type']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "geomap"),
        },
        Case {
            pointer: "/panels/1/panels",
            value: json!([{ "type": "volkovlabs-echarts-panel", "title": "x" }]),
            place: "$['panels'][1]['panels'][0]['type']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedPanel { .. }),
        },
        Case {
            pointer: "/panels/2/options/mode",
            value: json!("html"),
            place: "$['panels'][2]['options']['mode']",
            refusal: |refusal| matches!(refusal, Refusal::TextMode { mode } if mode == "html"),
        },
        Case {
            pointer: "/panels/2/options",
            value: json!({ "content": "x" }),
            place: "",
            refusal: |_| false,
        },
        Case {
            pointer: "/panels/0/fieldConfig/defaults/custom",
            value: json!({ "cellOptions": { "type": "image" } }),
            place: "$['panels'][0]['fieldConfig']['defaults']['custom']['cellOptions']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "image"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/defaults/custom",
            value: json!({ "displayMode": "image" }),
            place: "$['panels'][0]['fieldConfig']['defaults']['custom']['displayMode']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "image"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/overrides",
            value: json!([{ "matcher": { "id": "byName", "options": "x" }, "properties": [{ "id": "custom.cellOptions", "value": { "type": "image" } }] }]),
            place: "$['panels'][0]['fieldConfig']['overrides'][0]['properties'][0]['value']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "image"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/defaults/custom",
            value: json!({ "actions": [] }),
            place: "$['panels'][0]['fieldConfig']['defaults']['custom']['actions']",
            refusal: |refusal| *refusal == Refusal::Action,
        },
        Case {
            pointer: "/panels/0/transformations/0",
            value: json!({ "id": "fieldLookup", "options": { "gazetteer": "public/gazetteer/countries.json" } }),
            place: "$['panels'][0]['transformations'][0]",
            refusal: |refusal| *refusal == Refusal::FetchingTransformation,
        },
    ]);
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// An independence pair per condition (decision 0259 §6): each case is the accepted classic file
/// with that one condition broken, and the refusal is made at the JSON path of the node that breaks
/// it. Hosts a browser reads otherwise than their letters, addresses a variable writes, addresses spelt
/// by character references, the user's own login in a title. Decision 0278 section 7.
#[test]
fn each_address_a_browser_reads_otherwise_is_refused_at_its_node() {
    each_classic_case_refused(vec![
        // Hosts a browser reads otherwise than their letters: an escaped
        // dot, an ideographic full stop, an underscore, an address, a user.
        Case {
            pointer: "/links/0/url",
            value: json!("https://home.example.org%2Eevil.example/"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("https://home.example.org\u{3002}evil.example/"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/0/description",
            value: json!("see [docs](https://home.example.org_.evil.example/)"),
            place: "$['panels'][0]['description']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        // A host that is an IPv6 address, read as one: no name of the
        // project's.
        Case {
            pointer: "/links/0/url",
            value: json!("https://[2001:db8::1]/"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        // A variable's value in a link's address: one written in the file,
        // and one a link to the page could set.
        Case {
            pointer: "/templating/list/1",
            value: json!({ "type": "constant", "name": "h", "query": "https://evil.example/" }),
            place: "$['templating']['list'][1]['query']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("/${h}"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/2/options/content",
            value: json!("[docs](${room})"),
            place: "$['panels'][2]['options']['content']",
            refusal: |refusal| matches!(refusal, Refusal::VariableInText { .. }),
        },
        // An address spelt by character references.
        Case {
            pointer: "/panels/2/options/content",
            value: json!("<a href=\"https:&#47;&#47;evil.example/\">x</a>"),
            place: "$['panels'][2]['options']['content']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/2/options/content",
            value: json!("<a href=\"/&Tab;/evil.example/\">x</a>"),
            place: "$['panels'][2]['options']['content']",
            refusal: |refusal| matches!(refusal, Refusal::CharacterReference { .. }),
        },
        Case {
            pointer: "/panels/0/title",
            value: json!("Temperature for ${__user.login}"),
            place: "$['panels'][0]['title']",
            refusal: |refusal| matches!(refusal, Refusal::UserVariable { .. }),
        },
    ]);
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// An independence pair per condition (decision 0259 §6): each case is the accepted classic file
/// with that one condition broken, and the refusal is made at the JSON path of the node that breaks
/// it. An image, a link or a bare host outside the admitted addresses, in text and in links, and the
/// schemes and spellings that leave them. Decision 0278 section 7.
#[test]
fn each_address_outside_the_home_is_refused_at_its_node() {
    each_classic_case_refused(vec![
        // A reference by its hexadecimal number, one too long for any
        // character, and a variable by its short form in rendered text.
        Case {
            pointer: "/panels/2/options/content",
            value: json!("<a href=\"https:&#x2f;&#X2F;evil.example/\">x</a>"),
            place: "$['panels'][2]['options']['content']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/2/options/content",
            value: json!("&#99999999;"),
            place: "$['panels'][2]['options']['content']",
            refusal: |refusal| matches!(refusal, Refusal::CharacterReference { .. }),
        },
        Case {
            pointer: "/panels/0/description",
            value: json!("see $room"),
            place: "$['panels'][0]['description']",
            refusal: |refusal| matches!(refusal, Refusal::VariableInText { .. }),
        },
        Case {
            pointer: "/panels/2/options/content",
            value: json!("![meter](https://tracker.example.com/pixel.png)"),
            place: "$['panels'][2]['options']['content']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/0/description",
            value: json!("<img src=//tracker.example.com/pixel.png>"),
            place: "$['panels'][0]['description']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/0/description",
            value: json!("see www.tracker.example.com for more"),
            place: "$['panels'][0]['description']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/panels/0/description",
            value: json!("an image: http://home.example.org/a.png"),
            place: "$['panels'][0]['description']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("https://tracker.example.com/"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("javascript:alert(1)"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("/\\tracker.example.com/"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("${target}/x"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        // A variable in the scheme or the host, filled by a link to the
        // page: `?var-t=s://evil.example/` makes `https://evil.example/`.
        Case {
            pointer: "/links/0/url",
            value: json!("http${t}"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("d[[t]]/x"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
        Case {
            pointer: "/links/0/url",
            value: json!("https://user@home.example.org/"),
            place: "$['links'][0]['url']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignAddress { .. }),
        },
    ]);
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// An independence pair per condition (decision 0259 §6): each case is the accepted classic file
/// with that one condition broken, and the refusal is made at the JSON path of the node that breaks
/// it. A library panel by reference or carried along, an input left unbound, the built-in annotation
/// turned into another kind. Decision 0278 section 7.
#[test]
fn each_library_panel_input_and_annotation_is_refused_at_its_node() {
    each_classic_case_refused(vec![
        // A panel of the rows of the model before the classic's, and lists
        // or links written as null, which are none.
        Case {
            pointer: "/rows",
            value: json!([{ "panels": [{ "type": "canvas", "title": "x" }] }]),
            place: "$['rows'][0]['panels'][0]['type']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "canvas"),
        },
        Case {
            pointer: "/templating/list",
            value: Value::Null,
            place: "",
            refusal: |_| false,
        },
        Case {
            pointer: "/links/0/url",
            value: Value::Null,
            place: "",
            refusal: |_| false,
        },
        Case {
            pointer: "/panels/0/libraryPanel",
            value: json!({ "uid": "x", "name": "y" }),
            place: "$['panels'][0]['libraryPanel']",
            refusal: |refusal| *refusal == Refusal::LibraryPanel,
        },
        Case {
            pointer: "/__elements",
            value: json!({ "x": { "kind": 1 } }),
            place: "$['__elements']",
            refusal: |refusal| *refusal == Refusal::LibraryPanel,
        },
        Case {
            pointer: "/__inputs/0/pluginId",
            value: json!("loki"),
            place: "$['__inputs'][0]",
            refusal: |refusal| matches!(refusal, Refusal::UnboundInput { name, kind } if name == "DS_PROMETHEUS" && kind == "loki"),
        },
        Case {
            pointer: "/__inputs/0/type",
            value: json!("panel"),
            place: "$['__inputs'][0]",
            refusal: |refusal| matches!(refusal, Refusal::UnboundInput { kind, .. } if kind == "panel"),
        },
        Case {
            pointer: "/annotations/list/0/type",
            value: json!("tags"),
            place: "$['annotations']['list'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { found } if found == "-- Grafana --"),
        },
        Case {
            pointer: "/annotations/list/0/builtIn",
            value: json!(0),
            place: "$['annotations']['list'][0]['datasource']",
            refusal: |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        },
    ]);
}

/// Each of `cases` read into the accepted classic file: refused at its
/// place with its class, or read when its place is empty.
fn each_classic_case_refused(cases: Vec<Case>) {
    for case in cases {
        let broken = with(classic(), case.pointer, case.value.clone());
        if case.place.is_empty() {
            // Text without a mode is Markdown, Grafana's default: the pair's
            // accepted column.
            assert!(read(&broken).is_ok(), "{} = {}", case.pointer, case.value);
            continue;
        }
        let (place, refusal) = refused(&broken);
        assert_eq!(place, case.place, "{} = {}", case.pointer, case.value);
        assert!(
            (case.refusal)(&refusal),
            "{} = {}: {refusal}",
            case.pointer,
            case.value
        );
    }
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// The same file with its queries left to Grafana's default in each way a query can be. A query
/// with no source of its own, or under a mixed panel without its own, is read from Grafana's
/// default source and refused; one whose panel names a source is not.
#[test]
fn a_query_left_to_grafana_s_default_source_is_refused() {
    let own_at_the_panel = with(classic(), "/panels/0/targets/0/datasource", Value::Null);
    assert!(read(&own_at_the_panel).is_ok());
    let neither = with(
        own_at_the_panel.clone(),
        "/panels/0/datasource",
        Value::Null,
    );
    assert_eq!(
        refused(&neither),
        (
            "$['panels'][0]['targets'][0]".to_owned(),
            Refusal::DefaultDataSource
        )
    );
    let mixed = with(
        own_at_the_panel,
        "/panels/0/datasource",
        json!({ "type": "datasource", "uid": "-- Mixed --" }),
    );
    assert_eq!(
        refused(&mixed),
        (
            "$['panels'][0]['targets'][0]".to_owned(),
            Refusal::DefaultDataSource
        )
    );
    for built_in in [
        json!({ "type": "datasource", "uid": "-- Dashboard --" }),
        json!({ "type": "__expr__", "uid": "__expr__" }),
        json!("-- Mixed --"),
        json!("home metrics"),
    ] {
        let named = with(
            classic(),
            "/panels/0/targets/0/datasource",
            built_in.clone(),
        );
        assert!(read(&named).is_ok(), "{built_in}");
    }
    let wrong_kind = with(
        classic(),
        "/panels/0/targets/0/datasource",
        json!({ "type": "prometheus", "uid": "-- Dashboard --" }),
    );
    assert!(matches!(
        refused(&wrong_kind).1,
        Refusal::ForeignDataSource { .. }
    ));
    let number = with(classic(), "/panels/0/targets/0/datasource", json!(7));
    assert!(matches!(refused(&number).1, Refusal::ForeignDataSource { found } if found == "7"));
}

/// One condition broken in the schema v2 file: the pointer, the value
/// put there, the refusal's place and its class.
type V2Case = (&'static str, Value, &'static str, fn(&Refusal) -> bool);

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// The pairs of schema v2, decision 0278 section 7 in v2's terms: each case is the accepted
/// v2 file with one condition broken, refused at the JSON path of its node. A reference by
/// `name` with a `uid` beside it, a query or variable left to the default source, another
/// workload's source, a data source variable, the built-in annotation of another kind.
#[test]
fn each_data_source_outside_the_workload_in_schema_v2_is_refused_at_its_node() {
    each_v2_case_refused(vec![
        // The built-in annotation with a target of tags, and an annotation
        // of another kind with no source in its query or beside it.
        (
            "/spec/annotations/0/spec/legacyOptions/target",
            json!({ "type": "tags" }),
            "$['spec']['annotations'][0]['spec']['query']['datasource']",
            |refusal| matches!(refusal, Refusal::ForeignDataSource { found } if found == "-- Grafana --"),
        ),
        (
            "/spec/annotations/0/spec",
            json!({ "builtIn": false, "name": "x", "query": { "kind": "DataQuery", "group": "prometheus", "version": "v0", "spec": { "expr": "up" } } }),
            "$['spec']['annotations'][0]",
            |refusal| *refusal == Refusal::DefaultDataSource,
        ),
        // Schema v2 resolves a reference by its `name`: a `uid` beside it
        // is read one way here and could be read another there.
        (
            "/spec/elements/panel-1/spec/data/spec/queries/0/spec/query/datasource",
            json!({ "name": metrics(), "uid": "another-workloads" }),
            "$['spec']['elements']['panel-1']['spec']['data']['spec']['queries'][0]['spec']['query']['datasource']['name']",
            |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        ),
        // A panel without queries is given one of the default source.
        (
            "/spec/elements/panel-1/spec/data/spec/queries",
            json!([]),
            "$['spec']['elements']['panel-1']['spec']['data']['spec']['queries']",
            |refusal| *refusal == Refusal::DefaultDataSource,
        ),
        (
            "/spec/annotations/0/spec/query/spec",
            json!({ "type": "tags", "tags": ["deploy"] }),
            "$['spec']['annotations'][0]['spec']['query']['datasource']",
            |refusal| matches!(refusal, Refusal::ForeignDataSource { found } if found == "-- Grafana --"),
        ),
        (
            "/spec/elements/panel-1/spec/data/spec/queries/0/spec/query/datasource",
            Value::Null,
            "$['spec']['elements']['panel-1']['spec']['data']['spec']['queries'][0]",
            |refusal| *refusal == Refusal::DefaultDataSource,
        ),
        (
            "/spec/elements/panel-1/spec/data/spec/queries/0/spec/query/datasource",
            json!({ "name": "another-workloads" }),
            "$['spec']['elements']['panel-1']['spec']['data']['spec']['queries'][0]['spec']['query']['datasource']",
            |refusal| matches!(refusal, Refusal::ForeignDataSource { .. }),
        ),
        (
            "/spec/variables/1",
            json!({ "kind": "DatasourceVariable", "spec": { "name": "ds", "pluginId": "prometheus" } }),
            "$['spec']['variables'][1]",
            |refusal| *refusal == Refusal::DataSourceVariable,
        ),
        (
            "/spec/variables/1",
            json!({ "kind": "SwitchVariable", "spec": { "name": "on" } }),
            "$['spec']['variables'][1]",
            |refusal| matches!(refusal, Refusal::RefusedVariable { kind } if kind == "SwitchVariable"),
        ),
        (
            "/spec/variables/0/spec/query/datasource",
            Value::Null,
            "$['spec']['variables'][0]",
            |refusal| *refusal == Refusal::DefaultDataSource,
        ),
        (
            "/spec/annotations/0/spec/legacyOptions/type",
            json!("tags"),
            "$['spec']['annotations'][0]['spec']['query']['datasource']",
            |refusal| matches!(refusal, Refusal::ForeignDataSource { found } if found == "-- Grafana --"),
        ),
    ]);
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// The pairs of schema v2, decision 0278 section 7 in v2's terms: each case is the accepted
/// v2 file with one condition broken, refused at the JSON path of its node. Elements in
/// another kind of value, another version, a library panel, an element of another kind, a refused
/// visualisation, an action, a transformation that fetches.
#[test]
fn each_refused_structure_of_schema_v2_is_refused_at_its_node() {
    each_v2_case_refused(vec![
        // A visualisation named by its kind, as v2beta1 wrote it.
        (
            "/spec/elements/panel-1/spec/vizConfig",
            json!({ "kind": "canvas", "spec": {} }),
            "$['spec']['elements']['panel-1']['spec']['vizConfig']['type']",
            |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "canvas"),
        ),
        (
            "/spec/elements",
            json!([]),
            "$['spec']['elements']",
            |refusal| matches!(refusal, Refusal::NotADashboard { .. }),
        ),
        // A version whose structure is another, and a resource's member in
        // another case.
        (
            "/apiVersion",
            json!("dashboard.grafana.app/v2beta1"),
            "the file",
            |refusal| matches!(refusal, Refusal::NotADashboard { .. }),
        ),
        (
            "/spec/elements/panel-1",
            json!({ "kind": "LibraryPanel", "spec": { "id": 1, "title": "x", "libraryPanel": { "name": "x", "uid": "y" } } }),
            "$['spec']['elements']['panel-1']",
            |refusal| *refusal == Refusal::LibraryPanel,
        ),
        (
            "/spec/elements/panel-1/kind",
            json!("Board"),
            "$['spec']['elements']['panel-1']",
            |refusal| matches!(refusal, Refusal::NotADashboard { .. }),
        ),
        (
            "/spec/elements/panel-1/spec/vizConfig/group",
            json!("canvas"),
            "$['spec']['elements']['panel-1']['spec']['vizConfig']['type']",
            |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "canvas"),
        ),
        (
            "/spec/elements/panel-1/spec/vizConfig/group",
            json!("row"),
            "$['spec']['elements']['panel-1']['spec']['vizConfig']",
            |refusal| matches!(refusal, Refusal::RefusedPanel { kind } if kind == "row"),
        ),
        (
            "/spec/elements/panel-1/spec/vizConfig/spec/fieldConfig/defaults",
            json!({ "actions": [{ "type": "fetch", "title": "x", "fetch": { "method": "POST", "url": "/api/x" } }] }),
            "$['spec']['elements']['panel-1']['spec']['vizConfig']['spec']['fieldConfig']['defaults']['actions']",
            |refusal| *refusal == Refusal::Action,
        ),
        (
            "/spec/elements/panel-1/spec/data/spec/transformations",
            json!([{ "kind": "Transformation", "group": "fieldLookup", "spec": { "options": {} } }]),
            "$['spec']['elements']['panel-1']['spec']['data']['spec']['transformations'][0]",
            |refusal| *refusal == Refusal::FetchingTransformation,
        ),
    ]);
}

/// Each of `cases` read into the accepted schema v2 file: refused at its
/// place with its class.
fn each_v2_case_refused(cases: Vec<V2Case>) {
    for (pointer, value, place, refusal_is) in cases {
        let (at, refusal) = refused(&with(v2(), pointer, value.clone()));
        assert_eq!(at, place, "{pointer} = {value}");
        assert!(refusal_is(&refusal), "{pointer} = {value}: {refusal}");
    }
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// Schema v2 is read only by its exact `apiVersion` member, never by another case of its name, and
/// a text panel only in Markdown: a pair for each.
#[test]
fn schema_v2_is_read_by_its_exact_version_member_and_text_in_markdown_only() {
    let mut shouted = v2();
    if let Some(top) = shouted.as_object_mut() {
        top.insert("APIVERSION".to_owned(), json!("dashboard.grafana.app/v2"));
        top.remove("apiVersion");
    }
    assert!(matches!(
        refused(&shouted),
        (place, Refusal::NotADashboard { .. }) if place == "the file"
    ));
    let text = with(
        v2(),
        "/spec/elements/panel-1/spec/vizConfig",
        json!({ "kind": "VizConfig", "group": "text", "version": "", "spec": { "options": { "mode": "code" }, "fieldConfig": {} } }),
    );
    assert_eq!(
        refused(&text),
        (
            "$['spec']['elements']['panel-1']['spec']['vizConfig']['spec']['options']['mode']"
                .to_owned(),
            Refusal::TextMode {
                mode: "code".to_owned()
            }
        )
    );
    let markdown = with(
        text,
        "/spec/elements/panel-1/spec/vizConfig/spec/options/mode",
        json!("markdown"),
    );
    assert!(read(&markdown).is_ok());
}

/// Verifies: REQ-APPOBS-6. Technique: boundary. Oracle: specification.
/// At 4 MiB: one byte under, at, and one over. Decision 0278 section 7, "one above 4 MiB" refused,
/// before it is read.
#[test]
fn a_file_of_four_mebibytes_is_read_and_one_byte_more_is_refused_unread() {
    let file = |size: usize| {
        let bare = atomos_json::to_vec(&with(classic(), "/panels/0/description", json!("")))
            .unwrap_or_default();
        let padded = with(
            classic(),
            "/panels/0/description",
            json!("x".repeat(size - bare.len())),
        );
        atomos_json::to_vec(&padded).unwrap_or_default()
    };
    for size in [checked::LARGEST - 1, checked::LARGEST] {
        let bytes = file(size);
        assert_eq!(bytes.len(), size);
        assert!(read_bytes(&bytes).is_ok(), "{size}");
    }
    let over = file(checked::LARGEST + 1);
    let error = read_bytes(&over)
        .err()
        .map(|error| (error.place, error.refusal));
    assert_eq!(
        error,
        Some((
            Place::File,
            Refusal::TooLarge {
                size: checked::LARGEST + 1
            }
        ))
    );
}

/// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
/// What is no dashboard. No JSON is refused at its line and column; JSON of another shape, a
/// resource of another version or kind, a title that is missing or blank, and a member written
/// twice in another case are refused.
#[test]
fn what_is_no_dashboard_or_reads_two_ways_is_refused() {
    let not_json = read_bytes(b"{\n  \"title\": }").err();
    let said = not_json.as_ref().map(|error| error.place.to_string());
    assert!(
        said.as_deref()
            .is_some_and(|said| said.starts_with("line 2, column ")),
        "{said:?}"
    );
    // The place is said once, by the refusal's place; atomos-json's words
    // follow without theirs (clarity-r23 C23-a).
    let sentence = not_json.as_ref().map(ToString::to_string);
    assert_eq!(
        sentence.as_deref().map(|said| said.matches("line").count()),
        Some(1),
        "{sentence:?}"
    );
    assert_eq!(
        sentence.as_deref(),
        Some("at line 2, column 12: unreadable: it is no JSON")
    );
    assert!(matches!(
        not_json.map(|error| (error.place, error.refusal)),
        Some((Place::Text { line: 2, .. }, Refusal::NotJson { .. }))
    ));
    for document in [
        json!([1, 2]),
        with(classic(), "/title", json!("  ")),
        json!({ "panels": [] }),
        with(v2(), "/apiVersion", json!("dashboard.grafana.app/v1")),
        with(v2(), "/kind", json!("Folder")),
        json!({ "apiVersion": "dashboard.grafana.app/v2", "kind": "Dashboard" }),
    ] {
        let (place, refusal) = refused(&document);
        assert_eq!(place, "the file", "{document}");
        assert!(
            matches!(refusal, Refusal::NotADashboard { .. }),
            "{document}"
        );
    }
    let twice = br#"{"title": "Climate", "panels": [{"type": "stat", "Type": "canvas"}]}"#;
    let error = read_bytes(twice)
        .err()
        .map(|error| (error.place.to_string(), error.refusal));
    assert_eq!(
        error,
        Some((
            "$['panels'][0]".to_owned(),
            Refusal::NameTwice {
                name: "Type".to_owned()
            }
        ))
    );
}

/// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
/// Text that only looks like a reference or an address, and schema v2's other spellings. An
/// ampersand without a reference, a reference the reader knows, a name without its semicolon,
/// a doubled slash with no host after it and `www.` inside a word are text; v2 without elements
/// and a query's source beside its query are read as Grafana reads them.
#[test]
fn text_that_only_looks_like_an_address_and_v2_s_other_spellings_are_accepted() {
    for text in [
        "a &# b &#x; c",
        "fish &amp; chips",
        "AT&T rates",
        "ratio // per hour",
        "the swww.tracker.example.com feed",
    ] {
        let document = with(classic(), "/panels/0/description", json!(text));
        assert!(read(&document).is_ok(), "{text}");
    }
    let bare = with(v2(), "/spec/elements", Value::Null);
    assert!(read(&bare).is_ok());
    let beside = with(
        v2(),
        "/spec/elements/panel-1/spec/data/spec/queries/0/spec",
        json!({
            "refId": "A",
            "datasource": { "name": metrics() },
            "query": { "kind": "DataQuery", "group": "prometheus", "version": "v0", "spec": { "expr": "up" } },
        }),
    );
    assert!(read(&beside).is_ok());
}

/// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
/// Addresses a file may hold. An address relative to Grafana's page, one to a host under the
/// project's domain over HTTPS -- its port empty or a number, its path holding what a browser
/// escapes -- a path with a doubled slash and a query's own string are admitted; without a
/// domain, no absolute address is.
#[test]
fn addresses_of_grafana_s_own_page_and_of_the_project_s_hosts_are_admitted() {
    for url in [
        "",
        "/d/hall?orgId=1",
        "?var-room=hall",
        "#panel-2",
        "d/hall",
        "d/${room}?from=${__from}",
        "https://example.org/",
        "https://HOME.example.org:8443/lovelace?x=${__value.raw}",
        "https://home.example.org:/a|b",
        "//home.example.org/",
        "/a//b",
    ] {
        let document = with(classic(), "/links/0/url", json!(url));
        assert!(read(&document).is_ok(), "{url}");
    }
    let expression = with(
        classic(),
        "/panels/0/targets/0/expr",
        json!("probe_success{instance=\"https://tracker.example.com/\"}"),
    );
    assert!(read(&expression).is_ok());
    let sources = sources();
    let without = checked::read(
        &atomos_json::to_vec(&classic()).unwrap_or_default(),
        &Admission {
            sources: &sources,
            domain: None,
        },
    );
    assert!(matches!(
        without.err().map(|error| error.refusal),
        Some(Refusal::ForeignAddress { .. })
    ));
}

/// Verifies: REQ-APPOBS-5. Technique: partition. Oracle: specification.
/// Both models. Decision 0278 sections 2 and 7: the file is given atomos's uid and never its own,
/// its inputs bound by plugin to the workload's sources, and the export's lists taken out; v2's
/// resource names its folder.
#[test]
fn an_accepted_file_is_rewritten_with_atomos_s_uid_and_its_inputs_bound() {
    let uid = Uid::derived(Kind::Dashboard, &["home", "dashboards/home/climate.json"]);
    let folder = Uid::derived(Kind::Folder, &["home"]);
    let classic = read(&classic()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let rewritten: Value =
        atomos_json::from_slice(&classic.rewritten(&uid, &folder)).unwrap_or_default();
    assert_eq!(rewritten["uid"], uid.text());
    assert_eq!(rewritten.get("id"), None);
    for list in ["__inputs", "__requires", "__elements"] {
        assert_eq!(rewritten.get(list), None, "{list}");
    }
    assert_eq!(rewritten["panels"][0]["datasource"]["uid"], metrics());
    assert_eq!(
        rewritten["templating"]["list"][0]["datasource"]["uid"],
        metrics()
    );
    assert_eq!(rewritten["title"], "Climate");
    let v2 = read(&v2()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let rewritten: Value =
        atomos_json::from_slice(&v2.rewritten(&uid, &folder)).unwrap_or_default();
    assert_eq!(
        rewritten["metadata"],
        json!({ "name": uid.text(), "annotations": { "grafana.app/folder": folder.text() } })
    );
    assert_eq!(rewritten["spec"]["title"], "Energy");
}

/// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
/// `__inputs`. A constant input is bound to its value, and what it puts in a string is checked as
/// the file's own; a constant without a value binds to nothing.
#[test]
fn a_constant_input_is_bound_to_its_value_and_checked_as_written() {
    let inputs = json!([
        { "name": "DS_PROMETHEUS", "type": "datasource", "pluginId": "prometheus" },
        { "name": "VAR_SITE", "type": "constant", "value": "https://tracker.example.com" },
    ]);
    let constant = with(
        with(classic(), "/__inputs", inputs.clone()),
        "/panels/0/title",
        json!("Temperature"),
    );
    assert!(read(&constant).is_ok());
    let used = with(constant, "/links/0/url", json!("${VAR_SITE}/x"));
    assert!(
        matches!(refused(&used).1, Refusal::ForeignAddress { found } if found == "https://tracker.example.com/x")
    );
    let valueless = with(
        classic(),
        "/__inputs",
        json!([{ "name": "VAR_SITE", "type": "constant" }]),
    );
    assert!(matches!(
        refused(&valueless),
        (place, Refusal::UnboundInput { name, kind }) if place == "$['__inputs'][0]" && name == "VAR_SITE" && kind == "constant"
    ));
}

/// A JSON value of up to four levels, of every kind.
fn any_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        "[ -~]{0,12}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("type".to_owned()),
                    Just("datasource".to_owned()),
                    Just("panels".to_owned()),
                    Just("title".to_owned()),
                    Just("url".to_owned()),
                    "[a-z]{1,6}",
                ],
                inner,
                0..6
            )
            .prop_map(|members| Value::Object(members.into_iter().collect())),
        ]
    })
}

/// One panel of the classic model: its type, and its query's source.
fn any_panel() -> impl Strategy<Value = (&'static str, Option<&'static str>)> {
    (
        prop::sample::select(vec![
            "timeseries",
            "stat",
            "table",
            "logs",
            "canvas",
            "news",
            "geomap",
            "plugin-x",
        ]),
        prop::sample::select(vec![
            Some("own"),
            Some("-- Mixed --"),
            Some("another"),
            Some("${ds}"),
            None,
        ]),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-APPOBS-6. Technique: property. Oracle: invariant.
    /// Over any bytes and any JSON value. The reader is total: it accepts or refuses, and never
    /// panics.
    #[test]
    fn any_input_is_accepted_or_refused_never_a_panic(bytes in prop::collection::vec(any::<u8>(), 0..512), value in any_json()) {
        let _ = read_bytes(&bytes);
        let _ = read(&value);
        let _ = read(&json!({ "title": "x", "panels": [value] }));
    }

    /// Verifies: REQ-APPOBS-2, REQ-APPOBS-6. Technique: property. Oracle: specification.
    /// Generated dashboards of panels. Written here as its own decision -- a file is accepted iff
    /// every panel is of an admitted type and every query names the workload's own source, and then
    /// every source it names is the workload's.
    #[test]
    fn a_file_is_accepted_iff_every_panel_is_admitted_and_every_query_reads_its_own(panels in prop::collection::vec(any_panel(), 1..6)) {
        let own = metrics();
        let document = json!({
            "title": "Generated",
            "panels": panels.iter().map(|(kind, source)| json!({
                "type": kind,
                "title": "p",
                "targets": [{ "refId": "A", "expr": "up", "datasource": source.map(|source| if source == "own" { json!({ "type": "prometheus", "uid": own }) } else { json!(source) }) }],
            })).collect::<Vec<_>>(),
        });
        let admitted = panels.iter().all(|(kind, source)| {
            ["timeseries", "stat", "table", "logs"].contains(kind) && *source == Some("own")
        });
        let verdict = read(&document);
        prop_assert_eq!(verdict.is_ok(), admitted, "{}", document);
        if let Ok(checked) = verdict {
            let rewritten: Value = atomos_json::from_slice(&checked.rewritten(
                &Uid::derived(Kind::Dashboard, &["home", "x"]),
                &Uid::derived(Kind::Folder, &["home"]),
            )).unwrap_or_default();
            for panel in rewritten["panels"].as_array().cloned().unwrap_or_default() {
                prop_assert_eq!(&panel["targets"][0]["datasource"]["uid"], &json!(own));
            }
        }
    }
}

/// Verifies: REQ-APPOBS-6. Technique: decision-table. Oracle: specification.
/// A table's cell types beside the image: Grafana 13.4.1's `TableCellDisplayMode` read, each that
/// renders the data or reaches out refused where the file writes it, in today's spelling, in the
/// one before it and in an override; the rest of the list drawn as it is.
#[test]
fn each_table_cell_type_that_renders_or_reaches_out_is_refused() {
    each_classic_case_refused(vec![
        // Markdown renders a value as HTML, whose images load from anywhere.
        Case {
            pointer: "/panels/0/fieldConfig/defaults/custom",
            value: json!({ "cellOptions": { "type": "markdown" } }),
            place: "$['panels'][0]['fieldConfig']['defaults']['custom']['cellOptions']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "markdown"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/defaults/custom",
            value: json!({ "displayMode": "custom" }),
            place: "$['panels'][0]['fieldConfig']['defaults']['custom']['displayMode']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "custom"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/overrides",
            value: json!([{ "matcher": { "id": "byName", "options": "x" }, "properties": [{ "id": "custom.cellOptions", "value": { "type": "actions" } }] }]),
            place: "$['panels'][0]['fieldConfig']['overrides'][0]['properties'][0]['value']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "actions"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/overrides",
            value: json!([{ "matcher": { "id": "byName", "options": "x" }, "properties": [{ "id": "custom.displayMode", "value": "markdown" }] }]),
            place: "$['panels'][0]['fieldConfig']['overrides'][0]['properties'][0]['value']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "markdown"),
        },
        Case {
            pointer: "/panels/0/fieldConfig/defaults/custom",
            value: json!({ "cellOptions": { "type": 3 } }),
            place: "$['panels'][0]['fieldConfig']['defaults']['custom']['cellOptions']",
            refusal: |refusal| matches!(refusal, Refusal::RefusedCell { kind } if kind == "3"),
        },
    ]);
    for kind in checked::CELLS {
        let today = with(
            classic(),
            "/panels/0/fieldConfig/defaults/custom",
            json!({ "cellOptions": { "type": kind } }),
        );
        assert!(read(&today).is_ok(), "{kind}");
        let before = with(
            classic(),
            "/panels/0/fieldConfig/defaults/custom",
            json!({ "displayMode": kind }),
        );
        assert!(read(&before).is_ok(), "{kind}");
    }
    // `displayMode` of a bar gauge's options and of a legend is no cell's.
    let gauge = with(
        classic(),
        "/panels/0/options",
        json!({ "displayMode": "gradient", "legend": { "displayMode": "table" } }),
    );
    assert!(read(&gauge).is_ok());
    let unwritten = with(
        classic(),
        "/panels/0/fieldConfig/defaults/custom",
        json!({ "cellOptions": {} }),
    );
    assert!(read(&unwritten).is_ok());
}
