// SPDX-License-Identifier: Apache-2.0

//! Every security event atomos-node ships, held to OCSF's own schema
//! (roadmap M7.55, decision 0356): for each row of
//! `atomos_node::security::TABLE`, an entry its unit says with every field
//! the row reads becomes a record, and the record's `ocsf.` attributes,
//! put together as the event OCSF describes, are checked against the
//! schema's published files -- the oracle, which shares nothing with the
//! table but the names it is checked by:
//!
//! - the class's number is its category's times a thousand and its own, as
//!   `categories.json` and the class's file give them, and its category
//!   the one the event says;
//! - its activity is one its class's file (or the base event's) lists, its
//!   `type_uid` the class's times a hundred and the activity, as the
//!   dictionary says a producer must compute it;
//! - its severity and its status are values their enums list;
//! - every attribute is one of its object's, through every object the
//!   class or object extends, and of its dictionary's type: an integer
//!   where the type is `integer_t`, `long_t` or `timestamp_t`, text
//!   elsewhere;
//! - every attribute the class and each of its objects require is there,
//!   and every object's "at least one of" is met.
//!
//! The schema is OCSF 1.10.0, the files of
//! <https://github.com/ocsf/ocsf-schema> at the tag `1.10` (commit
//! `2d209039d9c476ab76e83fb58b6f99374d40a994`, the release of 2026-11-20),
//! unchanged (Apache-2.0): those this mapping reaches, under
//! `tests/fixtures/ocsf-schema`, each held to `SHA256SUMS` before it is
//! read. A profile's attributes (`$include`) are left out: a profile is
//! applied only where an event names it, and no event here does.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use atomos_json::{Map, Value as Json};
use atomos_node::journal::file::Entry;
use atomos_node::otlp::Value;
use atomos_node::records;
use atomos_node::security::{PREFIX, TABLE, UNIT};

/// Where the schema is.
const SCHEMA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ocsf-schema");

/// The schema's files, by their path under [`SCHEMA`], each held to
/// `SHA256SUMS` -- and every file beside them named there.
fn published() -> BTreeMap<String, Json> {
    let sums = std::fs::read_to_string(format!("{SCHEMA}/SHA256SUMS")).expect("SHA256SUMS");
    let mut files = BTreeMap::new();
    let mut named = Vec::new();
    for line in sums.lines() {
        let (hash, name) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("not a line of SHA256SUMS: {line}"));
        let bytes = std::fs::read(format!("{SCHEMA}/{name}"))
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(
            common::sha256(&bytes),
            hash,
            "{name} is not the file OCSF published"
        );
        named.push(name.to_owned());
        if Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let json = atomos_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            files.insert(name.to_owned(), json);
        }
    }
    named.sort();
    let mut found = Vec::new();
    let mut directories = vec![std::path::PathBuf::from(SCHEMA)];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("the schema's directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if path.file_name().is_some_and(|name| name != "SHA256SUMS") {
                let relative = path.strip_prefix(SCHEMA).expect("under the schema");
                found.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    assert_eq!(
        found, named,
        "every file of the schema is named in SHA256SUMS"
    );
    files
}

/// The schema, read.
struct Schema {
    files: BTreeMap<String, Json>,
}

impl Schema {
    fn file(&self, name: &str) -> &Json {
        self.files
            .get(name)
            .unwrap_or_else(|| panic!("the schema's {name}, which the mapping reaches"))
    }

    /// The dictionary's attribute `name`.
    fn dictionary(&self, name: &str) -> &Json {
        &self.file("dictionary.json")["attributes"][name]
    }

    /// The scalar type `name` is, through the dictionary's types: an
    /// object's name where it is none.
    fn type_of(&self, name: &str, declared: &Json) -> String {
        let named = declared["type"]
            .as_str()
            .or_else(|| self.dictionary(name)["type"].as_str())
            .unwrap_or_else(|| panic!("{name} has a type in the dictionary"));
        let types = &self.file("dictionary.json")["types"]["attributes"];
        // A type that narrows another (`username_t`) is of its base's kind.
        types[named]["type"].as_str().unwrap_or(named).to_owned()
    }

    /// The file of what the event class or object in `file` extends, where
    /// it extends one: a class its category's event, or the base event; an
    /// object another object.
    fn parent(&self, file: &str) -> Option<String> {
        let parent = self.file(file)["extends"].as_str()?;
        let directory = Path::new(file).parent().expect("a directory");
        let found = [
            directory.join(format!("{parent}.json")),
            Path::new("events").join(format!("{parent}.json")),
        ]
        .into_iter()
        .map(|path| path.to_string_lossy().into_owned())
        .find(|path| self.files.contains_key(path))
        .unwrap_or_else(|| panic!("{file} extends {parent}, which the schema has"));
        Some(found)
    }

    /// The attributes of the event class or object in `file`, through what
    /// it extends: each the nearest's definition, a profile's left out.
    fn attributes(&self, file: &str) -> Map<String, Json> {
        let json = self.file(file);
        let mut attributes = self
            .parent(file)
            .map_or_else(Map::new, |parent| self.attributes(&parent));
        for (name, definition) in json["attributes"].as_object().expect("attributes") {
            if name == "$include" {
                continue;
            }
            let merged = match (attributes.remove(name), definition) {
                (Some(Json::Object(mut inherited)), Json::Object(own)) => {
                    inherited.extend(own.clone());
                    Json::Object(inherited)
                }
                (_, own) => own.clone(),
            };
            attributes.insert(name.clone(), merged);
        }
        attributes
    }

    /// The "at least one of" of the event class or object in `file`, its
    /// own or what it extends'.
    fn at_least_one(&self, file: &str) -> Vec<String> {
        self.file(file)["constraints"]["at_least_one"]
            .as_array()
            .map_or_else(
                || {
                    self.parent(file)
                        .map_or_else(Vec::new, |parent| self.at_least_one(&parent))
                },
                |names| {
                    names
                        .iter()
                        .filter_map(|name| name.as_str().map(str::to_owned))
                        .collect()
                },
            )
    }

    /// The enum's values for `name` in `attributes`, with the dictionary's.
    fn listed(&self, attributes: &Map<String, Json>, name: &str) -> Vec<i64> {
        let mut values: Vec<i64> = [&attributes[name]["enum"], &self.dictionary(name)["enum"]]
            .into_iter()
            .filter_map(Json::as_object)
            .flat_map(|values| values.keys())
            .map(|value| value.parse().expect("an enum's value is a number"))
            .collect();
        values.sort_unstable();
        values.dedup();
        values
    }
}

/// An event as nested attributes: each `ocsf.` attribute of `record`
/// placed at its path.
fn event(record: &atomos_node::otlp::Record) -> Map<String, Json> {
    let mut event = Map::new();
    for (name, value) in &record.attributes {
        let Some(path) = name.strip_prefix(PREFIX) else {
            continue;
        };
        let value = match value {
            Value::Int(number) => Json::from(*number),
            Value::String(text) => Json::from(text.clone()),
            Value::Bytes(_) => panic!("{name} is bytes, which no OCSF attribute is"),
        };
        let mut at = &mut event;
        let mut parts: Vec<&str> = path.split('.').collect();
        let last = parts.pop().expect("a name");
        for part in parts {
            at = at
                .entry(part)
                .or_insert_with(|| Json::Object(Map::new()))
                .as_object_mut()
                .unwrap_or_else(|| panic!("{path}: {part} is an object"));
        }
        assert!(at.insert(last.to_owned(), value).is_none(), "{path} twice");
    }
    event
}

/// Every problem `event` has as the object or class whose attributes are
/// `attributes`, required ones `required`, `at_least_one` of its names,
/// found at `path`.
fn problems(
    schema: &Schema,
    (attributes, at_least_one): (&Map<String, Json>, &[String]),
    event: &Map<String, Json>,
    path: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for (name, definition) in attributes {
        if definition["requirement"] == "required" && !event.contains_key(name) {
            out.push(format!("{path}{name} is required"));
        }
    }
    if !at_least_one.is_empty() && !at_least_one.iter().any(|name| event.contains_key(name)) {
        let whose = match path.trim_end_matches('.') {
            "" => "the event",
            object => object,
        };
        out.push(format!("{whose} needs one of {at_least_one:?}"));
    }
    for (name, value) in event {
        let Some(definition) = attributes.get(name) else {
            out.push(format!("{path}{name} is no attribute of it"));
            continue;
        };
        let kind = schema.type_of(name, definition);
        match (kind.as_str(), value) {
            ("integer_t" | "long_t" | "timestamp_t", Json::Number(_))
            | ("string_t", Json::String(_)) => {}
            (object, Json::Object(inner)) if !object.ends_with("_t") => {
                let file = format!("objects/{object}.json");
                out.extend(problems(
                    schema,
                    (&schema.attributes(&file), &schema.at_least_one(&file)),
                    inner,
                    &format!("{path}{name}."),
                ));
            }
            (kind, value) => out.push(format!("{path}{name} is {value}, not of {kind}")),
        }
    }
    out
}

/// An entry of `row`'s message as its unit says it, with every field the
/// row reads, at `priority`.
fn said(row: &atomos_node::security::Mapping, priority: &str) -> Entry {
    let mut fields = vec![
        ("MESSAGE_ID".to_owned(), format!("{:032x}", row.message)),
        (UNIT.to_owned(), row.unit.to_owned()),
        ("PRIORITY".to_owned(), priority.to_owned()),
        ("MESSAGE".to_owned(), "said".to_owned()),
    ];
    for (field, _) in row.fields {
        fields.push((field.word().to_owned(), "c1".to_owned()));
    }
    Entry {
        sequence: [7; 16],
        seqnum: 9,
        realtime: 1_766_000_000_000_000,
        monotonic: 1,
        boot_id: [1; 16],
        fields: fields
            .into_iter()
            .map(|(name, value)| (name, value.into_bytes()))
            .collect(),
        unread: Vec::new(),
    }
}

#[test]
fn every_security_event_is_an_event_of_its_class_as_ocsf_s_schema_says() {
    let schema = Schema { files: published() };
    assert_eq!(schema.file("version.json")["version"], "1.10.0");
    assert_eq!(atomos_node::security::VERSION, "1.10.0");
    assert_ne!(TABLE.len(), 0);
    for row in TABLE {
        let class = row.class;
        let file = format!("events/{}/{}.json", class.category_name, class.name);
        let definition = schema.file(&file);
        assert_eq!(definition["name"], class.name, "{file}");
        assert_eq!(definition["uid"], i64::from(class.number), "{file}");
        let category = &schema.file("categories.json")["attributes"][class.category_name];
        assert_eq!(category["uid"], i64::from(class.category), "{file}");
        assert_eq!(
            class.uid(),
            i64::from(class.category) * 1000 + i64::from(class.number)
        );
        let attributes = schema.attributes(&file);
        let at_least_one = schema.at_least_one(&file);
        // Every priority a journal says, each a severity the schema lists.
        for priority in ["0", "1", "2", "3", "4", "5", "6", "7"] {
            let record = records::record(&said(row, priority));
            let event = event(&record);
            let found = problems(&schema, (&attributes, &at_least_one), &event, "");
            assert_eq!(
                found,
                Vec::<String>::new(),
                "{row:?} at {priority}: {event:?}"
            );
            assert_eq!(event["class_uid"], class.uid(), "{row:?}");
            assert_eq!(event["category_uid"], i64::from(class.category));
            assert_eq!(event["type_uid"], class.uid() * 100 + row.activity);
            for (name, value) in [
                ("activity_id", row.activity),
                ("status_id", row.status.id()),
                (
                    "severity_id",
                    event["severity_id"].as_i64().expect("a number"),
                ),
            ] {
                assert!(
                    schema.listed(&attributes, name).contains(&value),
                    "{row:?}: {name} {value} is none of {:?}",
                    schema.listed(&attributes, name)
                );
                assert_eq!(event[name], value);
            }
            // OCSF's time is in milliseconds: the entry's own, as the
            // record's time says it in nanoseconds.
            assert_eq!(
                event["time"],
                i64::try_from(record.time_unix_nano / 1_000_000).expect("a time")
            );
        }
    }
}

#[test]
fn the_oracle_finds_an_event_that_is_none() {
    // Breakers: the checks above fail an event broken each way.
    let schema = Schema { files: published() };
    let file = "events/iam/authentication.json";
    let attributes = schema.attributes(file);
    let at_least_one = schema.at_least_one(file);
    let row = &TABLE[0];
    let whole = event(&records::record(&said(row, "6")));
    let check =
        |event: &Map<String, Json>| problems(&schema, (&attributes, &at_least_one), event, "");
    assert_eq!(check(&whole), Vec::<String>::new());
    let mut no_user = whole.clone();
    no_user.remove("user");
    assert_eq!(check(&no_user), ["user is required"]);
    let mut unnamed = whole.clone();
    unnamed.insert("user".to_owned(), Json::Object(Map::new()));
    assert_eq!(
        check(&unnamed),
        [r#"user needs one of ["account", "name", "uid"]"#]
    );
    // The class's own "at least one of": the endpoint logged on to.
    let mut nowhere = whole.clone();
    nowhere.remove("dst_endpoint");
    assert_eq!(
        check(&nowhere),
        [r#"the event needs one of ["service", "dst_endpoint"]"#]
    );
    let mut unnamed_endpoint = whole.clone();
    unnamed_endpoint.insert("dst_endpoint".to_owned(), Json::Object(Map::new()));
    let found = check(&unnamed_endpoint);
    assert!(
        found.len() == 1 && found[0].starts_with(r#"dst_endpoint needs one of ["ip", "#),
        "{found:?}"
    );
    let mut stray = whole.clone();
    stray.insert("logon_kind".to_owned(), Json::from(1));
    assert_eq!(check(&stray), ["logon_kind is no attribute of it"]);
    let mut texted = whole.clone();
    texted.insert("class_uid".to_owned(), Json::from("3002"));
    assert_eq!(check(&texted), [r#"class_uid is "3002", not of integer_t"#]);
    let mut unversioned = whole;
    unversioned["metadata"]
        .as_object_mut()
        .expect("metadata")
        .remove("version");
    assert_eq!(check(&unversioned), ["metadata.version is required"]);
    assert!(!schema.listed(&attributes, "activity_id").contains(&8));
}
