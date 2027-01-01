// SPDX-License-Identifier: Apache-2.0

//! The examples write every choice that applies and nothing the standard
//! says (docs/schema/rules.md, S-CLASS-7, D7; Q-518; roadmap M3.57): each
//! example's choices settle -- every one written where it applies, as
//! `atomos_config::choices` reads them -- and every value an example or a
//! listing of the manual writes is held to what docs/schema/fields.md says
//! its field's absence means, so that none writes the standard. The
//! reference writes the standard to teach, and is not held to it. And the
//! table is held to the code: every value it names as a field's standard is
//! the one the schema's types fill in.

mod common;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use atomos_config::error::Error;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// A file's YAML as written: maps, lists, and every scalar as its text.
enum Yaml {
    Map(Vec<(String, Yaml)>),
    List(Vec<Yaml>),
    Text(String),
}

impl<'de> Deserialize<'de> for Yaml {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Written)
    }
}

/// What reads a [`Yaml`].
struct Written;

impl<'de> Visitor<'de> for Written {
    type Value = Yaml;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("YAML")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Yaml, E> {
        Ok(Yaml::Text(value.to_string()))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Yaml, E> {
        Ok(Yaml::Text(value.to_string()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Yaml, E> {
        Ok(Yaml::Text(value.to_string()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Yaml, E> {
        Ok(Yaml::Text(value.to_string()))
    }

    fn visit_str<E>(self, value: &str) -> Result<Yaml, E> {
        Ok(Yaml::Text(value.to_owned()))
    }

    fn visit_unit<E>(self) -> Result<Yaml, E> {
        Ok(Yaml::Text(String::new()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Yaml, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Yaml::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Yaml, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        Ok(Yaml::Map(entries))
    }
}

/// Each field's default, where the table says it as one value
/// ([`common::fields::Row::one_value`]): by the file whose section it is in,
/// `image` or `project`, and its path.
fn defaults() -> BTreeMap<(String, String), String> {
    common::fields::rows()
        .into_iter()
        .filter_map(|(key, row)| row.one_value().map(str::to_owned).map(|value| (key, value)))
        .collect()
}

/// The one-value defaults of `file`'s section, by path.
fn of_file(defaults: &BTreeMap<(String, String), String>, file: &str) -> BTreeMap<String, String> {
    defaults
        .iter()
        .filter(|((section, _), _)| section == file)
        .map(|((_, path), value)| (path.clone(), value.clone()))
        .collect()
}

/// Every value `source` writes that is its field's default, as
/// `path: value`.
fn defaults_written(source: &str, defaults: &BTreeMap<String, String>) -> Vec<String> {
    fn walk(yaml: &Yaml, path: &str, defaults: &BTreeMap<String, String>, out: &mut Vec<String>) {
        match yaml {
            Yaml::Map(entries) => {
                for (key, value) in entries {
                    let below = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    walk(value, &below, defaults, out);
                }
            }
            Yaml::List(items) => {
                for item in items {
                    walk(item, path, defaults, out);
                }
            }
            Yaml::Text(text) => {
                if defaults.get(path) == Some(text) {
                    out.push(format!("{path}: {text}"));
                }
            }
        }
    }
    let yaml: Yaml = atomos_yaml::read(source).expect("an example is YAML");
    let mut out = Vec::new();
    walk(&yaml, "", defaults, &mut out);
    out
}

/// Every YAML file under `directory`, its subdirectories included.
fn yaml_under(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("readable").flatten() {
        let path = entry.path();
        if path.is_dir() {
            yaml_under(&path, found);
        } else if path.extension().is_some_and(|ending| ending == "yaml") {
            found.push(path);
        }
    }
}

/// Which section of the table holds what `path` writes: a project file's or
/// a machine's.
fn file_of(path: &Path) -> &'static str {
    if path
        .file_name()
        .is_some_and(|name| name == "atomos.project.yaml")
    {
        "project"
    } else {
        "image"
    }
}

/// The choices of the project whose file is `path`, shown as `shown`, and of
/// every image file of it, as `validate` reads them.
fn settled(path: &Path, shown: &str) -> Result<atomos_config::choices::Settled, Error> {
    let directory = path.parent().expect("a directory");
    let source = std::fs::read_to_string(path).expect("readable");
    let resolved = common::variables::project(directory, shown, &source)?;
    let mut read = Vec::new();
    for entry in &resolved.project.machines {
        let display = Path::new(shown)
            .with_file_name(entry.file())
            .display()
            .to_string();
        let source = std::fs::read_to_string(directory.join(entry.file())).expect("the image file");
        read.push((
            entry,
            display.clone(),
            common::variables::machine(directory, &display, &source, &resolved)?,
        ));
    }
    atomos_config::choices::settle(&resolved.project, shown, &read)
}

/// Every example writes every choice that applies, each in its home
/// (Q-518): `atomos_config::choices` says every choice not written where
/// it applies, and settles none of an example.
///
/// Verifies: S-CLASS-16. Technique: exhaustive. Oracle: reference.
#[test]
fn every_example_writes_every_choice_that_applies() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut examples: Vec<PathBuf> = std::fs::read_dir(here.join("../../examples"))
        .expect("the examples")
        .flatten()
        .map(|entry| entry.path().join(atomos_config::project::FILE))
        .filter(|path| path.is_file())
        .collect();
    examples.sort();
    assert!(examples.len() >= 6, "the examples are found: {examples:?}");
    for path in examples {
        let shown = path.strip_prefix(here.join("../../examples")).map_or_else(
            |_| path.display().to_string(),
            |within| format!("examples/{}", within.display()),
        );
        let settled = settled(&path, &shown)
            .unwrap_or_else(|error| panic!("{shown}: {}", atomos_error::said(&error)));
        assert!(!settled.machines.is_empty(), "{shown}");
    }
}

/// No example writes what atomos's standard says (D7: the standard is
/// written only to depart from it), by the table of fields' one-value
/// standards, itself held to the schema below: every value of every
/// example and listing.
///
/// Verifies: S-CLASS-7. Technique: exhaustive. Oracle: reference.
#[test]
fn no_example_writes_the_standard() {
    let defaults = defaults();
    let machine = of_file(&defaults, "image");
    // The table names one value for the fields a file most often repeats.
    assert_eq!(
        machine.get("networks.role").map(String::as_str),
        Some("consumer")
    );
    // A choice and a fact have none: each is written where it applies, the
    // recommended value as much as another (decision 0100). And a default
    // said in words alone is none.
    for path in ["target", "bonds.mode", "dns.tls_name"] {
        assert_eq!(machine.get(path), None, "{path}");
    }
    // A line that writes one is found, where it is nested and in a list.
    assert_eq!(
        defaults_written(
            "networks:\n  - network: lan\n    role: consumer\n  - network: wan\n    role: \
             provider\ntarget: vm\n",
            &machine
        ),
        ["networks.role: consumer"]
    );
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    yaml_under(&here.join("../../examples"), &mut found);
    let examples = found.len();
    // The manual's listings, but those it shows refused.
    let mut listings = Vec::new();
    yaml_under(&here.join("../../manual/listings"), &mut listings);
    let listed = listings.len();
    found.extend(
        listings
            .into_iter()
            .filter(|path| !path.components().any(|part| part.as_os_str() == "refused")),
    );
    found.sort();
    assert!(examples >= 10, "the examples are found: {found:?}");
    assert!(listed >= 2, "the manual's listings are found");
    let written: Vec<String> = found
        .iter()
        .flat_map(|path| {
            let source = std::fs::read_to_string(path).expect("readable");
            defaults_written(&source, &of_file(&defaults, file_of(path)))
                .into_iter()
                .map(move |line| format!("{}: {line}", path.display()))
        })
        .collect();
    assert!(
        written.is_empty(),
        "an example writes what leaving it out says:\n{}",
        written.join("\n")
    );
}

/// `text`, read as the block of the type `T`, as a file writes it.
fn block<T: for<'de> Deserialize<'de>>(text: &str) -> T {
    atomos_yaml::read(text)
        .unwrap_or_else(|error| panic!("{text:?} reads: {}", atomos_error::said(&error)))
}

/// A value's word as a file writes it: its variant, in lower case.
fn word(value: impl fmt::Debug) -> String {
    format!("{value:?}").to_ascii_lowercase()
}

/// A table of defaults by file and path, as [`the_schema_s_defaults`] makes it.
type Defaults = BTreeMap<(String, String), String>;

/// Said in `out`: `path` of `file` defaults to `value`.
fn default_of(out: &mut Defaults, file: &str, path: &str, value: String) {
    out.insert((file.to_owned(), path.to_owned()), value);
}

/// What the schema's types fill in for each field the table names one
/// default for, by the table's file and path: each read from a block that
/// leaves the field out, or the constant the type falls back to.
fn the_schema_s_defaults() -> Defaults {
    let mut out = Defaults::new();
    of_either_file(&mut out);
    of_a_machine_s_blocks(&mut out);
    of_a_machine_s_own(&mut out);
    of_the_project(&mut out);
    out
}

/// What a field both files write defaults to.
fn of_either_file(out: &mut Defaults) {
    use atomos_config::schema;
    let test: schema::operator_tests::Test = block("name: t\nresolves: example.com\n");
    let placed: schema::operator_tests::TestFile = block("from: a\nto: /srv/b\n");
    let stepped: schema::operator_tests::Test =
        block("name: t\nsteps:\n  - resolves: example.com\n");
    let step = stepped.checks().swap_remove(0).into_owned();
    for file in ["image", "project"] {
        default_of(
            out,
            file,
            "tests.files.owner",
            placed.owner_or_default().to_owned(),
        );
        default_of(
            out,
            file,
            "tests.authenticated",
            test.authenticated().to_string(),
        );
        default_of(out, file, "tests.holds", (!test.negated()).to_string());
        default_of(
            out,
            file,
            "tests.method",
            test.method_or_default().to_owned(),
        );
        default_of(
            out,
            file,
            "tests.status",
            test.status_or_default().to_string(),
        );
        default_of(
            out,
            file,
            "tests.timeout",
            format!("{}s", test.timeout_seconds()),
        );
        default_of(
            out,
            file,
            "variables.timeout",
            format!("{}s", schema::variables::PATIENCE),
        );
        // A step's are the check's it reads as (decision 0277 §3).
        default_of(
            out,
            file,
            "tests.steps.files.owner",
            placed.owner_or_default().to_owned(),
        );
        default_of(
            out,
            file,
            "tests.steps.authenticated",
            step.authenticated().to_string(),
        );
        default_of(
            out,
            file,
            "tests.steps.holds",
            (!step.negated()).to_string(),
        );
        default_of(
            out,
            file,
            "tests.steps.method",
            step.method_or_default().to_owned(),
        );
        default_of(
            out,
            file,
            "tests.steps.status",
            step.status_or_default().to_string(),
        );
        default_of(
            out,
            file,
            "tests.steps.timeout",
            format!("{}s", step.timeout_seconds()),
        );
    }
}

/// What the fields of a machine's blocks default to.
fn of_a_machine_s_blocks(out: &mut Defaults) {
    use atomos_config::schema::{self, dns};
    let m = "image";
    let file: schema::FileCopy = block("from: a\nto: /b\n");
    let resolvers: dns::Dns = block("upstream: [9.9.9.9, 149.112.112.112]\n");
    default_of(out, m, "dns.dnssec", resolvers.validates().to_string());
    default_of(out, m, "files.group", file.group_or_default().to_owned());
    default_of(out, m, "files.owner", file.owner_or_default().to_owned());
    default_of(out, m, "files.recursive", file.is_recursive().to_string());
    let pool: schema::storage::Pool =
        block("name: data\ndisks: 1\ndatasets:\n  - name: srv\n    path: /srv\n");
    default_of(out, m, "pools.encrypted", pool.is_encrypted().to_string());
    default_of(out, m, "pools.external", pool.is_external().to_string());
    // A service's memory, where it says none: what its unit is throttled
    // above, written as the field takes a size.
    let service: schema::services::Service = block("name: web\ncommand: [/usr/bin/web]\n");
    default_of(
        out,
        m,
        "services.memory_needed",
        std::num::NonZeroU64::new(service.bounds().0)
            .map(schema::units::Size::of_bytes)
            .expect("a service's memory is some")
            .to_string(),
    );
    // A session's renewal, where its block writes none: the span the
    // machine learns, as the plan says it (Q-588).
    let session: schema::networks::Pppoe = block("username: isp\npassword: vault:isp\n");
    default_of(
        out,
        m,
        "networks.pppoe.renewal",
        session.renewal().to_string(),
    );
}

/// What a machine's own top-level fields and attachments default to.
fn of_a_machine_s_own(out: &mut Defaults) {
    use atomos_config::project::Attachment;
    let m = "image";
    let attachment: Attachment = block("network: lan\n");
    default_of(out, m, "networks.role", word(attachment.role().value));
}

/// What the project file's fields default to.
fn of_the_project(out: &mut Defaults) {
    use atomos_config::schema;
    let p = "project";
    // A link's port is led to by its name, no one value: its row says so.
    default_of(
        out,
        p,
        "networks.wireguard.port",
        schema::wireguard::DEFAULT_PORT.to_string(),
    );
    // A network's ceilings, where it says none: what every client may.
    default_of(
        out,
        p,
        "networks.connections.concurrent",
        schema::firewall::CONCURRENT.to_string(),
    );
    default_of(
        out,
        p,
        "networks.connections.new",
        format!("{}/s", schema::firewall::PER_SECOND),
    );
    // A network's isolation, where it writes none: its clients kept apart
    // (Q-492), read from a network its provider runs.
    default_of(
        out,
        p,
        "networks.isolation",
        word(providing_lan("").networks[0].isolation_or_default()),
    );
    let administrator: schema::administrators::Administrator =
        block("name: ada\nmail: ada@example.org\nkey: k\ncreated: d\nexpires: d\n");
    default_of(
        out,
        p,
        "administrators.external",
        administrator.is_external().to_string(),
    );
}

#[test]
fn the_table_s_defaults_are_the_schema_s() {
    let table = defaults();
    let schema = the_schema_s_defaults();
    // Each one-value default of the table is held to the schema's, and each
    // the schema is asked for is one of the table's: a row added with one
    // value is a row this test is told how to ask the schema for.
    let unheld: Vec<_> = table
        .keys()
        .filter(|key| !schema.contains_key(*key))
        .collect();
    assert!(
        unheld.is_empty(),
        "the table names a default nothing here holds: {unheld:?}"
    );
    let unsaid: Vec<_> = schema
        .keys()
        .filter(|key| !table.contains_key(*key))
        .collect();
    assert!(
        unsaid.is_empty(),
        "the table no longer names one value for {unsaid:?}"
    );
    let differ: Vec<String> = table
        .iter()
        .filter(|(key, value)| schema.get(*key) != Some(*value))
        .map(|((file, path), value)| {
            format!(
                "{file}: {path}: the table says {value}, the schema {:?}",
                schema[&(file.clone(), path.clone())]
            )
        })
        .collect();
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// The table's row for `path`, of the project file's section, without its
/// path: `| <kind> | <absent> |`.
fn table_row(path: &str) -> String {
    let rows = common::fields::rows();
    let row = rows
        .get(&("project".to_owned(), path.to_owned()))
        .unwrap_or_else(|| panic!("no row for {path}"));
    format!("| {} | {} |", row.kind, row.absent)
}

/// The one machine `gw` of a project, providing `lan`, whose declaration
/// ends with `lan` -- a field or none -- assembled.
fn providing_lan(lan: &str) -> atomos_config::schema::Config {
    atomos_config::recommended::assembled(
        atomos_config::project::FILE,
        &format!(
            "name: gw\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\n{lan}domain: home.arpa\nmachines:\n  - name: gw\n    instances: one\n"
        ),
        &[(
            "gw",
            "gw.atomos.yaml",
            "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
        )],
    )
    .unwrap_or_else(|error| panic!("it assembles: {}", atomos_error::said(&error)))
    .remove(0)
}

#[test]
fn a_network_s_subdomain_is_derived_as_its_row_says() {
    // No one word, so not among the table's one-value defaults: its row
    // names the derivation, and the schema derives it so -- the network's
    // name where its provider hands addresses out, none where it does not.
    let own = |lan: &str| {
        providing_lan(lan).networks[0]
            .own_subdomain()
            .map(|subdomain| subdomain.value.clone())
    };
    assert_eq!(
        own("    dhcp: 192.168.10.100-192.168.10.200\n").as_deref(),
        Some("lan")
    );
    assert_eq!(own(""), None);
    let row = table_row("networks.subdomain");
    assert!(
        row.contains("| consequence | the network's name, where its provider hands addresses out")
            && row.contains("none where it hands none out"),
        "{row}"
    );
}

#[test]
fn a_network_keeps_its_clients_apart_unless_it_says_none_as_its_row_says() {
    // Q-492: the standard, `clients`, is the one value the table's row names
    // as the default, and the row says it is turned away when written --
    // held here against the reading of an absent field.
    use atomos_config::schema::networks::Isolation;
    assert_eq!(
        providing_lan("").networks[0].isolation_or_default(),
        Isolation::Clients
    );
    assert_eq!(
        providing_lan("    isolation: none\n").networks[0].isolation_or_default(),
        Isolation::None
    );
    let row = table_row("networks.isolation");
    assert!(row.contains("| standard | clients, the standard"), "{row}");
    assert!(row.contains("is turned away"), "{row}");
}
