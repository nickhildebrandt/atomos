// SPDX-License-Identifier: Apache-2.0

//! The examples write no default (docs/schema/rules.md, D7): every value an
//! example or a listing of the manual writes is held to what
//! docs/schema/fields.md says its field's absence means, and one that is that
//! default is a line the file need not have. The reference writes defaults to
//! teach, and is not held to it. And the table is held to the code: every
//! default it names as one value is the one the schema's types fill in.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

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

/// What the table calls each file's section.
const SECTIONS: [(&str, &str); 2] = [
    ("## A machine's file", "machine"),
    ("## The project file", "project"),
];

/// Each field's default, where the table says it as one value -- `consumer`,
/// `true`, `1d` -- before any word about it: by the file whose section it is
/// in, `machine` or `project`, and its path. A default said in words -- a
/// derivation, "none" -- is not a value a file can write.
fn defaults() -> BTreeMap<(String, String), String> {
    let table = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/fields.md"),
    )
    .expect("the table of the fields");
    let mut file = None;
    let mut out = BTreeMap::new();
    for line in table.lines() {
        if line.starts_with("## ") {
            file = SECTIONS
                .iter()
                .find(|(heading, _)| line.trim() == *heading)
                .map(|(_, file)| *file);
            continue;
        }
        let Some(file) = file else { continue };
        let Some(mut cells) = line.strip_prefix("| `").map(|row| row.splitn(3, " | ")) else {
            continue;
        };
        let (Some(path), Some(_kind), Some(absent)) = (cells.next(), cells.next(), cells.next())
        else {
            continue;
        };
        let Some(path) = path.strip_suffix('`') else {
            continue;
        };
        let absent = absent.trim_end_matches(" |");
        let value = absent
            .split([',', ';', ':'])
            .next()
            .unwrap_or_default()
            .trim();
        let a_value = !value.is_empty()
            && !value.contains([' ', '<', '`'])
            && !["none", "derived", "nothing", "nobody", "nowhere"].contains(&value)
            && !value.to_ascii_lowercase().starts_with("refused");
        if a_value {
            out.insert((file.to_owned(), path.to_owned()), value.to_owned());
        }
    }
    out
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
    let yaml: Yaml = serde_saphyr::from_str(source).expect("an example is YAML");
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
        "machine"
    }
}

#[test]
fn no_example_writes_a_default() {
    let defaults = defaults();
    let machine = of_file(&defaults, "machine");
    // The table names one value for the fields a file most often repeats.
    for (path, value) in [
        ("networks.role", "consumer"),
        ("pools.mirrored", "true"),
        ("target", "installation"),
        ("postgres.clients.databases.access", "read"),
    ] {
        assert_eq!(machine.get(path).map(String::as_str), Some(value), "{path}");
    }
    // A default said with words after it is the value before them, and one
    // said in words alone is none.
    assert_eq!(machine.get("bonds.mode").map(String::as_str), Some("lacp"));
    assert_eq!(machine.get("dns.tls_name"), None);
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
    serde_saphyr::from_str(text)
        .unwrap_or_else(|error| panic!("{text:?} reads: {}", atomos_journal::said(&error)))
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
    for file in ["machine", "project"] {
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
    }
}

/// What the fields of a machine's blocks default to.
fn of_a_machine_s_blocks(out: &mut Defaults) {
    use atomos_config::schema::{self, bonds, dns, dyndns, firewall, journal};
    let m = "machine";
    let file: schema::FileCopy = block("from: a\nto: /b\n");
    let bond: bonds::Bond = block("name: uplink\nsockets: [eth0, eth1]\n");
    default_of(
        out,
        m,
        "bonds.mode",
        bond.mode_or_default().word().to_owned(),
    );
    let resolvers: dns::Dns = block("upstream: [9.9.9.9, 149.112.112.112]\n");
    default_of(out, m, "dns.dnssec", resolvers.validates().to_string());
    default_of(out, m, "dyndns.every", format!("{}min", dyndns::EVERY / 60));
    default_of(out, m, "files.group", file.group_or_default().to_owned());
    default_of(out, m, "files.owner", file.owner_or_default().to_owned());
    default_of(out, m, "files.recursive", file.is_recursive().to_string());
    default_of(
        out,
        m,
        "files.replaces_atomos",
        file.replaces_atomos().to_string(),
    );
    default_of(
        out,
        m,
        "firewall.client_groups.connections.concurrent",
        firewall::CONCURRENT.to_string(),
    );
    default_of(
        out,
        m,
        "firewall.client_groups.connections.new",
        format!("{}/s", firewall::PER_SECOND),
    );
    default_of(out, m, "journal.keep", format!("{}d", journal::KEEP));
    let kiosk: schema::kiosk::Kiosk = block("user: kiosk\nurl: https://example.com/\n");
    default_of(out, m, "kiosk.display", word(kiosk.display_or_default()));
    let pool: schema::storage::Pool =
        block("name: data\ndisks: 1\ndatasets:\n  - name: srv\n    path: /srv\n");
    default_of(out, m, "pools.encrypted", pool.is_encrypted().to_string());
    default_of(out, m, "pools.external", pool.is_external().to_string());
    default_of(out, m, "pools.mirrored", pool.mirrored.value.to_string());
    let account: schema::User = block("name: ada\n");
    default_of(out, m, "users.service", account.is_a_service().to_string());
    default_of(out, m, "users.shell", account.shell_or_default().to_owned());
    of_postgres(out);
}

/// What the fields of a machine's `postgres` block default to.
fn of_postgres(out: &mut Defaults) {
    use atomos_config::schema::postgres;
    let m = "machine";
    let postgres: postgres::Postgres = block("databases:\n  - name: notes\n");
    let database_use: postgres::UsedDatabase = block("database: notes\n");
    default_of(
        out,
        m,
        "postgres.clients.databases.access",
        if database_use.writes() {
            "write"
        } else {
            "read"
        }
        .to_owned(),
    );
    let connections: postgres::Concurrency = block("{}\n");
    default_of(
        out,
        m,
        "postgres.connections.concurrent",
        connections.concurrent.to_string(),
    );
    let unlimited =
        |limit: Option<u64>| limit.map_or_else(|| "unlimited".to_owned(), |ms| format!("{ms}ms"));
    default_of(
        out,
        m,
        "postgres.logged_after",
        unlimited(postgres.logged_after()),
    );
    default_of(out, m, "postgres.timeout", unlimited(postgres.timeout()));
    default_of(out, m, "postgres.memory", postgres.memory().to_string());
}

/// What a machine's own top-level fields and attachments default to.
fn of_a_machine_s_own(out: &mut Defaults) {
    use atomos_config::project::{self, Attachment};
    use atomos_config::schema;
    let m = "machine";
    let alone = project::alone("gw.atomos.yaml", "gw", "").expect("a machine of nothing");
    default_of(out, m, "keyboard", schema::DEFAULT_KEYBOARD.to_owned());
    default_of(out, m, "locale", schema::DEFAULT_LOCALE.to_owned());
    let attachment: Attachment = block("network: lan\n");
    default_of(out, m, "networks.role", word(attachment.role().value));
    default_of(
        out,
        m,
        "outputs",
        schema::DEFAULT_OUTPUT[0].word().to_owned(),
    );
    default_of(out, m, "sleep", word(alone.sleep_or_default()));
    default_of(
        out,
        m,
        "target",
        alone.target_or_default().word().to_owned(),
    );
}

/// What the project file's fields default to.
fn of_the_project(out: &mut Defaults) {
    use atomos_config::schema;
    let peer: schema::wireguard::Peer = block("name: phone\naddress: 10.0.0.2\nkey: generate\n");
    let p = "project";
    let port = schema::wireguard::DEFAULT_PORT.to_string();
    default_of(out, p, "links.port", port.clone());
    default_of(out, p, "networks.wireguard.port", port);
    default_of(
        out,
        p,
        "networks.wireguard.peers.tunnel",
        if peer.whole_tunnel() { "full" } else { "split" }.to_owned(),
    );
    let dns: schema::dns::ProjectDns = block("{}\n");
    default_of(out, p, "dns.threat_protection", dns.protects().to_string());
    let firewall: schema::firewall::ProjectFirewall = block("{}\n");
    default_of(
        out,
        p,
        "firewall.threat_protection",
        firewall.protects().to_string(),
    );
    let backup: schema::backup::Settings = block("{}\n");
    default_of(out, p, "backup.every", format!("{}d", backup.days()));
    default_of(out, p, "backup.keep", format!("{}d", backup.kept()));
    let alone =
        atomos_config::project::alone("gw.atomos.yaml", "gw", "").expect("a machine of nothing");
    default_of(out, p, "use", alone.usage().word().to_owned());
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

/// The table's row for `path`, of the project file's section.
fn table_row(path: &str) -> String {
    let table = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/fields.md"),
    )
    .expect("the table of the fields");
    let project = table
        .split_once("## The project file")
        .map_or("", |(_, project)| project);
    project
        .lines()
        .find(|line| line.starts_with(&format!("| `{path}` |")))
        .unwrap_or_else(|| panic!("no row for {path}"))
        .to_owned()
}

/// The one machine `gw` of a project, providing `lan`, whose declaration
/// ends with `lan` -- a field or none -- assembled.
fn providing_lan(lan: &str) -> atomos_config::schema::Config {
    use atomos_config::project;
    let read = project::read(
        project::FILE,
        &format!(
            "name: gw\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\n{lan}domain: home.arpa\nmachines:\n  - name: gw\n    instances: one\n"
        ),
    )
    .expect("the project reads");
    let machine = project::machine(
        "gw.atomos.yaml",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    )
    .expect("the machine reads");
    project::assemble_every(
        &read,
        project::FILE,
        vec![(&read.machines[0], "gw.atomos.yaml".to_owned(), machine)],
    )
    .expect("it assembles")
    .remove(0)
    .2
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
        row.contains("| derived | the network's name, where its provider hands addresses out")
            && row.contains("none where it hands none out"),
        "{row}"
    );
}

#[test]
fn a_network_isolates_nothing_unless_it_says_so_as_its_row_says() {
    // Its default is the word `none`, which the table's one-value defaults
    // leave out, as there it is most often no value at all: held here.
    use atomos_config::schema::networks::Isolation;
    assert_eq!(
        providing_lan("").networks[0].isolation_or_default(),
        Isolation::None
    );
    assert_eq!(
        providing_lan("    isolation: clients\n").networks[0].isolation_or_default(),
        Isolation::Clients
    );
    let row = table_row("networks.isolation");
    assert!(row.contains("| choice | none: "), "{row}");
}
