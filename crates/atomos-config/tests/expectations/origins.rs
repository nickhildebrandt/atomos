// SPDX-License-Identifier: Apache-2.0

//! Every claim's origin is the place its value is written at -- its line and
//! its column, in the file it names -- and is said so, as every error of a
//! configuration names a place (CONTRIBUTING §6: file, line and column;
//! docs/boot/testd.md, "origin").

use std::collections::BTreeMap;
use std::path::Path;

use atomos_config::error::Location;
use atomos_config::expectations::{Origin, derive};
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::secret_floor::SecretField;

use super::common::variables;

/// One machine, assembled: where it is, its project's text, its own file's
/// text, and the configuration.
struct Assembled {
    at: String,
    project: String,
    own: String,
    config: Config,
}

/// Every machine of the reference project (`docs/schema/reference`, which
/// writes every field) and of each example project, assembled as
/// `atomos validate` assembles it.
fn every_documented_machine() -> Vec<Assembled> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut directories = vec![here.join("../../docs/schema/reference")];
    let mut examples: Vec<_> = std::fs::read_dir(here.join("../../examples"))
        .expect("the examples")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join(project::FILE).is_file())
        .collect();
    examples.sort();
    directories.extend(examples);
    let mut found = Vec::new();
    for directory in directories {
        let text = std::fs::read_to_string(directory.join(project::FILE)).expect("readable");
        // Read with its variables, as `atomos validate` reads it.
        let read = variables::project(&directory, project::FILE, &text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut owns = BTreeMap::new();
        let files = read
            .project
            .machines
            .iter()
            .map(|entry| {
                let own = std::fs::read_to_string(directory.join(entry.file())).expect("readable");
                let machine = variables::machine(&directory, &entry.file(), &own, &read)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                owns.insert(entry.file(), own);
                (entry, entry.file(), machine)
            })
            .collect();
        for (_, file, config) in project::assemble_every(&read.project, project::FILE, files)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        {
            found.push(Assembled {
                at: format!("{}/{file}", directory.display()),
                project: text.clone(),
                own: owns.remove(&file).expect("its own file"),
                config,
            });
        }
    }
    found
}

/// The key the value at `place` in `text` is written under, where a value
/// starts there: the last `key:` before it on its line -- `hostname: gw`,
/// `reachable_from: [a, b]`, `{name: a, address: b}` -- or, where nothing but
/// its indentation and a list's dash stands before it, the key of the
/// nearest line above that it is indented under. `None` where no value
/// starts at the place.
fn key_of(text: &str, place: Location) -> Option<String> {
    let index = |counted: u64| {
        counted
            .checked_sub(1)
            .and_then(|at| usize::try_from(at).ok())
    };
    let (line, column) = (index(place.line)?, index(place.column)?);
    let lines: Vec<&str> = text.lines().collect();
    let chars: Vec<char> = lines.get(line)?.chars().collect();
    if chars.get(column).is_none_or(|first| first.is_whitespace()) {
        return None;
    }
    let before: String = chars[..column].iter().collect();
    if let Some(key) = last_key(&before) {
        return Some(key);
    }
    // A block list's item or a mapping's first key: the key above it, on
    // the nearest line indented less -- or as much, where it is an item of a
    // list written at its key's indentation.
    let indent = |text: &str| text.len() - text.trim_start().len();
    let own = indent(lines[line]);
    let item = lines[line].trim_start().starts_with('-');
    lines[..line]
        .iter()
        .rev()
        .filter(|above| !above.trim().is_empty() && !above.trim_start().starts_with('#'))
        .find(|above| {
            indent(above) < own
                || (item && indent(above) == own && !above.trim_start().starts_with('-'))
        })
        .and_then(|above| last_key(above.trim_end()))
}

/// The last `key:` in `text` that a space or the end follows.
fn last_key(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = None;
    for (at, colon) in chars.iter().enumerate() {
        if *colon != ':' || chars.get(at + 1).is_some_and(|next| !next.is_whitespace()) {
            continue;
        }
        let start = chars[..at]
            .iter()
            .rposition(|c| !(c.is_ascii_alphanumeric() || *c == '_'))
            .map_or(0, |before| before + 1);
        if start < at {
            found = Some(chars[start..at].iter().collect());
        }
    }
    found
}

/// Whether `place` in `text` is the value of `field`: a value starts there,
/// under the key `field` ends with.
fn is_the_value_of(text: &str, place: Location, field: &str) -> bool {
    let last = field.rsplit('.').next().unwrap_or(field);
    key_of(text, place).is_some_and(|key| key == last)
}

/// Whether `place` in `text` stands for `field` where the file does not
/// write it: the value of the first entry of the mapping that decides it --
/// a list's item, `- network: fibre` for its network's unwritten `role`, or
/// a block within one, `pppoe:` for the address its session gives -- a
/// mapping that writes no key `field` ends with, under a key that is one of
/// `field`'s.
fn stands_for_its_item(text: &str, place: Location, field: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let Some((line, key_column, item)) = entry_at(&lines, place) else {
        return false;
    };
    let indent = |text: &str| text.len() - text.trim_start().len();
    let meaningful = |text: &&&str| !text.trim().is_empty() && !text.trim_start().starts_with('#');
    // The first entry of its mapping: an item's, or one no key of the same
    // indentation comes before.
    let first = item
        || lines[..line]
            .iter()
            .rev()
            .filter(meaningful)
            .find(|above| indent(above) <= key_column)
            .is_some_and(|above| indent(above) < key_column);
    // The keys the mapping writes: its own, and those at its indentation
    // down to the first line indented less.
    let mut written = vec![
        lines[line][key_column..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>(),
    ];
    for below in lines[line + 1..].iter().filter(meaningful) {
        if indent(below) < key_column {
            break;
        }
        if indent(below) == key_column {
            written.extend(last_key(below.trim_end()));
        }
    }
    // The keys it is under, nearest first: a line indented less each, an
    // item's dash stepped over to the key of its list.
    let mut under = Vec::new();
    let (mut threshold, mut level) = if item {
        (indent(lines[line]), true)
    } else {
        (key_column, false)
    };
    for above in lines[..line].iter().rev().filter(meaningful) {
        let (at, content) = (indent(above), above.trim_start());
        if at < threshold || (level && at == threshold && !content.starts_with('-')) {
            if content.starts_with('-') {
                (threshold, level) = (at, true);
                continue;
            }
            under.extend(last_key(content.trim_end()));
            (threshold, level) = (at, false);
        }
    }
    let last = field.rsplit('.').next().unwrap_or(field);
    first
        && !written.iter().any(|key| key == last)
        && field
            .split('.')
            .any(|segment| under.iter().any(|key| key == segment))
}

/// The entry whose value starts at `place`, written as a block mapping's
/// `key: value` or a list item's `- key: value`: its line, its key's column
/// from 0, and whether it begins an item.
fn entry_at(lines: &[&str], place: Location) -> Option<(usize, usize, bool)> {
    let line = usize::try_from(place.line.checked_sub(1)?).ok()?;
    let column = usize::try_from(place.column.checked_sub(1)?).ok()?;
    let text = lines.get(line)?;
    let before = text.get(..column)?;
    let trimmed = before.trim_start();
    let (item, entry) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed),
    };
    let key = entry.trim_end().strip_suffix(':')?;
    (!key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| (line, before.len() - entry.len(), item))
}

#[test]
fn every_origin_of_every_claim_is_read_back_as_it_was_said() {
    // Property over every claim of every machine the documentation and the
    // examples build, written or defaulted: what the claims file carries is
    // read back by `Origin`'s one reader to the origin itself -- no field
    // atomos names an origin by holds what its saying cannot (a colon, a
    // comma, a space).
    let mut unread = Vec::new();
    for machine in every_documented_machine() {
        for claim in derive(&machine.config) {
            let said = claim.origin.to_string();
            if said.parse::<Origin>().as_ref() != Ok(&claim.origin) {
                unread.push(format!("{}: {} [{said}]", machine.at, claim.id));
            }
        }
    }
    assert!(unread.is_empty(), "{}", unread.join("\n"));
}

#[test]
fn every_written_origin_is_the_value_of_its_field_in_the_file_it_names() {
    // Property over every claim of every machine the documentation and the
    // examples build: a place said is, in the file the origin names -- the
    // project's where it says so, else the machine's own -- where the value
    // of the field it names starts, under that field's key; a column from
    // another field's value on the same line is under another key. It is
    // rendered `<file: >field:line:column`.
    let mut areas: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut misplaced = Vec::new();
    for machine in every_documented_machine() {
        let file_name = machine.at.rsplit('/').next().unwrap_or_default().to_owned();
        for claim in derive(&machine.config) {
            let origin = &claim.origin;
            let Some(place) = origin.place() else {
                continue;
            };
            let (file, text) = if origin.in_project() {
                (format!("{}: ", project::FILE), &machine.project)
            } else {
                (String::new(), &machine.own)
            };
            if !is_the_value_of(text, place, origin.field())
                && !stands_for_its_item(text, place, origin.field())
            {
                misplaced.push(format!(
                    "{}: {} from {origin}, under {:?}",
                    machine.at,
                    claim.id,
                    key_of(text, place)
                ));
            }
            for (field, also) in origin.also() {
                if !is_the_value_of(&machine.own, *also, field) {
                    misplaced.push(format!("{}: {} with {field}:{also}", machine.at, claim.id));
                }
            }
            let rendered = origin.to_string();
            let said = format!("{file}{}:{}:{}", origin.field(), place.line, place.column);
            assert!(rendered.starts_with(&said), "{rendered} for {said}");
            let area = claim.id.split(':').next().unwrap_or_default().to_owned();
            areas
                .entry(area)
                .or_insert_with(|| (format!("{file_name} {}", claim.id), rendered));
        }
    }
    assert!(
        misplaced.is_empty(),
        "origins not at their field's value in the file they name: {misplaced:#?}"
    );
    // One claim of each area, the first the reference project and the
    // examples derive with a place, said exactly: its file, field, line and
    // column, as `docs/boot/testd.md` specifies the origin.
    let said: Vec<(&str, &str, &str)> = areas
        .iter()
        .map(|(area, (claim, rendered))| (area.as_str(), claim.as_str(), rendered.as_str()))
        .collect();
    assert_eq!(said, EVERY_AREA);
}

#[test]
fn every_secret_is_said_at_its_value_in_the_file_it_is_written_in() {
    // Property over every reference to a secret of every machine the
    // documentation and the examples build: `Config::place_of` names the
    // file its value is written in -- the project's where the machine takes
    // it from there -- and the field's key there. A reference written as
    // one, `vault:<entry>`, is that text at the place.
    let mut wrong = Vec::new();
    let mut written = 0;
    for machine in every_documented_machine() {
        for reference in machine.config.references() {
            let place = machine.config.place_of(reference.field, reference.at);
            let Some(at) = place.place() else {
                wrong.push(format!("{}: {place} for {}", machine.at, reference.entry));
                continue;
            };
            let text = if place.in_project() {
                &machine.project
            } else {
                &machine.own
            };
            let at_the_value = if written_as_a_reference(reference.field) {
                written += 1;
                let index = |counted: u64| usize::try_from(counted.saturating_sub(1)).ok();
                text.lines()
                    .nth(index(at.line).unwrap_or(usize::MAX))
                    .and_then(|line| {
                        line.chars()
                            .skip(index(at.column).unwrap_or(usize::MAX))
                            .collect::<String>()
                            .strip_prefix(&format!("vault:{}", reference.entry))
                            .map(str::to_owned)
                    })
                    .is_some()
            } else {
                is_the_value_of(text, at, place.field())
                    || stands_for_its_item(text, at, place.field())
            };
            if !at_the_value {
                wrong.push(format!("{}: {place} for {}", machine.at, reference.entry));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "secrets said elsewhere than written: {wrong:#?}"
    );
    assert!(written > 0, "no reference written out was asked");
}

#[test]
fn the_key_a_value_is_written_under_is_found_on_its_line_or_above_it() {
    // Example-based, each form a value is written in: a key and its value,
    // a flow list, a flow mapping, a block list at and below its key's
    // indentation, a mapping below its key; and a place where no value
    // starts.
    let text = "hostname: gw\nssh:\n  reachable_from: [a, b]\npeers: [{name: p, address: q}]\nlist:\n- one\nnested:\n    - two\nblock:\n  first: 1\n";
    let at = |line, column| Location { line, column };
    assert_eq!(key_of(text, at(1, 11)).as_deref(), Some("hostname"));
    assert_eq!(key_of(text, at(3, 23)).as_deref(), Some("reachable_from"));
    assert_eq!(key_of(text, at(4, 16)).as_deref(), Some("name"));
    assert_eq!(key_of(text, at(4, 28)).as_deref(), Some("address"));
    assert_eq!(key_of(text, at(6, 3)).as_deref(), Some("list"));
    assert_eq!(key_of(text, at(8, 7)).as_deref(), Some("nested"));
    assert_eq!(key_of(text, at(10, 3)).as_deref(), Some("block"));
    assert_eq!(key_of(text, at(1, 10)), None, "a space");
    assert!(
        !is_the_value_of(text, at(4, 28), "peers.name"),
        "another field's value"
    );
}

#[test]
fn an_unwritten_field_is_said_at_the_first_entry_of_what_decides_it_and_nowhere_else() {
    // Partition of the places a field the file does not write may be said
    // at: an item's first entry, a block's first entry within an item -- and
    // not an entry after the first, not an item that writes the field, not
    // an item under another key.
    let text = "networks:\n  - network: fibre\n    pppoe:\n      username: isp\n      password: vault:x\n  - network: lan\n    role: provider\nusers:\n  - user: ada\n";
    let at = |line, column| Location { line, column };
    assert!(
        stands_for_its_item(text, at(2, 14), "networks.role"),
        "an item"
    );
    assert!(
        stands_for_its_item(text, at(4, 17), "networks.address"),
        "a block in one"
    );
    assert!(
        !stands_for_its_item(text, at(5, 17), "networks.address"),
        "not its first entry"
    );
    assert!(
        !stands_for_its_item(text, at(6, 14), "networks.role"),
        "the item writes it"
    );
    assert!(
        !stands_for_its_item(text, at(9, 11), "networks.role"),
        "another list"
    );
    assert!(
        stands_for_its_item(text, at(9, 11), "ssh.users"),
        "a field of its list"
    );
}

/// Whether the field holds a reference written out, `vault:<entry>`, rather
/// than one the vault keeps for what the field names: one arm each, so that
/// a field added says which.
const fn written_as_a_reference(field: SecretField) -> bool {
    match field {
        SecretField::WifiPassphrase
        | SecretField::PppoePassword
        | SecretField::DyndnsPassword
        | SecretField::DyndnsKey
        | SecretField::ThreatsKey
        | SecretField::LocationKey
        | SecretField::MetricsBearerToken
        | SecretField::WorkloadsEnvironmentSecretFile
        | SecretField::WorkloadsEnvironmentSecret
        | SecretField::WorkloadsSecretFiles => true,
        SecretField::WireguardNetwork
        | SecretField::LinksName
        | SecretField::NetworksRole
        | SecretField::MachinesInstances
        | SecretField::PoolsHolds
        | SecretField::MachinesSite
        | SecretField::Administrators
        | SecretField::Telemetry
        | SecretField::SitesCluster => false,
    }
}

/// The first claim of each area with a place, and its origin as said: the
/// reference project's and the examples' -- one each, so that a column taken
/// from the wrong value, or a file named wrongly, changes a line here.
const EVERY_AREA: &[(&str, &str, &str)] = &[
    (
        "backup",
        "reference.atomos.yaml backup:endpoint",
        "pools.holds:311:13",
    ),
    ("base", "reference.atomos.yaml base:firmware", "target:40:9"),
    (
        "boot",
        "reference.atomos.yaml boot:machine_id_kept",
        "target:40:9",
    ),
    (
        "cryptography",
        "reference.atomos.yaml cryptography:excepted/server/s3.storage.example.net",
        "atomos.project.yaml: cryptographic_exceptions.server:138:13",
    ),
    (
        "desktop",
        "desk.atomos.yaml desktop:manual/desktop/index.html",
        "desktop:37:3",
    ),
    (
        "dns",
        "reference.atomos.yaml dns:the_machine_asks_itself",
        "networks.role:126:11",
    ),
    (
        "dyndns",
        "reference.atomos.yaml dyndns:reads/protocol",
        "dyndns.dyndns2:258:12",
    ),
    (
        "exhaustion",
        "desk.atomos.yaml exhaustion:realtime_grant_beside_fork_bomb",
        "desktop:37:3",
    ),
    (
        "files",
        "reference.atomos.yaml files:present/etc/motd",
        "files.to:62:9",
    ),
    (
        "firewall",
        "reference.atomos.yaml firewall:routes/lan->fibre",
        "firewall.routes.from:215:13",
    ),
    (
        "hardening",
        "reference.atomos.yaml hardening:ip_forward",
        "networks.role:126:11",
    ),
    (
        "hardware",
        "reference.atomos.yaml hardware:intel_graphics/installed",
        "hardware:190:12",
    ),
    (
        "identity",
        "reference.atomos.yaml identity:image_id",
        "atomos.project.yaml: machines.name:350:11",
    ),
    (
        "image",
        "reference.atomos.yaml image:receiver_only_on_named_networks",
        "updates.reachable_from:688:28",
    ),
    (
        "ingress",
        "reference.atomos.yaml ingress:verdicts",
        "networks.role:126:11",
    ),
    (
        "isolation",
        "apps.atomos.yaml isolation:leak/lan",
        "networks.network:12:14",
    ),
    (
        "journal",
        "reference.atomos.yaml journal:keep",
        "atomos.project.yaml: retention.security_evidence:331:22",
    ),
    (
        "k3s",
        "node.atomos.yaml k3s:release",
        "atomos.project.yaml: sites.cluster:223:7",
    ),
    (
        "kiosk",
        "reference.atomos.yaml kiosk:shows",
        "kiosk.url:390:8",
    ),
    (
        "links",
        "reference.atomos.yaml links:listens/berlin-vaduz",
        "atomos.project.yaml: links.port:407:11",
    ),
    (
        "media",
        "reference.atomos.yaml media:sound/starts_for_a_person/ada",
        "hardware:190:28",
    ),
    (
        "memory",
        "reference.atomos.yaml memory:logins/bounded",
        "kiosk:388:3",
    ),
    (
        "mounts",
        "reference.atomos.yaml mounts:mounted/var/lib/cache",
        "mounts.path:319:11",
    ),
    (
        "networks",
        "reference.atomos.yaml networks:backend",
        "networks.network:124:14",
    ),
    (
        "output",
        "reference.atomos.yaml output:built/uki",
        "target:40:9",
    ),
    (
        "packages",
        "reference.atomos.yaml packages:installed/tcpdump",
        "packages:54:5",
    ),
    (
        "reflect",
        "reference.atomos.yaml reflect:same_network/lan",
        "atomos.project.yaml: machines.name:378:11",
    ),
    (
        "services",
        "reference.atomos.yaml services:dhcp/lan",
        "atomos.project.yaml: networks.dhcp:248:11",
    ),
    (
        "sockets",
        "reference.atomos.yaml sockets:listeners_declared",
        "networks.network:124:14",
    ),
    (
        "ssh",
        "reference.atomos.yaml ssh:reachable/lan",
        "ssh.reachable_from:244:20",
    ),
    (
        "state",
        "reference.atomos.yaml state:outlived/var/lib/kea",
        "pools.name:274:11",
    ),
    (
        "storage",
        "reference.atomos.yaml storage:imported/system",
        "pools.name:274:11",
    ),
    (
        "system",
        "reference.atomos.yaml system:hostname/file",
        "atomos.project.yaml: machines.name:350:11",
    ),
    (
        "target",
        "reference.atomos.yaml target:recorded",
        "target:40:9",
    ),
    (
        "telemetry",
        "reference.atomos.yaml telemetry:reads/to",
        "atomos.project.yaml: telemetry.to:543:7",
    ),
    (
        "tests",
        "reference.atomos.yaml tests:nightly-check",
        "tests.command:413:14",
    ),
    (
        "time",
        "reference.atomos.yaml time:synchronised",
        "atomos.project.yaml: time.servers:122:13",
    ),
    (
        "traffic",
        "reference.atomos.yaml traffic:encrypted",
        "networks.network:124:14",
    ),
    (
        "trust",
        "reference.atomos.yaml trust:authority_trusted/4721bdb758f3a7b35bf03de336b3c25b9c2646a9ebf85c20f5d332e6ba19708f",
        "atomos.project.yaml: authorities:90:5",
    ),
    (
        "updates",
        "reference.atomos.yaml updates:slot",
        "target:40:9",
    ),
    (
        "users",
        "reference.atomos.yaml users:exists/ada",
        "users.name:98:11",
    ),
    (
        "vault",
        "reference.atomos.yaml vault:held_open/passphrase",
        "vault.unlock:269:11",
    ),
    (
        "wireguard",
        "reference.atomos.yaml wireguard:listens/vpn",
        "atomos.project.yaml: networks.wireguard.port:299:13",
    ),
];
