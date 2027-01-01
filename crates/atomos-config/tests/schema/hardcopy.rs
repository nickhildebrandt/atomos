// SPDX-License-Identifier: Apache-2.0

//! `hardcopy_devices`, each entry held to its own forms (roadmap M12.103;
//! the owner's D-20261224-1340-2): a name, where the device is -- an IPv4
//! address or a name in DNS, one of the two -- and the fingerprint of its
//! key, nothing else; each refusal at its line. Technique: equivalence
//! partitioning of each field's forms, with the bound of the list. Oracle:
//! the brief's item 1 and the fingerprint's form as
//! `atomos_cryptography::tls::Fingerprint` writes it.

use atomos_config::error::Error;
use atomos_config::schema::hardcopy::MOST;

use crate::common::projects::alone;
use crate::common::refusals::{expect_contradiction, expect_invalid, line_holding};

/// A fingerprint of a key, as a person copies it from a device's panel.
const FINGERPRINT: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

/// A file whose devices are `entries`, each its lines after `- `.
fn devices_of(entries: &[&str]) -> String {
    let mut text = "hardcopy_devices:\n".to_owned();
    for entry in entries {
        text.push_str("  - ");
        text.push_str(&entry.replace('\n', "\n    "));
        text.push('\n');
    }
    text
}

/// Verifies: the brief's item 1 (each entry's forms read; the rest of
/// where it is written is the project's, which refuses a machine alone).
/// Technique: one valid case of each place, with a key and without.
/// Oracle: the brief: an entry reads, and is then refused only as a
/// machine of an image project.
#[test]
fn each_entry_s_forms_read_and_only_the_project_refuses_them_alone() {
    for entry in [
        format!("name: second-floor\naddress: 10.231.0.20\nfingerprint: {FINGERPRINT}"),
        "name: colour\nhostname: colour.printers.example.org".to_owned(),
        "name: a\naddress: 10.231.0.21".to_owned(),
    ] {
        let source = devices_of(&[&entry]);
        let refusal = expect_invalid(&source);
        assert_eq!(refusal.field, "hardcopy_devices", "{entry}");
        assert_eq!(
            refusal.problem, "a print service in a project without a plane",
            "{entry}"
        );
    }
}

/// Verifies: the brief's item 1 (no other field than `name`, a place, and
/// `fingerprint`). Technique: the partition of an unknown field, with the
/// brief's own word `key` and the URI the device is reached at. Oracle:
/// decision 0282's closed shapes.
#[test]
fn a_field_beyond_the_three_is_refused_where_it_is_read() {
    for field in [
        "key: SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "uri: ipps://10.231.0.20/ipp/print",
        "default: true",
    ] {
        let source = devices_of(&[&format!(
            "name: second-floor\naddress: 10.231.0.20\n{field}"
        )]);
        match alone(&source) {
            Err(Error::Parse {
                location: Some(location),
                ..
            }) => assert_eq!(location.line, line_holding(&source, field), "{field}"),
            other => panic!("{field}: expected the field refused where it is read, got {other:?}"),
        }
    }
}

/// Verifies: the brief's item 1 (where a device is: one of an address and
/// a name, never both, never neither). Technique: equivalence partitioning
/// of the two keys present. Oracle: the brief.
#[test]
fn a_device_is_where_one_of_its_address_and_its_name_says() {
    let both =
        devices_of(&["name: colour\naddress: 10.231.0.20\nhostname: colour.printers.example.org"]);
    let refusal = expect_contradiction(&both);
    assert_eq!(
        refusal.problem,
        "the device \"colour\" written in two places"
    );
    assert_eq!(refusal.primary.field, "hardcopy_devices.hostname");
    assert_eq!(refusal.related[0].field, "hardcopy_devices.address");
    assert_eq!(
        refusal.related[0].location.line,
        line_holding(&both, "address:")
    );
    let neither = devices_of(&[&format!("name: colour\nfingerprint: {FINGERPRINT}")]);
    let refusal = expect_invalid(&neither);
    assert_eq!(refusal.problem, "a device that says nowhere where it is");
    assert_eq!(
        refusal.location.line,
        line_holding(&neither, "name: colour")
    );
}

/// Verifies: the brief's item 1 (an IPv4 address; a DNS name; a
/// fingerprint `SHA256:` and an unpadded base64 digest of the key's
/// SPKI), each refused at its line. Technique: equivalence partitioning of
/// each field's malformed forms, with the boundaries of the digest's
/// length and its padding. Oracle: RFC 791's dotted form, RFC 1123's host
/// names, and OpenSSH's fingerprint form.
#[test]
fn each_field_that_does_not_read_as_its_kind_is_refused_at_its_line() {
    for (field_line, field, problem) in [
        (
            "address: 10.231.0",
            "hardcopy_devices.address",
            "not an IPv4 address",
        ),
        (
            "address: 10.231.0.256",
            "hardcopy_devices.address",
            "not an IPv4 address",
        ),
        (
            "address: printer.example.org",
            "hardcopy_devices.address",
            "not an IPv4 address",
        ),
        (
            "address: '::1'",
            "hardcopy_devices.address",
            "not an IPv4 address",
        ),
        (
            "hostname: Colour.printers.example.org",
            "hardcopy_devices.hostname",
            "not a host's name in a network's zone",
        ),
        (
            "hostname: colour",
            "hardcopy_devices.hostname",
            "not a host's name in a network's zone",
        ),
        (
            "hostname: colour_1.printers.example.org",
            "hardcopy_devices.hostname",
            "not a host's name in a network's zone",
        ),
    ] {
        let source = devices_of(&[&format!("name: colour\n{field_line}")]);
        let refusal = expect_invalid(&source);
        assert_eq!(refusal.field, field, "{field_line}");
        assert_eq!(refusal.problem, problem, "{field_line}");
        assert_eq!(
            refusal.location.line,
            line_holding(&source, field_line),
            "{field_line}"
        );
    }
    for fingerprint in [
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuF",
        "MD5:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
        "'SHA256:'",
    ] {
        let field_line = format!("fingerprint: {fingerprint}");
        let source = devices_of(&[&format!("name: colour\naddress: 10.231.0.20\n{field_line}")]);
        let refusal = expect_invalid(&source);
        assert_eq!(
            refusal.field, "hardcopy_devices.fingerprint",
            "{fingerprint}"
        );
        assert_eq!(
            refusal.problem, "not the fingerprint of a key",
            "{fingerprint}"
        );
        assert_eq!(
            refusal.location.line,
            line_holding(&source, &field_line),
            "{fingerprint}"
        );
    }
}

/// Verifies: decision 0249 as the coordinator ruled on 2026-12-31
/// (review of printdevices, decision 9: a device the print service's
/// admission refuses is refused at its line, by the same ranges).
/// Technique: boundary values at each edge of the local network's ranges,
/// in and out. Oracle: RFC 1918, RFC 6598 and RFC 3927's ranges, which
/// `atomos_mdns::admission::is_local` takes.
#[test]
fn a_device_address_outside_the_local_network_s_ranges_is_refused_at_its_line() {
    for address in [
        "9.255.255.255",
        "11.0.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "169.253.255.255",
        "8.8.8.8",
        "127.0.0.1",
        "224.0.0.251",
    ] {
        let field_line = format!("address: {address}");
        let source = devices_of(&[&format!("name: colour\n{field_line}")]);
        let refusal = expect_invalid(&source);
        assert_eq!(refusal.field, "hardcopy_devices.address", "{address}");
        assert_eq!(
            refusal.problem, "an address outside the local network's ranges",
            "{address}"
        );
        assert_eq!(
            refusal.location.line,
            line_holding(&source, &field_line),
            "{address}"
        );
    }
    for address in [
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "169.254.0.1",
    ] {
        // Read, and refused only alone, by the project it lacks.
        let source = devices_of(&[&format!("name: colour\naddress: {address}")]);
        assert!(
            atomos_config::schema::hardcopy::local(address.parse().expect("an address")),
            "{address}"
        );
        assert_eq!(
            expect_invalid(&source).problem,
            "a print service in a project without a plane",
            "{address}"
        );
    }
}

/// Verifies: the brief's item 1 (a name unique; a device entered once).
/// Technique: the partitions of one name twice and one place twice, the
/// latter by an address and by a name in another case. Oracle: the brief.
#[test]
fn one_name_or_one_place_written_twice_is_refused_naming_both_lines() {
    let named = devices_of(&[
        "name: colour\naddress: 10.231.0.20",
        "name: colour\naddress: 10.231.0.21",
    ]);
    let refusal = expect_contradiction(&named);
    assert_eq!(refusal.problem, "one name for two devices");
    assert_eq!(
        refusal.primary.location.line,
        line_holding(&named, "10.231.0.21") - 1
    );
    assert_eq!(
        refusal.related[0].location.line,
        line_holding(&named, "10.231.0.20") - 1
    );
    for (first, second) in [
        ("address: 10.231.0.20", "address: 10.231.0.20"),
        (
            "hostname: colour.printers.example.org",
            "hostname: COLOUR.printers.example.org",
        ),
    ] {
        let placed = devices_of(&[
            &format!("name: colour\n{first}"),
            &format!("name: grey\n{second}"),
        ]);
        let read = alone(&placed);
        // A name in capitals is refused as one before it is compared.
        if second.contains("COLOUR") {
            assert!(matches!(read, Err(Error::Invalid(_))), "{read:?}");
            continue;
        }
        let refusal = expect_contradiction(&placed);
        assert_eq!(refusal.problem, "one device written twice");
        assert_eq!(refusal.primary.field, "hardcopy_devices.address");
    }
}

/// Verifies: the print service's own bound on its devices
/// (`atomos_printd::directory::MOST_PRINTERS`), refused at the first
/// device past it. Technique: boundary values -- the bound, and one past.
/// Oracle: the bound.
#[test]
fn a_list_past_the_service_s_bound_is_refused_at_its_first_device_beyond() {
    let entries = |count: usize| -> Vec<String> {
        (0..count)
            .map(|index| {
                format!(
                    "name: device-{index}\naddress: 10.{}.{}.1",
                    index / 256,
                    index % 256
                )
            })
            .collect()
    };
    let at_most = entries(MOST);
    let source = devices_of(&at_most.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(
        expect_invalid(&source).problem,
        "a print service in a project without a plane"
    );
    let past = entries(MOST + 1);
    let source = devices_of(&past.iter().map(String::as_str).collect::<Vec<_>>());
    let refusal = expect_invalid(&source);
    assert_eq!(
        refusal.problem,
        "more devices than one print service serves"
    );
    assert_eq!(
        refusal.location.line,
        line_holding(&source, &format!("name: device-{MOST}"))
    );
}
