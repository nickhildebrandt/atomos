// SPDX-License-Identifier: Apache-2.0

//! A machine's parts as a hardware bill of materials in CycloneDX 1.7,
//! the one format of atomos's bills ([decision
//! 0046](../../../../docs/decisions/0046-cyclonedx-only.md)): CycloneDX
//! describes hardware as it describes software (the component types
//! `device` and `firmware`), so that an auditor reads a machine's parts in
//! the format its image's bill is in (fleet-management-complete §4.1).
//!
//! The machine is the bill's subject (`metadata.component`), with its
//! platform's fields, its Secure Boot databases and its firmware's settings
//! as properties; each other part a component of its own, its system
//! firmware one too. Every field of the record is a property named
//! `atomos:hardware:<field>`, so that nothing the record says is lost; a
//! value is the bytes the record stands for where they are UTF-8, and the
//! record's own escaped form where they are not. The bill carries no time
//! and no serial number of its own: the same parts make the same bill. It is
//! made of CycloneDX's form and written by its one writer,
//! `atomos-cyclonedx-form` (roadmap M4.242), the image's bill's too.

use atomos_cyclonedx_form::{self as cyclonedx, Component, Document, Entity, Metadata, Property};

use super::{Field, Kind, Part, Parts, SYSTEM};
use crate::inventory::unescaped;

/// The prefix of every property's name: CycloneDX reserves `cdx:` for its
/// own taxonomy and asks others to name theirs.
const NAMESPACE: &str = "atomos:hardware:";

impl Parts {
    /// The machine's hardware bill of materials, written by the one writer
    /// of CycloneDX ([`Document::written`]).
    #[must_use]
    pub fn bill(&self) -> Document {
        let system = self.part(Kind::System, SYSTEM);
        let value = |field: Field| system.as_ref().and_then(|part| part.value(field));
        let mut machine = Component {
            reference: Some(SYSTEM.to_owned()),
            manufacturer: value(Field::Vendor).map(entity),
            properties: system
                .as_ref()
                .map_or_default(|system| properties(system, NAMESPACE)),
            ..Component::new(
                cyclonedx::Kind::Device,
                value(Field::Product).map_or_else(|| "machine".to_owned(), text),
            )
        };
        let mut components = Vec::new();
        if let Some(version) = value(Field::BiosVersion) {
            components.push(Component {
                reference: Some("system/firmware".to_owned()),
                manufacturer: value(Field::BiosVendor).map(entity),
                version: Some(text(version)),
                ..Component::new(cyclonedx::Kind::Firmware, "system firmware")
            });
        }
        for part in self.iter() {
            match part.kind {
                Kind::System => {}
                Kind::SignatureDatabase | Kind::Setting => {
                    let prefix = format!("{NAMESPACE}{}:{}:", part.kind, part.key);
                    machine.properties.extend(properties(&part, &prefix));
                }
                _ => components.push(component(&part)),
            }
        }
        let metadata = Metadata {
            component: Some(machine),
            ..Metadata::default()
        };
        Document::new(metadata, components)
    }
}

/// A part as a component of its own.
fn component(part: &Part<'_>) -> Component {
    let firmware = part.kind == Kind::Firmware;
    let name = [Field::Model, Field::Brand, Field::Part]
        .into_iter()
        .find_map(|field| part.value(field))
        .map_or_else(|| format!("{} {}", part.kind, text(part.key)), text);
    Component {
        reference: Some(format!("{}/{}", part.kind, part.key)),
        manufacturer: part
            .value(Field::Manufacturer)
            .or_else(|| {
                part.value(Field::Vendor)
                    .filter(|_| part.kind == Kind::Processor)
            })
            .map(entity),
        version: firmware
            .then(|| part.value(Field::Version))
            .flatten()
            .map(text),
        properties: properties(part, NAMESPACE),
        ..Component::new(
            if firmware {
                cyclonedx::Kind::Firmware
            } else {
                cyclonedx::Kind::Device
            },
            name,
        )
    }
}

/// Every field of `part`, as a property named `prefix` and the field.
fn properties(part: &Part<'_>, prefix: &str) -> Vec<Property> {
    part.fields
        .iter()
        .map(|(field, value)| Property::new(format!("{prefix}{field}"), text(value)))
        .collect()
}

/// An organisation named `value`.
fn entity(value: &str) -> Entity {
    Entity::named(text(value))
}

/// What `value`, as a record writes it, stands for, where it is UTF-8; the
/// record's form where it is not.
fn text(value: &str) -> String {
    String::from_utf8(unescaped(value)).unwrap_or_else(|_| value.to_owned())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use crate::parts::tests::{generated, laptop};
    use crate::parts::{Field, Kind, Parts};

    /// What CycloneDX's own schema finds wrong with `parts`' bill (decision
    /// 0119: the published schema, read by the checker whose one job that
    /// is).
    fn violations(parts: &Parts) -> Vec<String> {
        let schema = atomos_cyclonedx::published()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document: atomos_json::Value =
            atomos_json::from_str(&parts.bill().written()).expect("JSON");
        schema
            .violations(&document)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Requirement: M17.3 -- the device's hardware bill in CycloneDX, the
    /// machine its subject and each part a component with every field the
    /// record has. Technique: worked example. Oracle: CycloneDX 1.7's
    /// published schema, and the record the bill is made from.
    #[test]
    fn a_machine_s_bill_is_cyclonedx_with_every_field_of_its_record() {
        let mut parts = laptop();
        parts
            .insert(
                Kind::Processor,
                b"0",
                [
                    (Field::Vendor, Some(b"GenuineIntel".to_vec())),
                    (
                        Field::Brand,
                        Some(b"13th Gen Intel(R) Core(TM) i7-1370P".to_vec()),
                    ),
                ],
            )
            .expect("short");
        parts
            .insert(
                Kind::Firmware,
                b"6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10",
                [(Field::Version, Some(b"65538".to_vec()))],
            )
            .expect("short");
        parts
            .insert(
                Kind::SignatureDatabase,
                b"db",
                [(Field::Microsoft, Some(b"2011,2023".to_vec()))],
            )
            .expect("short");
        parts
            .insert(
                Kind::Setting,
                b"thinklmi/SecureBoot",
                [(Field::Value, Some(b"Enable".to_vec()))],
            )
            .expect("short");
        let found = violations(&parts);
        assert!(found.is_empty(), "{found:#?}");
        assert_eq!(
            Some(atomos_cyclonedx::VERSION),
            parts.bill().spec_version.as_deref()
        );
        let bill: atomos_json::Value =
            atomos_json::from_str(&parts.bill().written()).expect("JSON");
        assert_eq!(
            bill["metadata"]["component"],
            atomos_json::json!({
                "type": "device",
                "bom-ref": "system",
                "manufacturer": {"name": "LENOVO"},
                "name": "21HM0042GE",
                "properties": [
                    {"name": "atomos:hardware:vendor", "value": "LENOVO"},
                    {"name": "atomos:hardware:product", "value": "21HM0042GE"},
                    {"name": "atomos:hardware:serial", "value": "PF4ABCDE"},
                    {"name": "atomos:hardware:bios-version", "value": "N3XET59W (1.34 )"},
                    {"name": "atomos:hardware:secure-boot", "value": "on"},
                    {"name": "atomos:hardware:signature-database:db:microsoft", "value": "2011,2023"},
                    {"name": "atomos:hardware:setting:thinklmi/SecureBoot:value", "value": "Enable"},
                ],
            })
        );
        let references: Vec<&str> = bill["components"]
            .as_array()
            .expect("components")
            .iter()
            .map(|component| component["bom-ref"].as_str().expect("a reference"))
            .collect();
        assert_eq!(
            references,
            [
                "system/firmware",
                "processor/0",
                "pci/0000:00:02.0",
                "disk/S64PNX0T123456/1",
                "firmware/6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10"
            ]
        );
        let components = &bill["components"];
        assert_eq!(components[0]["version"], "N3XET59W (1.34 )");
        assert_eq!(components[0]["type"], "firmware");
        assert_eq!(components[1]["manufacturer"]["name"], "GenuineIntel");
        assert_eq!(components[1]["name"], "13th Gen Intel(R) Core(TM) i7-1370P");
        assert_eq!(components[2]["name"], "pci 0000:00:02.0");
        assert!(components[2].get("manufacturer").is_none());
        assert_eq!(components[3]["name"], "SAMSUNG MZVL21T0HCLR-00BL7");
        assert_eq!(components[4]["type"], "firmware");
        assert_eq!(components[4]["version"], "65538");
        // A machine of no SMBIOS: a machine, named so.
        let bare = Parts::default().bill();
        assert_eq!(
            (
                bare.metadata.component.map(|machine| machine.name),
                bare.components.len()
            ),
            (Some("machine".to_owned()), 0)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::with_cases(
            32,
            "Each case holds a whole bill to CycloneDX's schema, the dearest check of the \
            crate's tests: 32 machines of up to 24 parts each reach every kind many times \
            over within the tier's time."
        ))]

        /// Requirement: M17.3 -- every machine's bill is CycloneDX, and a
        /// value that is not UTF-8 is carried in the record's form, never
        /// lost. Technique: property over generated machines. Oracle:
        /// CycloneDX 1.7's published schema; the record.
        #[test]
        fn every_machine_s_bill_holds_to_cyclonedx_s_schema(parts in generated()) {
            let found = violations(&parts);
            prop_assert!(found.is_empty(), "{:#?}", found);
            let bill = parts.bill();
            let named: usize = bill.metadata.component.map_or(0, |machine| machine.properties.len())
                + bill.components.iter().map(|component| component.properties.len()).sum::<usize>();
            prop_assert_eq!(named, parts.iter().map(|part| part.fields.len()).sum::<usize>());
        }
    }
}
