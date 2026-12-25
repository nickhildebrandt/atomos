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
//! and no serial number of its own: the same parts make the same bill.

use serde::Serialize;

use super::{Field, Kind, Part, Parts, SYSTEM};
use crate::inventory::unescaped;

/// A hardware bill of materials, as CycloneDX's JSON writes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bill {
    /// `CycloneDX`.
    pub bom_format: &'static str,
    /// The specification's version: `1.7`.
    pub spec_version: &'static str,
    /// The bill's own version: 1.
    pub version: u32,
    /// What the bill is of.
    pub metadata: Metadata,
    /// The machine's parts.
    pub components: Vec<Component>,
}

/// What a bill is of: the machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Metadata {
    /// The machine.
    pub component: Component,
}

/// One component: the machine, a part, or a firmware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Component {
    /// Its reference within the bill: `<kind>/<key>`, the machine's
    /// `system`.
    #[serde(rename = "bom-ref")]
    pub reference: String,
    /// `device` or `firmware`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Who made it, where the record names a maker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<Entity>,
    /// Its name: its model, brand or part number, else its kind and key.
    pub name: String,
    /// Its version, where it is a firmware.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Every field the record has of it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<Property>,
}

/// An organisation, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entity {
    /// Its name.
    pub name: String,
}

/// A name and its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Property {
    /// `atomos:hardware:` and the field's word, or for the machine's
    /// databases and settings, their kind and key before it.
    pub name: String,
    /// The value.
    pub value: String,
}

/// The prefix of every property's name: CycloneDX reserves `cdx:` for its
/// own taxonomy and asks others to name theirs.
const NAMESPACE: &str = "atomos:hardware:";

impl Parts {
    /// The machine's hardware bill of materials.
    #[must_use]
    pub fn bill(&self) -> Bill {
        let system = self.part(Kind::System, SYSTEM);
        let value = |field: Field| system.as_ref().and_then(|part| part.value(field));
        let mut machine = Component {
            reference: SYSTEM.to_owned(),
            kind: "device",
            manufacturer: value(Field::Vendor).map(entity),
            name: value(Field::Product).map_or_else(|| "machine".to_owned(), text),
            version: None,
            properties: system
                .as_ref()
                .map_or_default(|system| properties(system, NAMESPACE)),
        };
        let mut components = Vec::new();
        if let Some(version) = value(Field::BiosVersion) {
            components.push(Component {
                reference: "system/firmware".to_owned(),
                kind: "firmware",
                manufacturer: value(Field::BiosVendor).map(entity),
                name: "system firmware".to_owned(),
                version: Some(text(version)),
                properties: Vec::new(),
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
        Bill {
            bom_format: "CycloneDX",
            spec_version: "1.7",
            version: 1,
            metadata: Metadata { component: machine },
            components,
        }
    }
}

/// A part as a component of its own.
fn component(part: &Part<'_>) -> Component {
    let firmware = part.kind == Kind::Firmware;
    Component {
        reference: format!("{}/{}", part.kind, part.key),
        kind: if firmware { "firmware" } else { "device" },
        manufacturer: part
            .value(Field::Manufacturer)
            .or_else(|| {
                part.value(Field::Vendor)
                    .filter(|_| part.kind == Kind::Processor)
            })
            .map(entity),
        name: [Field::Model, Field::Brand, Field::Part]
            .into_iter()
            .find_map(|field| part.value(field))
            .map_or_else(|| format!("{} {}", part.kind, text(part.key)), text),
        version: firmware
            .then(|| part.value(Field::Version))
            .flatten()
            .map(text),
        properties: properties(part, NAMESPACE),
    }
}

/// Every field of `part`, as a property named `prefix` and the field.
fn properties(part: &Part<'_>, prefix: &str) -> Vec<Property> {
    part.fields
        .iter()
        .map(|(field, value)| Property {
            name: format!("{prefix}{field}"),
            value: text(value),
        })
        .collect()
}

/// An organisation named `value`.
fn entity(value: &str) -> Entity {
    Entity { name: text(value) }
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
        let document = atomos_json::to_value(parts.bill()).expect("JSON");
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
        assert_eq!(atomos_cyclonedx::VERSION, parts.bill().spec_version);
        let bill = atomos_json::to_value(parts.bill()).expect("JSON");
        assert_eq!(
            bill["metadata"]["component"],
            atomos_json::json!({
                "bom-ref": "system",
                "type": "device",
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
            (bare.metadata.component.name.as_str(), bare.components.len()),
            ("machine", 0)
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
            let named: usize = bill.metadata.component.properties.len()
                + bill.components.iter().map(|component| component.properties.len()).sum::<usize>();
            prop_assert_eq!(named, parts.iter().map(|part| part.fields.len()).sum::<usize>());
        }
    }
}
