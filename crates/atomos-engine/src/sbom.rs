// SPDX-License-Identifier: Apache-2.0

//! The software bill of materials: SPDX 2.3, as JSON (Q-084, §12).
//!
//! Made from the build's record and nothing else, so that the two cannot say
//! different things: the image, and every package `dpkg` says it holds, each
//! with its version, a package URL, and -- where the archive's signed index
//! names it -- the SHA-256 of its `.deb` and where it is. SPDX because it is
//! the ISO standard (ISO/IEC 5962), in line with §12's orientation on ISO
//! 27001, and no recipient asks for another.

use serde::Serialize;

use crate::manifest::Manifest;

/// The document.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Document<'a> {
    spdx_version: &'static str,
    data_license: &'static str,
    #[serde(rename = "SPDXID")]
    spdx_id: &'static str,
    name: &'a str,
    #[serde(rename = "documentNamespace")]
    namespace: String,
    creation_info: CreationInfo,
    packages: Vec<Package>,
    relationships: Vec<Relationship>,
}

#[derive(Serialize)]
struct CreationInfo {
    created: String,
    creators: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    #[serde(rename = "SPDXID")]
    spdx_id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    supplier: Option<&'static str>,
    download_location: String,
    files_analyzed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checksums: Vec<Checksum>,
    license_concluded: &'static str,
    license_declared: &'static str,
    copyright_text: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    external_refs: Vec<ExternalRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    primary_package_purpose: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Checksum {
    algorithm: &'static str,
    checksum_value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExternalRef {
    #[serde(rename = "referenceCategory")]
    category: &'static str,
    #[serde(rename = "referenceType")]
    kind: &'static str,
    #[serde(rename = "referenceLocator")]
    locator: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Relationship {
    spdx_element_id: String,
    #[serde(rename = "relationshipType")]
    kind: &'static str,
    related_spdx_element: String,
}

/// What nobody has said: SPDX's word for it, rather than a guess.
const NOASSERTION: &str = "NOASSERTION";

/// The SBOM of the build a record describes, as JSON.
#[must_use]
pub fn spdx(record: &Manifest) -> String {
    let image = "SPDXRef-Image".to_owned();
    let mut packages = vec![Package {
        spdx_id: image.clone(),
        name: record.configuration.clone(),
        version_info: None,
        supplier: None,
        download_location: NOASSERTION.to_owned(),
        files_analyzed: false,
        checksums: vec![Checksum {
            algorithm: "SHA256",
            checksum_value: record.image.sha256.clone(),
        }],
        license_concluded: NOASSERTION,
        license_declared: NOASSERTION,
        copyright_text: NOASSERTION,
        external_refs: Vec::new(),
        primary_package_purpose: Some("OPERATING-SYSTEM"),
    }];
    let mut relationships = vec![Relationship {
        spdx_element_id: "SPDXRef-DOCUMENT".to_owned(),
        kind: "DESCRIBES",
        related_spdx_element: image.clone(),
    }];
    // What the root filesystem has installed, and what the initramfs carries
    // beside it: both are in the image.
    for (number, package) in record.packages.iter().chain(&record.initramfs).enumerate() {
        let id = format!("SPDXRef-Package-{number}-{}", identifier(&package.name));
        packages.push(Package {
            spdx_id: id.clone(),
            name: package.name.clone(),
            version_info: Some(package.version.clone()),
            supplier: Some("Organization: Debian"),
            download_location: package
                .url
                .clone()
                .unwrap_or_else(|| NOASSERTION.to_owned()),
            files_analyzed: false,
            checksums: package
                .sha256
                .iter()
                .map(|sha256| Checksum {
                    algorithm: "SHA256",
                    checksum_value: sha256.clone(),
                })
                .collect(),
            license_concluded: NOASSERTION,
            license_declared: NOASSERTION,
            copyright_text: NOASSERTION,
            external_refs: vec![ExternalRef {
                category: "PACKAGE-MANAGER",
                kind: "purl",
                locator: format!(
                    "pkg:deb/debian/{}@{}?arch={}&distro={}",
                    encoded(&package.name),
                    encoded(&package.version),
                    encoded(&package.architecture),
                    encoded(&record.base.release)
                ),
            }],
            primary_package_purpose: None,
        });
        relationships.push(Relationship {
            spdx_element_id: image.clone(),
            kind: "CONTAINS",
            related_spdx_element: id,
        });
    }
    let document = Document {
        spdx_version: "SPDX-2.3",
        data_license: "CC0-1.0",
        spdx_id: "SPDXRef-DOCUMENT",
        name: &record.configuration,
        // Unique to the image, as SPDX asks, and the same for the same image:
        // its own hash names it. `.invalid` is a name nothing resolves.
        namespace: format!(
            "https://atomos.invalid/spdx/{}/{}",
            encoded(&record.configuration),
            record.image.sha256
        ),
        creation_info: CreationInfo {
            created: record.built.clone(),
            creators: vec![format!("Tool: atomos-{}", record.atomos)],
        },
        packages,
        relationships,
    };
    // Strings, numbers and booleans: nothing here can fail to serialise.
    let mut text = serde_json::to_string_pretty(&document).unwrap_or_default();
    text.push('\n');
    text
}

/// A name as an SPDX identifier may hold it: letters, digits, `.` and `-`.
fn identifier(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-') {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// A component of a package URL: what purl leaves as it is, and every other
/// byte as `%XX` -- an epoch's `:` and a version's `+` included.
fn encoded(text: &str) -> String {
    use std::fmt::Write as _;
    text.bytes()
        .fold(String::with_capacity(text.len()), |mut out, byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
                out.push(char::from(byte));
            } else {
                let _ = write!(out, "%{byte:02X}");
            }
            out
        })
}

#[cfg(test)]
mod tests {
    use super::{encoded, identifier};

    #[test]
    fn what_a_package_is_called_survives_into_spdx_and_purl() {
        assert_eq!(identifier("libstdc++6"), "libstdc--6");
        assert_eq!(identifier("python3.13"), "python3.13");
        assert_eq!(encoded("1:1.37.0-6+b9"), "1%3A1.37.0-6%2Bb9");
        assert_eq!(encoded("libstdc++6"), "libstdc%2B%2B6");
        assert_eq!(encoded("2.4~rc1"), "2.4~rc1");
    }
}
