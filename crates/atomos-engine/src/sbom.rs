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
    let image = "SPDXRef-Image";
    let mut packages = vec![a_file(
        image,
        record.configuration.clone(),
        &record.image.sha256,
        "OPERATING-SYSTEM",
    )];
    let mut relationships = vec![related("SPDXRef-DOCUMENT", "DESCRIBES", image)];
    // Every file the build wrote but the UKI itself, which is the image: each
    // a format that holds it (Q-085).
    for output in record
        .outputs
        .iter()
        .filter(|output| output.format != "uki")
    {
        let id = format!("SPDXRef-Output-{}", identifier(output.format));
        packages.push(a_file(
            &id,
            format!("{} as {}", record.configuration, output.format),
            &output.sha256,
            "FILE",
        ));
        relationships.push(related("SPDXRef-DOCUMENT", "DESCRIBES", &id));
        relationships.push(related(&id, "CONTAINS", image));
    }
    // What the root filesystem has installed, and what the initramfs carries
    // beside it: both are in the image.
    for (number, package) in record.packages.iter().chain(&record.initramfs).enumerate() {
        let id = format!("SPDXRef-Package-{number}-{}", identifier(&package.name));
        packages.push(debians(&id, package, &record.base.release));
        relationships.push(related(image, "CONTAINS", &id));
    }
    // Each container's image, which the image carries in Podman's store
    // (Q-142): named by its manifest's digest, its package URL OCI's.
    for (number, container) in record.containers.iter().enumerate() {
        let id = format!(
            "SPDXRef-Container-{number}-{}",
            identifier(&container.reference)
        );
        packages.push(an_oci_image(&id, container));
        relationships.push(related(image, "CONTAINS", &id));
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

/// A file the build made: the image, or a disk it is written in.
fn a_file(id: &str, name: String, sha256: &str, purpose: &'static str) -> Package {
    Package {
        spdx_id: id.to_owned(),
        name,
        version_info: None,
        supplier: None,
        download_location: NOASSERTION.to_owned(),
        files_analyzed: false,
        checksums: vec![Checksum {
            algorithm: "SHA256",
            checksum_value: sha256.to_owned(),
        }],
        license_concluded: NOASSERTION,
        license_declared: NOASSERTION,
        copyright_text: NOASSERTION,
        external_refs: Vec::new(),
        primary_package_purpose: Some(purpose),
    }
}

/// One of Debian's packages, with its package URL and, where the archive's
/// index named it, its checksum and where it is.
fn debians(id: &str, package: &crate::manifest::Package, release: &str) -> Package {
    Package {
        spdx_id: id.to_owned(),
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
                encoded(release)
            ),
        }],
        primary_package_purpose: None,
    }
}

/// A container image, as its registry names it: by repository and by the
/// digest of its manifest, which is also its checksum.
fn an_oci_image(id: &str, container: &crate::manifest::ContainerImage) -> Package {
    // The repository, as Podman names it, and its last part, which a package
    // URL names an image by.
    let repository = container
        .reference
        .split_once('@')
        .map_or(container.reference.as_str(), |(name, _)| name);
    let repository = match repository.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => name,
        _ => repository,
    };
    let last = repository.rsplit('/').next().unwrap_or(repository);
    Package {
        spdx_id: id.to_owned(),
        name: container.reference.clone(),
        version_info: Some(container.manifest.clone()),
        supplier: None,
        download_location: NOASSERTION.to_owned(),
        files_analyzed: false,
        checksums: container
            .manifest
            .strip_prefix("sha256:")
            .map(|hex| Checksum {
                algorithm: "SHA256",
                checksum_value: hex.to_owned(),
            })
            .into_iter()
            .collect(),
        license_concluded: NOASSERTION,
        license_declared: NOASSERTION,
        copyright_text: NOASSERTION,
        external_refs: vec![ExternalRef {
            category: "PACKAGE-MANAGER",
            kind: "purl",
            locator: format!(
                "pkg:oci/{}@{}?repository_url={}",
                encoded(last),
                encoded(&container.manifest),
                encoded(repository)
            ),
        }],
        primary_package_purpose: Some("CONTAINER"),
    }
}

/// One element's relation to another.
fn related(from: &str, kind: &'static str, to: &str) -> Relationship {
    Relationship {
        spdx_element_id: from.to_owned(),
        kind,
        related_spdx_element: to.to_owned(),
    }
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
