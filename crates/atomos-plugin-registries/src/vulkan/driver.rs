// SPDX-License-Identifier: Apache-2.0

//! A driver's manifest in `vulkan/icd.d` (`loader_parse_icd_manifest`,
//! `loader.c:3394-3536`):
//!
//! ```json
//! { "file_format_version": "1.0.1",
//!   "ICD": { "library_path": "/usr/lib/libvulkan_intel.so", "api_version": "1.4.363" } }
//! ```
//!
//! The loader opens every driver's library when it scans, and passes a
//! driver by whose library it cannot open (`:3652-3680`).

use super::{for_this_machine, version};
use crate::json::{self, Json};

/// A driver's manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driver {
    /// The driver's library, as `ICD.library_path` names it.
    pub library: String,
    /// The version of Vulkan it implements, as written.
    pub api_version: String,
}

atomos_error::error! {
    /// Why a text is no driver's manifest the loader takes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is no JSON cJSON reads alike (I2).
        #[error(transparent)]
        Json(#[from] json::Error),
        /// `file_format_version` is missing or no string (I3, I4).
        #[error("the manifest has no file_format_version string")]
        NoVersion,
        /// `ICD` is missing or no object (I5).
        #[error("the manifest has no ICD object")]
        NoIcd,
        /// `ICD.library_path` is missing, no string or empty (I6, I7; the loader
        /// prints any other value as a library's name).
        #[error("ICD has no library_path naming a library")]
        NoLibrary,
        /// `ICD.api_version` is missing or no string (I8, I9).
        #[error("ICD has no api_version string")]
        NoApiVersion,
        /// `ICD.api_version` is no version, or one of a variant other than 0
        /// (I10).
        #[error("ICD's api_version {0:?} is no version the loader takes")]
        ApiVersion(String),
        /// `ICD.library_arch` says 32 bits, which no loader of atomos takes
        /// (I12).
        #[error("the manifest is for a 32-bit library")]
        Arch,
    }
}

/// A driver's manifest, `text`.
///
/// # Errors
///
/// [`Error`]: each rule by which the loader passes the manifest by, and a
/// library or version written otherwise than as the loader means them.
pub fn read(text: &[u8]) -> Result<Driver, Error> {
    let manifest = json::read(text)?;
    manifest
        .get("file_format_version")
        .and_then(Json::text)
        .ok_or(Error::NoVersion)?;
    let icd = manifest
        .get("ICD")
        .filter(|icd| matches!(icd, Json::Object(_)))
        .ok_or(Error::NoIcd)?;
    let library = icd
        .get("library_path")
        .and_then(Json::text)
        .filter(|library| !library.is_empty())
        .ok_or(Error::NoLibrary)?;
    let api_version = icd
        .get("api_version")
        .and_then(Json::text)
        .ok_or(Error::NoApiVersion)?;
    if !version(api_version) {
        return Err(Error::ApiVersion(api_version.to_owned()));
    }
    if !for_this_machine(icd) {
        return Err(Error::Arch);
    }
    Ok(Driver {
        library: library.to_owned(),
        api_version: api_version.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::{Driver, Error, read};
    use crate::json;

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// A driver's manifest names its library and its version, Mesa's as its
    /// generator writes it. Held to: the loader's `loader.c:3394-3536`, Mesa
    /// 26.3.3's `vk_icd_gen.py:69-101`.
    #[test]
    fn a_driver_s_manifest_names_its_library() {
        let mesa = b"{\n    \"ICD\": {\n        \"api_version\": \"1.4.363\",\n        \"library_arch\": \"64\",\n        \"library_path\": \"/usr/lib/libvulkan_intel.so\"\n    },\n    \"file_format_version\": \"1.0.1\"\n}";
        assert_eq!(
            read(mesa),
            Ok(Driver {
                library: "/usr/lib/libvulkan_intel.so".to_owned(),
                api_version: "1.4.363".to_owned(),
            })
        );
    }

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// Every rule by which the loader passes a driver's manifest by is a
    /// refusal, a minimal input each (I2-I10, I12; I1 is the file system's,
    /// I11 and I13 an application's and the environment's, I14 the
    /// library's). Held to: `loader.c:3407-3532`.
    #[test]
    fn every_rule_the_loader_passes_a_driver_by_is_a_refusal() {
        let icd =
            |inside: &str| format!(r#"{{"file_format_version": "1.0.1", "ICD": {{{inside}}}}}"#);
        for (text, want) in [
            (
                "{\"a\":1,}".to_owned(),
                Error::Json(json::Error::Syntax(String::new())),
            ),
            (r#"{"ICD": {}}"#.to_owned(), Error::NoVersion),
            (
                r#"{"file_format_version": 1, "ICD": {}}"#.to_owned(),
                Error::NoVersion,
            ),
            (
                r#"{"file_format_version": "1.0.0"}"#.to_owned(),
                Error::NoIcd,
            ),
            (
                r#"{"file_format_version": "1.0.0", "ICD": 1}"#.to_owned(),
                Error::NoIcd,
            ),
            (icd(r#""api_version": "1.0.0""#), Error::NoLibrary),
            (
                icd(r#""library_path": "", "api_version": "1.0.0""#),
                Error::NoLibrary,
            ),
            (
                icd(r#""library_path": 1, "api_version": "1.0.0""#),
                Error::NoLibrary,
            ),
            (icd(r#""library_path": "x.so""#), Error::NoApiVersion),
            (
                icd(r#""library_path": "x.so", "api_version": 1"#),
                Error::NoApiVersion,
            ),
            (
                icd(r#""library_path": "x.so", "api_version": "1.1.0.0""#),
                Error::ApiVersion("1.1.0.0".to_owned()),
            ),
            (
                icd(r#""library_path": "x.so", "api_version": "1.0.0", "library_arch": "32""#),
                Error::Arch,
            ),
        ] {
            let read = read(text.as_bytes()).map_err(|error| match error {
                Error::Json(json::Error::Syntax(_)) => {
                    Error::Json(json::Error::Syntax(String::new()))
                }
                other => other,
            });
            assert_eq!(read, Err(want), "{text}");
        }
    }
}
