// SPDX-License-Identifier: Apache-2.0

//! glvnd's EGL vendors: a JSON file in `egl_vendor.d` for each library
//! that implements EGL, read as libglvnd 1.7.1 reads one
//! (`src/EGL/libeglvendor.c`, `LoadVendorFromConfigFile`).
//!
//! ```json
//! { "file_format_version": "1.0.0", "ICD": { "library_path": "libEGL_mesa.so.0" } }
//! ```
//!
//! libEGL loads every vendor of its directories; each is a vendor, and a
//! vendor whose library is missing is passed by (`:521-524`). The library
//! is named by its soname, which the loader searches for, by an absolute
//! path, or by a path relative to the file's own directory after every link
//! is followed (`:454-519`).

use crate::json::{self, Json};

/// A vendor's file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vendor {
    /// The library that implements it, as `ICD.library_path` names it.
    pub library: String,
}

atomos_error::error! {
    /// Why a text is no vendor's file glvnd loads.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is no JSON cJSON reads alike (`:372`, `:311-314`).
        #[error(transparent)]
        Json(#[from] json::Error),
        /// `file_format_version` is missing or no string (`:316-319`).
        #[error("the file has no file_format_version string")]
        NoVersion,
        /// `file_format_version` is no version glvnd reads: major 1, minor 0
        /// (`:273-301`).
        #[error("file_format_version {0:?} is no 1.0 version, which glvnd reads")]
        Version(String),
        /// `ICD` is missing or no object (`:324-327`).
        #[error("the file has no ICD object")]
        NoIcd,
        /// `ICD.library_path` is missing, no string or empty (`:329-332`).
        #[error("ICD has no library_path naming a library")]
        NoLibrary,
    }
}

/// A vendor's file, `text`.
///
/// # Errors
///
/// [`Error`]: what glvnd passes the file by for, a version among them
/// written otherwise than `1`, `1.0` or `1.0.<n>` -- which `sscanf` would
/// also read from `1abc` or `+1.0` --, and an empty library, which only
/// `dlopen` would judge.
pub fn read(text: &[u8]) -> Result<Vendor, Error> {
    let file = json::read(text)?;
    let version = file
        .get("file_format_version")
        .and_then(Json::text)
        .ok_or(Error::NoVersion)?;
    if !one_point_zero(version) {
        return Err(Error::Version(version.to_owned()));
    }
    let icd = file
        .get("ICD")
        .filter(|icd| matches!(icd, Json::Object(_)))
        .ok_or(Error::NoIcd)?;
    let library = icd
        .get("library_path")
        .and_then(Json::text)
        .filter(|library| !library.is_empty())
        .ok_or(Error::NoLibrary)?;
    Ok(Vendor {
        library: library.to_owned(),
    })
}

/// Whether `version` is `1`, `1.0` or `1.0.<digits>`: the forms of the one
/// major and minor glvnd reads (`FILE_FORMAT_VERSION_MAJOR` 1, `_MINOR` 0).
fn one_point_zero(version: &str) -> bool {
    let mut parts = version.split('.');
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("1"), None | Some("0"), None, None) => true,
        (Some("1"), Some("0"), Some(revision), None) => digits(revision),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Vendor, read};
    use crate::json;

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// A vendor's file names its library by `ICD.library_path`, read whatever
    /// the case of its keys, at file format 1.0. Held to: libglvnd 1.7.1's
    /// `libeglvendor.c:273-333`, and Mesa 26.3.3's `50_mesa.json`.
    #[test]
    fn a_vendor_s_file_names_its_library() {
        let mesa = b"{\n    \"file_format_version\" : \"1.0.0\",\n    \"ICD\" : {\n        \"library_path\" : \"libEGL_mesa.so.0\"\n    }\n}\n";
        assert_eq!(
            read(mesa),
            Ok(Vendor {
                library: "libEGL_mesa.so.0".to_owned()
            })
        );
        for version in ["1", "1.0", "1.0.7"] {
            let text = format!(
                r#"{{"FILE_FORMAT_VERSION": "{version}", "icd": {{"Library_Path": "/x.so", "other": 1}}}}"#
            );
            assert!(read(text.as_bytes()).is_ok(), "{version}");
        }
    }

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// Every rule by which glvnd passes a vendor's file by is a refusal here,
    /// a minimal input each (the research's G6-G10; G1-G5 and G13 are the
    /// directory's and the file system's, G11, G12 and G14-G18 the
    /// library's). Held to: `libeglvendor.c:311-333`, `:273-301`.
    #[test]
    fn every_rule_glvnd_passes_a_file_by_is_a_refusal() {
        for (text, want) in [
            (
                &br#"{"a":1,}"#[..],
                Error::Json(json::Error::Syntax(String::new())),
            ),
            (
                br#"{"file_format_version":1.0,"ICD":{"library_path":"x"}}"#,
                Error::NoVersion,
            ),
            (br#"{"ICD":{"library_path":"x"}}"#, Error::NoVersion),
            (
                br#"{"file_format_version":"1.1","ICD":{"library_path":"x"}}"#,
                Error::Version("1.1".to_owned()),
            ),
            (
                br#"{"file_format_version":"2.0","ICD":{"library_path":"x"}}"#,
                Error::Version("2.0".to_owned()),
            ),
            (
                br#"{"file_format_version":"","ICD":{"library_path":"x"}}"#,
                Error::Version(String::new()),
            ),
            (
                br#"{"file_format_version":"1abc","ICD":{"library_path":"x"}}"#,
                Error::Version("1abc".to_owned()),
            ),
            (
                br#"{"file_format_version":"1.0.","ICD":{"library_path":"x"}}"#,
                Error::Version("1.0.".to_owned()),
            ),
            (br#"{"file_format_version":"1.0","ICD":[]}"#, Error::NoIcd),
            (br#"{"file_format_version":"1.0"}"#, Error::NoIcd),
            (
                br#"{"file_format_version":"1.0","ICD":{"library_path":null}}"#,
                Error::NoLibrary,
            ),
            (
                br#"{"file_format_version":"1.0","ICD":{"library_path":""}}"#,
                Error::NoLibrary,
            ),
            (br"[]", Error::NoVersion),
        ] {
            let read = read(text).map_err(|error| match error {
                Error::Json(json::Error::Syntax(_)) => {
                    Error::Json(json::Error::Syntax(String::new()))
                }
                other => other,
            });
            assert_eq!(read, Err(want), "{}", String::from_utf8_lossy(text));
        }
    }
}
