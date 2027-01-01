// SPDX-License-Identifier: Apache-2.0

//! A layer's manifest in `vulkan/implicit_layer.d` or
//! `vulkan/explicit_layer.d` (`loader_add_layer_properties`,
//! `loader.c:2649-2743`; `loader_read_layer_json`, `:2283-2628`):
//!
//! ```json
//! { "file_format_version": "1.2.1",
//!   "layer": { "name": "VK_LAYER_MESA_device_select", "type": "GLOBAL",
//!              "library_path": "libVkLayer_MESA_device_select.so",
//!              "api_version": "1.4.303", "implementation_version": "1",
//!              "description": "Linux device selection layer",
//!              "disable_environment": { "NODEVICE_SELECT": "1" } } }
//! ```
//!
//! Whether a layer is implicit -- loaded into every application unless its
//! variable disables it -- or explicit -- loaded where an application asks
//! for it by name -- is the directory's, never the manifest's (`:2331`).

use super::{for_this_machine, version};
use crate::json::{self, Json};

/// Where a layer's manifest lies, which decides what kind of layer it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Directory {
    /// `implicit_layer.d`: loaded into every application.
    Implicit,
    /// `explicit_layer.d`: loaded where an application names it.
    Explicit,
}

/// A layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// Its name, by which an application asks for it.
    pub name: String,
    /// Its library, as `library_path` names it.
    pub library: String,
}

atomos_error::error! {
    /// Why a text is no layer's manifest the loader takes whole.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is no JSON cJSON reads alike (L1).
        #[error(transparent)]
        Json(#[from] json::Error),
        /// The manifest is no object (L2).
        #[error("the manifest is no object")]
        NoObject,
        /// `file_format_version` is missing or no version (L3).
        #[error("the manifest has no file_format_version of three numbers")]
        NoVersion,
        /// Neither `layers` nor `layer` (L4), or `layers` no array.
        #[error("the manifest has no layer object and no layers array")]
        NoLayers,
        /// An element of `layers` is no object (L5).
        #[error("an element of layers is no object")]
        NotALayer,
        /// `layer` is followed by other keys (L6): the loader refuses the file
        /// from format 1.0.1, and reads the keys as layers before it.
        #[error("layer is followed by the key {0:?}")]
        AfterLayer(String),
        /// A layer's string field is missing, no string, or longer than the
        /// loader's 256 bytes hold with its escapes (L7, L8, L11, L13, L14).
        #[error("a layer has no {0} string the loader holds")]
        Field(&'static str),
        /// A layer's type is neither `INSTANCE` nor `GLOBAL` (L9, L10).
        #[error("the layer {name} has the type {kind:?}, neither INSTANCE nor GLOBAL")]
        Kind {
            /// The layer.
            name: String,
            /// Its type.
            kind: String,
        },
        /// A layer's `api_version` is no version the loader takes (L12).
        #[error("the layer {name}'s api_version {version:?} is no version the loader takes")]
        ApiVersion {
            /// The layer.
            name: String,
            /// Its version.
            version: String,
        },
        /// A layer without a library that lists other layers: a meta-layer,
        /// which the loader no longer takes (L15).
        #[error("the layer {0} is a meta-layer, which the loader no longer takes")]
        Meta(String),
        /// A layer has no `library_path` string naming a library (L16).
        #[error("the layer {0} has no library_path naming a library")]
        NoLibrary(String),
        /// An implicit layer has no `disable_environment` whose first member is
        /// a string (L17, L18).
        #[error("the implicit layer {0} has no disable_environment variable")]
        NoDisable(String),
        /// A layer's `library_arch` says 32 bits (L19).
        #[error("the layer {0} is for a 32-bit library")]
        Arch(String),
        /// Two layers of the manifest have one name (L20 within one file).
        #[error("the layer {0} is written twice")]
        Twice(String),
    }
}

/// The most bytes a layer's name or description takes in the loader's
/// buffer of 256, its two quotes and its escapes counted
/// (`loader_json.c:213-234`, `cJSON.c:299-352`).
pub const LONGEST: usize = 254;

/// The bytes the loader's printer takes for `text` past its quotes.
fn printed(text: &str) -> usize {
    text.bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => 2,
            0..0x20 => 6,
            _ => 1,
        })
        .sum()
}

/// A layer's manifest, `text`, found in `directory`.
///
/// # Errors
///
/// [`Error`]: each rule by which the loader passes the manifest or one of
/// its layers by.
pub fn read(text: &[u8], directory: Directory) -> Result<Vec<Layer>, Error> {
    let manifest = json::read(text)?;
    let keys = manifest.keys().ok_or(Error::NoObject)?;
    manifest
        .get("file_format_version")
        .and_then(Json::text)
        .filter(|format| version(format))
        .ok_or(Error::NoVersion)?;
    let entries: Vec<&Json> = if let Some(layers) = manifest.get("layers") {
        let Json::Array(layers) = layers else {
            return Err(Error::NoLayers);
        };
        layers.iter().collect()
    } else if let Some(layer) = manifest.get("layer") {
        let at = keys
            .iter()
            .position(|key| key.eq_ignore_ascii_case("layer"))
            .unwrap_or(keys.len());
        if let Some(after) = keys.get(at + 1) {
            return Err(Error::AfterLayer((*after).to_owned()));
        }
        vec![layer]
    } else {
        return Err(Error::NoLayers);
    };
    let mut layers: Vec<Layer> = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for entry in entries {
        let layer = one(entry, directory)?;
        if !names.insert(layer.name.clone()) {
            return Err(Error::Twice(layer.name));
        }
        layers.push(layer);
    }
    Ok(layers)
}

/// One layer of a manifest.
fn one(entry: &Json, directory: Directory) -> Result<Layer, Error> {
    if !matches!(entry, Json::Object(_)) {
        return Err(Error::NotALayer);
    }
    let field = |key: &'static str| {
        entry
            .get(key)
            .and_then(Json::text)
            .filter(|text| printed(text) <= LONGEST)
            .ok_or(Error::Field(key))
    };
    // A layer without a name is one no application can ask for, and one
    // the build could not name.
    let name = field("name")?.to_owned();
    if name.is_empty() {
        return Err(Error::Field("name"));
    }
    let kind = field("type")?;
    if kind != "INSTANCE" && kind != "GLOBAL" {
        return Err(Error::Kind {
            name,
            kind: kind.to_owned(),
        });
    }
    let api_version = field("api_version")?;
    if !version(api_version) {
        return Err(Error::ApiVersion {
            name,
            version: api_version.to_owned(),
        });
    }
    field("implementation_version")?;
    field("description")?;
    let library = match entry.get("library_path").and_then(Json::text) {
        Some(library) if !library.is_empty() => library.to_owned(),
        _ if entry.get("component_layers").is_some() => return Err(Error::Meta(name)),
        _ => return Err(Error::NoLibrary(name)),
    };
    if directory == Directory::Implicit {
        let disabled = match entry.get("disable_environment") {
            Some(Json::Object(members)) => {
                matches!(members.first(), Some((_, Json::String(_))))
            }
            _ => false,
        };
        if !disabled {
            return Err(Error::NoDisable(name));
        }
    }
    if !for_this_machine(entry) {
        return Err(Error::Arch(name));
    }
    Ok(Layer { name, library })
}

#[cfg(test)]
mod tests {
    use super::{Directory, Error, LONGEST, Layer, read};
    use crate::json;

    /// A layer's object, with `extra` members after the required ones.
    fn layer(name: &str, extra: &str) -> String {
        format!(
            r#"{{"name": "{name}", "type": "GLOBAL", "library_path": "libVkLayer_x.so", "api_version": "1.4.303", "implementation_version": "1", "description": "d"{extra}}}"#
        )
    }

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// A manifest of one layer and one of several, explicit and implicit, the
    /// latter with its variable. Held to: the loader's
    /// `loader.c:2649-2743`, `:2283-2628`.
    #[test]
    fn a_layer_s_manifest_names_each_layer_and_its_library() {
        let one = format!(
            r#"{{"file_format_version": "1.2.1", "layer": {}}}"#,
            layer("VK_LAYER_a", "")
        );
        assert_eq!(
            read(one.as_bytes(), Directory::Explicit),
            Ok(vec![Layer {
                name: "VK_LAYER_a".to_owned(),
                library: "libVkLayer_x.so".to_owned(),
            }])
        );
        let several = format!(
            r#"{{"file_format_version": "1.0.1", "layers": [{}, {}]}}"#,
            layer("VK_LAYER_a", r#", "disable_environment": {"NO_A": "1"}"#),
            layer("VK_LAYER_b", r#", "disable_environment": {"NO_B": ""}"#)
        );
        let read = read(several.as_bytes(), Directory::Implicit).expect("read");
        assert_eq!(
            read.iter()
                .map(|layer| layer.name.as_str())
                .collect::<Vec<_>>(),
            ["VK_LAYER_a", "VK_LAYER_b"]
        );
    }

    /// A manifest of the one layer `layer`.
    fn manifest(layer: &str) -> String {
        format!(r#"{{"file_format_version": "1.2.1", "layer": {layer}}}"#)
    }

    /// A manifest of a layer without its key `key`.
    fn without(key: &str) -> String {
        let full = layer("VK_LAYER_a", "");
        let start = full.find(&format!("\"{key}\"")).expect("a key");
        let end = full[start..]
            .find(", ")
            .map_or(full.len() - 1, |at| start + at + 2);
        let mut cut = full.clone();
        cut.replace_range(start..end, "");
        manifest(&cut.replace(", }", "}"))
    }

    /// A manifest of a layer whose name is `length` bytes.
    fn long(length: usize) -> String {
        manifest(&layer(&"n".repeat(length), ""))
    }

    /// Each manifest, read from its directory, refused for its reason; the
    /// JSON's own words are not compared.
    fn refuses(rows: Vec<(String, Directory, Error)>) {
        for (text, directory, want) in rows {
            let read = read(text.as_bytes(), directory).map_err(|error| match error {
                Error::Json(json::Error::Syntax(_)) => {
                    Error::Json(json::Error::Syntax(String::new()))
                }
                other => other,
            });
            assert_eq!(read, Err(want), "{text}");
        }
    }

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// Every rule by which the loader passes a layer's manifest by is a
    /// refusal, a minimal input each (L1-L6, and L20 within a file). Held
    /// to: `loader.c:2283-2743`, `loader_json.c:213-234`.
    #[test]
    fn every_rule_the_loader_passes_a_manifest_by_is_a_refusal() {
        refuses(vec![
            (
                "[".to_owned(),
                Directory::Explicit,
                Error::Json(json::Error::Syntax(String::new())),
            ),
            ("[]".to_owned(), Directory::Explicit, Error::NoObject),
            (
                r#"{"layer": {}}"#.to_owned(),
                Directory::Explicit,
                Error::NoVersion,
            ),
            (
                r#"{"file_format_version": "1.0"}"#.to_owned(),
                Directory::Explicit,
                Error::NoVersion,
            ),
            (
                r#"{"file_format_version": "1.0.0"}"#.to_owned(),
                Directory::Explicit,
                Error::NoLayers,
            ),
            (
                r#"{"file_format_version": "1.0.0", "layers": {}}"#.to_owned(),
                Directory::Explicit,
                Error::NoLayers,
            ),
            (
                format!(
                    r#"{{"file_format_version": "1.0.1", "layers": [{}, 1]}}"#,
                    layer("VK_LAYER_a", "")
                ),
                Directory::Explicit,
                Error::NotALayer,
            ),
            (
                format!(
                    r#"{{"file_format_version": "1.0.1", "layer": {}, "x": 0}}"#,
                    layer("VK_LAYER_a", "")
                ),
                Directory::Explicit,
                Error::AfterLayer("x".to_owned()),
            ),
            (
                format!(
                    r#"{{"file_format_version": "1.0.1", "layers": [{}, {}]}}"#,
                    layer("VK_LAYER_a", ""),
                    layer("VK_LAYER_a", "")
                ),
                Directory::Explicit,
                Error::Twice("VK_LAYER_a".to_owned()),
            ),
        ]);
    }

    /// Verifies: REQ-IMAGE-327. Technique: partition, boundary. Oracle: specification.
    /// Every rule by which the loader passes a layer by is a refusal, a
    /// minimal input each (L7-L19; the others are the environment's and
    /// the library's), and a name of 254 printed bytes is held where 255
    /// is not. Held to: `loader.c:2283-2743`.
    #[test]
    fn every_rule_the_loader_passes_a_layer_by_is_a_refusal() {
        refuses(vec![
            (without("name"), Directory::Explicit, Error::Field("name")),
            (without("type"), Directory::Explicit, Error::Field("type")),
            (
                manifest(&layer("VK_LAYER_a", "").replace("GLOBAL", "DEVICE")),
                Directory::Explicit,
                Error::Kind {
                    name: "VK_LAYER_a".to_owned(),
                    kind: "DEVICE".to_owned(),
                },
            ),
            (
                manifest(&layer("VK_LAYER_a", "").replace("GLOBAL", "instance")),
                Directory::Explicit,
                Error::Kind {
                    name: "VK_LAYER_a".to_owned(),
                    kind: "instance".to_owned(),
                },
            ),
            (
                without("api_version"),
                Directory::Explicit,
                Error::Field("api_version"),
            ),
            (
                manifest(&layer("VK_LAYER_a", "").replace("1.4.303", "1.1.3.0")),
                Directory::Explicit,
                Error::ApiVersion {
                    name: "VK_LAYER_a".to_owned(),
                    version: "1.1.3.0".to_owned(),
                },
            ),
            (
                without("implementation_version"),
                Directory::Explicit,
                Error::Field("implementation_version"),
            ),
            (
                manifest(&layer("VK_LAYER_a", "").replace(
                    r#""implementation_version": "1""#,
                    r#""implementation_version": 1"#,
                )),
                Directory::Explicit,
                Error::Field("implementation_version"),
            ),
            (
                without("description"),
                Directory::Explicit,
                Error::Field("description"),
            ),
            (
                manifest(&layer("VK_LAYER_a", "").replace(
                    r#""library_path": "libVkLayer_x.so", "#,
                    r#""component_layers": ["B"], "#,
                )),
                Directory::Explicit,
                Error::Meta("VK_LAYER_a".to_owned()),
            ),
            (
                without("library_path"),
                Directory::Explicit,
                Error::NoLibrary("VK_LAYER_a".to_owned()),
            ),
            (
                manifest(&layer("VK_LAYER_a", "")),
                Directory::Implicit,
                Error::NoDisable("VK_LAYER_a".to_owned()),
            ),
            (
                manifest(&layer("VK_LAYER_a", r#", "disable_environment": {"X": 1}"#)),
                Directory::Implicit,
                Error::NoDisable("VK_LAYER_a".to_owned()),
            ),
            (
                manifest(&layer("VK_LAYER_a", r#", "disable_environment": ["X"]"#)),
                Directory::Implicit,
                Error::NoDisable("VK_LAYER_a".to_owned()),
            ),
            (
                manifest(&layer("VK_LAYER_a", r#", "library_arch": "32""#)),
                Directory::Explicit,
                Error::Arch("VK_LAYER_a".to_owned()),
            ),
            (long(0), Directory::Explicit, Error::Field("name")),
            (
                manifest(&layer(&format!("{}\\u0001", "n".repeat(LONGEST - 5)), "")),
                Directory::Explicit,
                Error::Field("name"),
            ),
            (long(LONGEST + 1), Directory::Explicit, Error::Field("name")),
            (
                manifest(
                    &layer(r#"a\"b"#, "").replace("\"d\"", &format!("\"{}\"", "\\n".repeat(128))),
                ),
                Directory::Explicit,
                Error::Field("description"),
            ),
        ]);
        assert!(read(long(LONGEST).as_bytes(), Directory::Explicit).is_ok());
    }
}
