// SPDX-License-Identifier: Apache-2.0

//! Vulkan's drivers and layers: the JSON manifests of `vulkan/icd.d`,
//! `vulkan/implicit_layer.d` and `vulkan/explicit_layer.d`, read as the
//! Vulkan loader 1.4.372 reads them (`loader/loader.c`).
//!
//! - [`driver`]: a driver's manifest, one installable client driver each.
//! - [`layer`]: a layer's manifest, one layer or several.
//!
//! A library is named by an absolute path, by a bare soname the loader
//! searches for, or by a path relative to the manifest's directory as it
//! was found (`combine_manifest_directory_and_library_path`,
//! `loader.c:2169-2225`).

pub mod driver;
pub mod layer;

use crate::json::Json;

/// A version the loader reads from a string (`loader_parse_version_string`,
/// `loader.c:619-653`), written in one of the two forms it is meant to be:
/// `major.minor.patch`, or `0.major.minor.patch` -- a variant other than 0
/// being a version the loader refuses (`:3502-3509`, `:2353-2360`) -- each
/// number within its field of `VK_MAKE_API_VERSION`: a major past 127
/// spills into the variant, a minor past 1023 or a patch past 4095 into
/// the field above it.
fn version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    let numbers: Option<Vec<u32>> = parts
        .iter()
        .map(|part| {
            (!part.is_empty() && part.len() <= 5 && part.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect();
    let within =
        |major: u32, minor: u32, patch: u32| major <= 127 && minor <= 1023 && patch <= 4095;
    match numbers.as_deref() {
        Some(&([major, minor, patch] | [0, major, minor, patch])) => within(major, minor, patch),
        _ => false,
    }
}

/// Whether a manifest's `library_arch` is for this machine: the loader
/// compares its first two bytes with `32` and `64` and passes by the
/// other word size (`:3522-3532`, `:2604-2614`). atomos builds for 64 bits
/// alone; a manifest for 32 bits is one no loader of it takes.
fn for_this_machine(manifest: &Json) -> bool {
    manifest
        .get("library_arch")
        .and_then(Json::text)
        .is_none_or(|arch| !arch.starts_with("32"))
}

#[cfg(test)]
mod tests {
    use super::version;

    /// Verifies: REQ-IMAGE-327. Technique: boundary. Oracle: specification.
    /// A version is three numbers, or four with the variant 0, each within
    /// its field; anything the loader would read otherwise -- a variant, a
    /// sign, junk, a number past its field -- is refused. Held to:
    /// `loader.c:619-653`, `:3502-3509`.
    #[test]
    fn a_version_is_three_numbers_or_four_with_the_variant_zero() {
        for good in ["1.4.363", "0.1.4.300", "1.0.0", "00.1.2.3", "127.1023.4095"] {
            assert!(version(good), "{good}");
        }
        for bad in [
            "1.1.0.0",
            "1.4",
            "1",
            "1.4.x",
            "+1.4.3",
            "1..3",
            "",
            "1.4.3.2.1",
            "1.4.123456",
            "128.0.0",
            "1.1024.0",
            "1.4.4096",
            "0.128.0.0",
        ] {
            assert!(!version(bad), "{bad}");
        }
    }
}
