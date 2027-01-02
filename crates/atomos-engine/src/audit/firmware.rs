// SPDX-License-Identifier: Apache-2.0

//! The rule of a firmware file nobody laid: every file and link under
//! `/usr/lib/firmware` is the kernel step's, as its record names it with
//! the bytes it reaches, or a package's, and never both
//! ([`every_firmware_file_has_one_owner`]) -- what [`super::fit_to_ship`]
//! asks of a finished image.

use atomos_config::expectations::FIRMWARE_RECORD;
use atomos_modulekit::rootfs::{Content, Rootfs};

use super::{Carries, FIRMWARE, Reached, packaged_paths, reached};

/// Every file and link under `/usr/lib/firmware` has one owner: the kernel
/// step's record, with the bytes it reaches, or a package (the rule "A
/// firmware file nobody laid" of the audit). What [`super::fit_to_ship`] asks of
/// the finished image.
///
/// # Errors
///
/// [`Carries::Firmware`], naming the first path that has none, or two, or
/// other bytes than the record names.
pub fn every_firmware_file_has_one_owner(image: &Rootfs) -> Result<(), Carries> {
    let entries = image.entries();
    let recorded: std::collections::BTreeMap<String, String> = entries
        .get(FIRMWARE_RECORD.trim_start_matches('/'))
        .and_then(|entry| match &entry.content {
            Content::File(contents) => Some(String::from_utf8_lossy(contents).into_owned()),
            _ => None,
        })
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once("  "))
        .map(|(sha256, path)| (path.trim_start_matches('/').to_owned(), sha256.to_owned()))
        .collect();
    let packaged = packaged_paths(image);
    // Each file's SHA-256 once, however many links reach it.
    let mut digests: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let below = entries
        .range::<str, _>((
            std::ops::Bound::Included(FIRMWARE),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(path, _)| path.starts_with(FIRMWARE));
    for (path, entry) in below {
        if matches!(entry.content, Content::Directory) {
            continue;
        }
        let carries = |why: String| Carries::Firmware {
            path: format!("/{path}"),
            why,
        };
        match (recorded.get(path.as_str()), packaged.get(path.as_str())) {
            (Some(_), Some(owner)) => {
                return Err(carries(format!(
                    "is named by the firmware's record and installed by a package ({owner}): two \
                     owners"
                )));
            }
            (None, Some(_)) => {}
            (None, None) => match reached(image, path) {
                // A link that reaches a directory of the firmware's holds
                // no bytes; the files below it are asked at their own
                // paths. One that reaches out of it would let the kernel
                // load what no claim holds.
                Some(Reached::Directory(directory)) if directory.starts_with(FIRMWARE) => {}
                _ => {
                    return Err(carries(
                        "is named by neither the firmware's record nor a package's list or \
                         alternatives"
                            .to_owned(),
                    ));
                }
            },
            (Some(sha256), None) => {
                let laid = match reached(image, path) {
                    Some(Reached::File(file, bytes)) => {
                        digests
                            .entry(file)
                            .or_insert_with(|| {
                                atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                                    bytes,
                                ))
                            })
                            .as_str()
                            == sha256.as_str()
                    }
                    _ => false,
                };
                if !laid {
                    return Err(carries(
                        "is not what the firmware's record names: its bytes are not the ones \
                         laid, or it reaches no file"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}
