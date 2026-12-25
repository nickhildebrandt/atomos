// SPDX-License-Identifier: Apache-2.0

//! The memory controllers' error counters, as the kernel's EDAC keeps them
//! under `/sys/devices/system/edac/mc/mc<N>`
//! (`Documentation/ABI/testing/sysfs-devices-edac`,
//! `Documentation/admin-guide/ras.rst`): each controller's count of the
//! errors its memory corrected (`ce_count`) and of those it could not
//! (`ue_count`), and each memory module's own counts beside the label and
//! the location the kernel gives it (`dimm<M>/` or `rank<M>/`:
//! `dimm_label`, `dimm_location`, `dimm_ce_count`, `dimm_ue_count`).
//!
//! [`controllers`] reads them under a root the caller hands in; the counts
//! are read by [`crate::sysfs::count`], the label and the location by
//! [`label`], each taking exactly what the kernel writes, held to any input
//! by the fuzz target `check_edac_labels`. A count that cannot be read
//! is none, never nought: what is not known is not said to be well.
//!
//! # Example
//!
//! ```
//! use atomos_hardware::edac;
//!
//! // The location's own form, with the space the kernel leaves after it.
//! assert_eq!(edac::label("csrow 0 channel 1 \n"), Some("csrow 0 channel 1"));
//! assert_eq!(edac::label(""), None);
//! ```

use std::path::Path;

use crate::inventory::{Unread, entries, present, text};

/// Where the memory controllers are, under the root of sysfs.
pub const CONTROLLERS: &str = "devices/system/edac/mc";

/// The longest label or location read: the kernel keeps a label in 32
/// bytes (`EDAC_MC_LABEL_LEN`), and a location names three layers at most.
const LONGEST_LABEL: usize = 128;

/// The errors a controller or a module counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Counts {
    /// Those its memory corrected.
    pub corrected: u64,
    /// Those it could not.
    pub uncorrected: u64,
}

/// One memory module a controller knows, `dimm<M>` or `rank<M>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// The kernel's name of it, `dimm0`.
    pub name: String,
    /// The label its board gives it, `DIMM_A1`; none where the kernel says
    /// none.
    pub label: Option<String>,
    /// Where the controller finds it, `csrow 0 channel 1`; none where the
    /// kernel says none.
    pub location: Option<String>,
    /// What it counted; none where its counts cannot be read.
    pub counts: Option<Counts>,
}

/// One memory controller, `mc<N>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    /// The kernel's name of it, `mc0`.
    pub name: String,
    /// What it counted; none where its counts cannot be read.
    pub counts: Option<Counts>,
    /// Its modules, in the order of their names.
    pub modules: Vec<Module>,
}

/// Every memory controller EDAC knows under `sysfs`, the root of a sysfs,
/// in the order of their names; none where the kernel has no EDAC, as a
/// virtual machine's has none.
///
/// # Errors
///
/// [`Unread`] where the controllers' directory or one controller's that is
/// there cannot be listed.
pub fn controllers(sysfs: &Path) -> Result<Vec<Controller>, Unread> {
    let directory = sysfs.join(CONTROLLERS);
    let mut controllers = Vec::new();
    for name in entries(&directory, true)? {
        let name = name.to_string_lossy().into_owned();
        if numbered(&name, "mc").is_none() {
            continue;
        }
        let path = directory.join(&name);
        // A controller taken out between the two listings is not there.
        let Some(listed) = present(&path)? else {
            continue;
        };
        let mut modules = Vec::new();
        for module in listed {
            let module = module.to_string_lossy().into_owned();
            if numbered(&module, "dimm").is_none() && numbered(&module, "rank").is_none() {
                continue;
            }
            let at = path.join(&module);
            let said = |attribute: &str| {
                text(&at.join(attribute))
                    .ok()
                    .and_then(|said| label(&said).map(str::to_owned))
            };
            modules.push(Module {
                label: said("dimm_label"),
                location: said("dimm_location"),
                counts: counts(&at, "dimm_ce_count", "dimm_ue_count"),
                name: module,
            });
        }
        controllers.push(Controller {
            counts: counts(&path, "ce_count", "ue_count"),
            name,
            modules,
        });
    }
    Ok(controllers)
}

/// The counts in `corrected` and `uncorrected` under `at`; none where
/// either cannot be read.
fn counts(at: &Path, corrected: &str, uncorrected: &str) -> Option<Counts> {
    let count = |attribute: &str| {
        text(&at.join(attribute))
            .ok()
            .and_then(|said| crate::sysfs::count(&said))
    };
    Some(Counts {
        corrected: count(corrected)?,
        uncorrected: count(uncorrected)?,
    })
}

/// The number of a name `<prefix><N>`, decimal without a leading nought.
fn numbered(name: &str, prefix: &str) -> Option<u32> {
    let digits = name.strip_prefix(prefix)?;
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    canonical.then(|| digits.parse().ok()).flatten()
}

/// A module's label or location, as `dimm_label` and `dimm_location` say
/// it: printable ASCII and a line's end, the spaces the kernel leaves at
/// its end taken away; none where it is empty -- the kernel writes nothing
/// at all for a label nobody set.
#[must_use]
pub fn label(text: &str) -> Option<&str> {
    let said = text.strip_suffix('\n')?.trim_end_matches(' ');
    let fits = !said.is_empty()
        && said.len() <= LONGEST_LABEL
        && said
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic());
    fits.then_some(said)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Controller, Counts, Module, controllers, label};

    /// `contents` written at `path` under `root`.
    fn put(root: &Path, path: &str, contents: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, contents).expect("written");
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of what `dimm_label` and `dimm_location`
    /// hold (`drivers/edac/edac_mc_sysfs.c`): a label, a location with the
    /// space after its last layer, nothing at all; anything else refused.
    #[test]
    fn a_label_and_a_location_read_as_the_kernel_writes_them() {
        assert_eq!(label("DIMM_A1\n"), Some("DIMM_A1"));
        assert_eq!(
            label("CPU_SrcID#0_Ha#0_Chan#0_DIMM#0\n"),
            Some("CPU_SrcID#0_Ha#0_Chan#0_DIMM#0")
        );
        assert_eq!(label("csrow 0 channel 1 \n"), Some("csrow 0 channel 1"));
        let longest = format!("{}\n", "a".repeat(128));
        assert_eq!(label(&longest), Some(&longest[..128]));
        for none in [
            String::new(),
            "\n".to_owned(),
            "   \n".to_owned(),
            "DIMM_A1".to_owned(),
            "tab\there\n".to_owned(),
            "two\nlines\n".to_owned(),
            "k\u{e4}\n".to_owned(),
            format!("{}\n", "a".repeat(129)),
        ] {
            assert_eq!(label(&none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-4. Technique: partition. Oracle: specification.
    /// A sysfs laid out as EDAC lays out two controllers -- one with two
    /// modules, one module's counts unreadable; one with counts that say
    /// what the kernel never writes -- the entries beside them that are no
    /// controller and no module, and a controller taken out while it was
    /// listed.
    #[test]
    fn every_controller_is_read_with_its_modules_and_an_unread_count_is_none() {
        let root = tempfile::tempdir().expect("a directory");
        let sysfs = root.path();
        assert_eq!(controllers(sysfs).expect("listed").len(), 0);
        for (path, contents) in [
            ("devices/system/edac/mc/mc0/ce_count", "3\n"),
            ("devices/system/edac/mc/mc0/ue_count", "0\n"),
            (
                "devices/system/edac/mc/mc0/mc_name",
                "Skylake Socket#0 IMC#0\n",
            ),
            ("devices/system/edac/mc/mc0/dimm0/dimm_label", "DIMM_A1\n"),
            (
                "devices/system/edac/mc/mc0/dimm0/dimm_location",
                "channel 0 slot 0 \n",
            ),
            ("devices/system/edac/mc/mc0/dimm0/dimm_ce_count", "3\n"),
            ("devices/system/edac/mc/mc0/dimm0/dimm_ue_count", "0\n"),
            ("devices/system/edac/mc/mc0/rank1/dimm_label", ""),
            ("devices/system/edac/mc/mc0/rank1/dimm_ce_count", "0\n"),
            ("devices/system/edac/mc/mc0/power/control", "auto\n"),
            ("devices/system/edac/mc/mc1/ce_count", "-1\n"),
            ("devices/system/edac/mc/mc1/ue_count", "0\n"),
            ("devices/system/edac/mc/power/control", "auto\n"),
            ("devices/system/edac/mc/mc01/ce_count", "0\n"),
        ] {
            put(sysfs, path, contents);
        }
        // A controller taken out between the two listings is not there.
        std::os::unix::fs::symlink(
            sysfs.join("devices/gone"),
            sysfs.join("devices/system/edac/mc/mc7"),
        )
        .expect("linked");
        let read = controllers(sysfs).expect("read");
        assert_eq!(
            read,
            [
                Controller {
                    name: "mc0".to_owned(),
                    counts: Some(Counts {
                        corrected: 3,
                        uncorrected: 0
                    }),
                    modules: vec![
                        Module {
                            name: "dimm0".to_owned(),
                            label: Some("DIMM_A1".to_owned()),
                            location: Some("channel 0 slot 0".to_owned()),
                            counts: Some(Counts {
                                corrected: 3,
                                uncorrected: 0
                            }),
                        },
                        Module {
                            name: "rank1".to_owned(),
                            label: None,
                            location: None,
                            counts: None,
                        },
                    ],
                },
                Controller {
                    name: "mc1".to_owned(),
                    counts: None,
                    modules: Vec::new(),
                },
            ]
        );
        // A controller's directory that is a file cannot be listed.
        put(sysfs, "devices/system/edac/mc/mc2", "");
        assert!(controllers(sysfs).is_err());
    }
}
