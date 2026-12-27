// SPDX-License-Identifier: Apache-2.0

//! What is proprietary in an image: the parts its hardware support needs,
//! always taken (the owner, 2026-12-29, D-20261229-1147-10;
//! [decision 0118](../../../docs/decisions/0118-one-consent-for-everything-proprietary.md)
//! as amended).
//!
//! Every image carries the proprietary parts that are well maintained and
//! that its hardware needs -- **processor microcode**, the **firmware** of
//! its hardware, and the **codecs under patent pools** its video and sound
//! are decoded with -- and nothing asks or switches it: whoever builds an
//! atomos image agrees to their terms, which the manual's page [`PAGE`]
//! names part by part, and the build says so in one line ([`SAID`]).
//! NVIDIA's own driver is none of it: NVIDIA's graphics are not in atomos
//! 1.0 (D-20261227-1051).
//!
//! What a machine takes follows from what atomos knows of its hardware, and
//! from nothing else (Q-465, Q-466): the codecs wherever something decodes
//! video or sound; on a real machine alone the microcode of both vendors
//! and every firmware file the drivers of its network, its storage and each
//! hardware category it names ask for (the `kernel` module's, from
//! linux-firmware's release and SOF's: roadmap M24.15) -- a `vm` target
//! carries none, whatever hardware category it names
//! ([`microcode_and_firmware`]).

use crate::schema::{Config, Target};

/// The manual's page that says which proprietary parts an image carries,
/// from whom, under which licence, and that building an image agrees to
/// them: from the repository's root.
pub const PAGE: &str = "manual/src/concepts/what-is-not-free.md";

/// What `atomos build` says of it, once, before it builds: followed by
/// [`PAGE`].
pub const SAID: &str = "an atomos image carries the proprietary parts its hardware needs -- \
                        processor microcode, firmware, codecs under patent pools -- and building \
                        one agrees to their terms";

/// Whether the machine's image carries the processor microcode of both
/// vendors, loaded early from the UKI, and the firmware files its drivers
/// ask for (the `kernel` module's, roadmap M24.15): on a real machine, where the processor is not known when the image is built and
/// the other vendor's is inert. Never on a virtual machine: the kernel does
/// not load microcode under a hypervisor -- `check_loader_disabled_bsp()`
/// keeps the loader off where CPUID leaf 1 sets ECX bit 31 -- as the host
/// applies its processor's, and virtual hardware needs no firmware.
#[must_use]
pub fn microcode_and_firmware(config: &Config) -> bool {
    config.target.value != Target::Vm
}

#[cfg(test)]
mod tests {
    use super::{PAGE, SAID};
    use crate::schema::removed::{Proprietary, Removal as _};

    /// Requirement: the page the build's line names is the manual's page.
    /// Technique: the one page. Oracle: the repository's tree.
    #[test]
    fn the_page_the_build_names_is_there() {
        let page = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../manual/src/concepts/what-is-not-free.md"
        );
        assert!(std::path::Path::new(page).is_file(), "{page}");
    }

    /// Requirement: the removed key's refusal names the page the build's
    /// line names, so that a page moved and [`PAGE`] changed cannot leave
    /// the refusal naming the old one, and says what the line says.
    /// Technique: the one removal. Oracle: [`PAGE`] and the owner's words.
    #[test]
    fn the_removed_key_names_the_page_the_build_names() {
        assert!(Proprietary::WHY.contains(PAGE), "{}", Proprietary::WHY);
        assert!(SAID.contains("its hardware needs"), "{SAID}");
        assert!(
            Proprietary::WHY.contains("proprietary parts its hardware needs"),
            "{}",
            Proprietary::WHY
        );
    }
}
