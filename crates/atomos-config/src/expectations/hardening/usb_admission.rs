// SPDX-License-Identifier: Apache-2.0

//! The USB admission service's words and units (decision 0310): the
//! kernel's word that holds new USB devices, which images carry it, and the
//! service's two units, enforced and held under their ceilings on every
//! image.

/// The kernel's word that holds every new USB device without a
/// configuration, and every controller's interfaces, until the admission
/// service decides (decision 0310): what `atomos-hotplug`'s unit is started
/// on (`ConditionKernelCommandLine=`), and what PID 1 holds the controllers
/// by while it looks for the system.
pub const USB_HOLDING: &str = "usbcore.authorized_default=0";

/// The switch of decision 0310 (the owner, 2026-12-23, item 8): the words of
/// [`USB_HOLDING`] every image's command line carries. None, until the test
/// laptop proves the admission service and the known devices, the question
/// after unlocking, the lock before sleep and Q-651 are there (the
/// decision's "The switch"); then [`USB_HOLDING`], and once every image
/// holds, this constant goes and the word joins those every image's line
/// carries ([`kernel_command_line`](super::kernel_command_line)). A
/// test's image takes the word by its fitting alone.
pub const USB_HOLDING_SHIPPED: &[&str] = &[];

/// The words no image's own command line may carry yet: [`USB_HOLDING`],
/// while the admission service hears presence as root with the system bus
/// in reach -- a full administrator (decision 0310, "The unit") -- until a
/// process that is not root relays presence to it (roadmap M4.176; the
/// coordinator's ruling of 2026-12-24 10:05). The image build refuses a
/// line that holds one; a test's fitting adds the word after it.
pub const USB_HOLDING_UNRELAYED: &[&str] = &[USB_HOLDING];

/// The USB admission service's unit, without `.service` (decision 0310,
/// "The unit"): written on every image, started where the kernel holds new
/// USB devices.
pub const ADMISSION_UNIT: &str = "atomos-hotplug";

/// The unit that opens every gate where the admission service could not
/// run, without `.service`.
pub const OPENING_UNIT: &str = "atomos-hotplug-open";

/// The USB admission service's unit ([`ADMISSION_UNIT`]), as
/// [`ENFORCED`](super::ENFORCED) names it: atomos-config's tests hold it
/// to that name.
pub(super) const ADMISSION_SERVICE: &str = "atomos-hotplug.service";

/// The unit that opens every gate ([`OPENING_UNIT`]), as
/// [`ENFORCED`](super::ENFORCED) names it.
pub(super) const OPENING_SERVICE: &str = "atomos-hotplug-open.service";

/// The USB admission service and its opening, held under their ceilings
/// on every image (decision 0310).
pub(super) fn admission() -> [String; 2] {
    [
        format!("{ADMISSION_UNIT}.service"),
        format!("{OPENING_UNIT}.service"),
    ]
}
