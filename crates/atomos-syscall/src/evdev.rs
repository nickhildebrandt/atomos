// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Written from the kernel's UAPI header `linux/input.h` (Linux 6.12).
//!
//! An event device's absolute axes, as `EVIOCGABS` reads them from its
//! node (`/dev/input/eventN`): what the kernel holds a touchpad's or a
//! tablet's coordinates to -- the range, the noise it filters, the dead
//! zone and the units a millimetre has -- which the device's sysfs does
//! not say. The hardware test harness's input capture reads them, so that
//! a virtual device can be made with the real one's axes (decision 0263,
//! roadmap M22.102).

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

/// `ABS_MAX`: the last absolute axis an event device can have.
pub const ABSOLUTE_MAX: u16 = raw::evdev::ABSOLUTE_MAX;

/// An absolute axis, `struct input_absinfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AbsoluteAxis {
    /// The last value the device reported.
    pub value: i32,
    /// The least value.
    pub minimum: i32,
    /// The most value.
    pub maximum: i32,
    /// The noise the kernel filters out.
    pub fuzz: i32,
    /// The dead zone about the centre.
    pub flat: i32,
    /// Units a millimetre, or a radian for a rotation.
    pub resolution: i32,
}

impl From<raw::uinput::AbsoluteInformation> for AbsoluteAxis {
    fn from(information: raw::uinput::AbsoluteInformation) -> Self {
        Self {
            value: information.value,
            minimum: information.minimum,
            maximum: information.maximum,
            fuzz: information.fuzz,
            flat: information.flat,
            resolution: information.resolution,
        }
    }
}

/// `EVIOCGABS(axis)` of the event device `device`.
///
/// # Errors
///
/// `EINVAL` for an axis past [`ABSOLUTE_MAX`], before any call; what the
/// kernel answered otherwise -- `ENOTTY` for a descriptor of no event
/// device, `EINVAL` for an axis the device does not have.
pub fn absolute_axis(device: impl AsFd, axis: u16) -> Result<AbsoluteAxis, Errno> {
    asked(|information| raw::evdev::absolute_information(device.as_fd(), axis, information))
}

/// The axis `ask` wrote into the structure it was lent, where it did.
fn asked(
    ask: impl FnOnce(&mut raw::uinput::AbsoluteInformation) -> Result<(), Errno>,
) -> Result<AbsoluteAxis, Errno> {
    let mut information = raw::uinput::AbsoluteInformation::default();
    ask(&mut information)?;
    Ok(AbsoluteAxis::from(information))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{ABSOLUTE_MAX, AbsoluteAxis, absolute_axis};
    use crate::raw;

    #[test]
    fn the_request_is_evdev_s_eviocgabs_of_the_axis() {
        // `EVIOCGABS(ABS_X)` and `EVIOCGABS(ABS_MAX)` as the header's
        // `_IOR('E', 0x40 + abs, struct input_absinfo)` makes them.
        assert_eq!(raw::evdev::absolute_request(0), 0x8018_4540);
        assert_eq!(raw::evdev::absolute_request(ABSOLUTE_MAX), 0x8018_457f);
    }

    #[test]
    fn an_axis_past_the_last_is_refused_before_the_kernel_is_asked() {
        // A descriptor of no event device: the kernel would say ENOTTY, so
        // EINVAL is the refusal made before it.
        let null = std::fs::File::open("/dev/null").expect("opened");
        assert_eq!(absolute_axis(&null, ABSOLUTE_MAX + 1), Err(Errno::INVAL));
        assert_eq!(absolute_axis(&null, 0), Err(Errno::NOTTY));
    }

    #[test]
    fn an_axis_the_kernel_wrote_is_read_and_a_refusal_is_said() {
        // As the kernel answers for a touchpad's X axis.
        let axis = super::asked(|information| {
            information.minimum = 0;
            information.maximum = 3_826;
            information.resolution = 31;
            Ok(())
        });
        assert_eq!(
            axis,
            Ok(AbsoluteAxis {
                value: 0,
                minimum: 0,
                maximum: 3_826,
                fuzz: 0,
                flat: 0,
                resolution: 31
            })
        );
        assert_eq!(super::asked(|_| Err(Errno::INVAL)), Err(Errno::INVAL));
    }

    #[test]
    fn an_axis_is_the_structure_the_kernel_wrote_field_for_field() {
        let axis = AbsoluteAxis::from(raw::uinput::AbsoluteInformation {
            value: 1,
            minimum: 2,
            maximum: 3,
            fuzz: 4,
            flat: 5,
            resolution: 6,
        });
        assert_eq!(
            axis,
            AbsoluteAxis {
                value: 1,
                minimum: 2,
                maximum: 3,
                fuzz: 4,
                flat: 5,
                resolution: 6
            }
        );
    }
}
