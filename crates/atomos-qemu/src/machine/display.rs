// SPDX-License-Identifier: Apache-2.0

//! A machine's screen ([`Display`]), and the monitors on the heads of a
//! virtio GPU ([`Monitors`]): what its firmware and its kernel find there,
//! as `Machine::arguments` tells QEMU it.

use std::path::PathBuf;

/// A machine's screen. Nothing of it is shown on this host: what a person
/// would see is asked over QMP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    /// None.
    None,
    /// QEMU's standard VGA card, which the kernel drives by `bochs-drm`.
    Vga,
    /// A virtio GPU with a VGA card's interface for the firmware
    /// (`virtio-vga`), which the kernel drives by `virtio_gpu`: a mode set
    /// scans out a buffer of the guest's own, and clears none.
    VirtioVga,
}

impl Display {
    /// The device QEMU is told to plug in for it, where there is one.
    #[must_use]
    pub fn device(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Vga => Some("VGA"),
            Self::VirtioVga => Some("virtio-vga"),
        }
    }
}

impl Display {
    /// The adapter every machine a test boots an image on has: a screen, as
    /// the machine it stands for has one -- hardware's console is its
    /// screen, the first virtual terminal its kernel takes where its line
    /// names no console, and a virtual machine's is the screen and the
    /// serial line (Q-075), the screen a hypervisor gives every machine
    /// unless told not to (KubeVirt's `autoattachGraphicsDevice`) --
    /// whatever shows on it or does not: what the console's password agent
    /// asks and a failure says there is on a screen, as on the machine
    /// (archreview-r9 item 3a). Chosen here once, for `atomos test` and the
    /// acceptance tests alike, so that a machine's screen is asked of the
    /// same card wherever it is tested.
    pub const OF_A_MACHINE: Self = Self::Vga;
}

/// The most heads a virtio GPU has, `VIRTIO_GPU_MAX_SCANOUTS` of the
/// virtio specification (1.3, 5.7.4): as many monitors as a machine can be
/// given.
pub const HEADS: usize = 16;

/// A monitor on a head of a machine's virtio GPU: what a person's monitor
/// tells its computer, said to QEMU, which makes the monitor's EDID of it
/// -- its mode the EDID's preferred timing, its size the EDID's -- and
/// tells the GPU's driver the head's size, as it does for a window of a
/// display of its own on a person's desktop (`virtio_gpu_ui_info`,
/// QEMU 10.0). What a compositor chooses for the monitor -- its mode, its
/// scale from the density -- it chooses from these, as from a real
/// monitor's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Monitor {
    /// The pixels across and down of its mode.
    pub pixels: (u32, u32),
    /// The size of its picture, in millimetres across and down: the
    /// kernel reads it from the EDID to the centimetre (`width_cm`), so a
    /// size in whole centimetres is told it whole.
    pub millimetres: (u16, u16),
}

/// The monitors on a machine's virtio GPU, and the bus they are told it
/// over. QEMU has no option for a monitor's size: its D-Bus display joins
/// the bus at [`Monitors::bus`] (`-display dbus,addr=`), and each monitor
/// is told it there, `org.qemu.Display1.Console.SetUIInfo` of the console
/// of its head, by the side that starts QEMU -- before the machine runs,
/// so that its firmware and its kernel find each monitor as it is: a
/// machine with monitors is held before its first instruction whatever
/// its [`Start`](super::Start) says
/// ([`Machine::arguments`](super::Machine::arguments)), and the side that
/// starts it lets it run once they are told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Monitors {
    /// The bus's socket, below the machine's directory, as every socket of
    /// the machine's is: served by the side that starts QEMU.
    pub bus: PathBuf,
    /// One monitor a head, in the heads' order: the GPU is made with as
    /// many heads (`max_outputs`), from one to [`HEADS`].
    pub plugged: Vec<Monitor>,
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::{Display, Monitor, Monitors};
    use crate::machine::tests::{bare, told};
    use crate::machine::{Error, HEADS, Machine, Start};

    /// Verifies: REQ-TESTIMAGE-13. Technique: partition. Oracle: the
    /// kiosk's and the desktop's acceptance tests, which ask their screens
    /// of a VGA card, and the kernel's console of a machine whose line names
    /// none, the first virtual terminal: every machine a test boots an image
    /// on has a card QEMU plugs in, in the display's slot.
    #[test]
    fn every_machine_a_test_boots_has_a_vga_card_in_its_display_s_slot() {
        let machine = Machine {
            display: Display::OF_A_MACHINE,
            ..bare()
        };
        assert_eq!(Display::OF_A_MACHINE.device(), Some("VGA"));
        assert!(machine.slots().expect("placed").display.is_some());
        assert!(
            told(&machine).contains(" -device VGA,"),
            "{}",
            told(&machine)
        );
    }

    /// A machine with `count` monitors on its virtio GPU, their bus's
    /// socket `bus` in its directory, its processors to run as `start`
    /// says.
    fn with_monitors(count: usize, bus: &str, start: Start) -> Machine {
        let monitor = Monitor {
            pixels: (1920, 1200),
            millimetres: (300, 190),
        };
        Machine {
            display: Display::VirtioVga,
            monitors: Some(Monitors {
                bus: PathBuf::from(bus),
                plugged: vec![monitor; count],
            }),
            start,
            ..bare()
        }
    }

    /// The value QEMU is told after `-display`.
    fn display_told(machine: &Machine) -> String {
        let told = machine.arguments().expect("told");
        let at = told
            .iter()
            .position(|word| word == "-display")
            .expect("-display");
        told[at + 1].clone()
    }

    #[test]
    fn a_machine_s_monitors_are_told_its_virtio_gpu_over_the_bus_before_it_runs() {
        // Requirement: QEMU has no option for a monitor's size; a machine
        // with monitors has its D-Bus display join their bus, by the
        // socket's name in its directory, a head for each monitor, and is
        // held before its first instruction -- whatever its start says --
        // so that they are told before its firmware looks. Technique:
        // partition (one head, two, held and running). Oracle: QEMU 10.0's
        // `-display dbus,addr=`, `max_outputs` and `-S`.
        let one = told(&with_monitors(1, "/run/m/display.bus", Start::Running));
        assert!(
            one.contains(
                " -nodefaults -no-user-config -display dbus,addr=unix:path=display.bus -S "
            ),
            "{one}"
        );
        assert!(
            one.ends_with("-device virtio-vga,max_outputs=1,addr=0x01"),
            "{one}"
        );
        assert_eq!(one.matches(" -S ").count(), 1, "{one}");
        let two = told(&with_monitors(2, "/run/m/display.bus", Start::Held));
        assert!(
            two.ends_with("-device virtio-vga,max_outputs=2,addr=0x01"),
            "{two}"
        );
        assert_eq!(two.matches(" -S ").count(), 1, "{two}");
        // As many as a virtio GPU has heads.
        let most = with_monitors(HEADS, "/run/m/display.bus", Start::Running);
        assert!(display_told(&most).starts_with("dbus,"));
    }

    #[test]
    fn monitors_are_refused_where_no_virtio_gpu_has_heads_for_them() {
        // Requirement: a monitor's size is told a virtio GPU alone, which
        // has one to sixteen heads. Technique: partition and boundary (0,
        // 1, 16, 17 monitors; each other screen). Oracle: the virtio
        // specification's VIRTIO_GPU_MAX_SCANOUTS and QEMU's ui_info,
        // which a virtio GPU alone takes.
        for display in [Display::None, Display::Vga] {
            let machine = Machine {
                display,
                ..with_monitors(1, "/run/m/display.bus", Start::Running)
            };
            assert_eq!(
                machine.arguments(),
                Err(Error::MonitorsNeedVirtioGpu { display }),
                "{display:?}"
            );
        }
        for count in [0, HEADS + 1] {
            assert_eq!(
                with_monitors(count, "/run/m/display.bus", Start::Running).arguments(),
                Err(Error::HeadCount { count })
            );
        }
        // Their bus's socket below the directory, as every socket is.
        assert!(matches!(
            with_monitors(1, "/run/other/display.bus", Start::Running).arguments(),
            Err(Error::Socket(_))
        ));
    }

    #[test]
    fn a_bus_s_socket_that_is_no_utf_8_is_told_by_its_bytes_escaped() {
        // Requirement: a monitors' bus's socket is told whatever bytes its
        // name holds, none replaced. Technique: error guessing (a byte no
        // UTF-8 holds). Oracle: the D-Bus Specification's escaping, `%`
        // and the byte's two hexadecimal digits.
        use std::os::unix::ffi::OsStrExt as _;

        let mut machine = with_monitors(1, "/run/m/display.bus", Start::Running);
        machine.monitors.as_mut().expect("monitors").bus =
            PathBuf::from(std::ffi::OsStr::from_bytes(b"/run/m/\xffdisplay.bus"));
        assert_eq!(display_told(&machine), "dbus,addr=unix:path=%FFdisplay.bus");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_bus_s_socket_is_told_as_a_d_bus_address_says_it_and_qemu_takes_it_whole(
            name in "[ -~]{1,40}"
                .prop_filter("a name in the directory", |name| {
                    !name.starts_with('/')
                        && name.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
                }),
        ) {
            // Requirement: the bus's socket is told by its name in the
            // directory, whatever that name holds, as a D-Bus address's
            // value, in an option QEMU splits at no comma of it.
            // Technique: property over every printable name. Oracle: the
            // D-Bus Specification's grammar, reading the address back;
            // QEMU's option syntax, where a lone comma ends a value.
            let machine = with_monitors(1, &format!("/run/m/{name}"), Start::Running);
            let display = display_told(&machine);
            let address = display.strip_prefix("dbus,addr=").expect("the address");
            prop_assert!(!address.contains(','), "{}", address);
            let read = atomos_dbus::address::read(address).expect("an address");
            prop_assert_eq!(read.len(), 1);
            prop_assert_eq!(read[0].place(), Ok(atomos_dbus::address::Place::Path(PathBuf::from(name))));
        }
    }
}
