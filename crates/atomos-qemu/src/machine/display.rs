// SPDX-License-Identifier: Apache-2.0

//! A machine's screen ([`Display`]), and the monitors on the heads of a
//! virtio GPU ([`Monitors`]): what its firmware and its kernel find there,
//! as `Machine::arguments` tells QEMU it.
//!
//! Nothing of a screen is shown on this host. What it shows is served by
//! QEMU's VNC server on a socket in the machine's directory
//! ([`super::Machine::screen`]): QEMU sends a client each change of it as
//! a framebuffer update, which is what a test reads the screen by and
//! waits on (RFC 6143). A screen that draws in 3D has its frames drawn by
//! virglrenderer on a render node of this host's
//! ([`super::Machine::render_node`]) and read back by QEMU's
//! `egl-headless` display into the picture its VNC server serves.

use std::path::PathBuf;

/// A machine's screen: the card QEMU plugs into the display's slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    /// None.
    None,
    /// A virtio GPU that draws in 3D (`virtio-vga-gl`): the guest's Mesa
    /// draws through its `virtio_gpu` driver by virgl, and QEMU's
    /// virglrenderer draws each command on this host's render node, as a
    /// machine's graphics unit draws (decision 0113 GR-18; D-20261224-1343
    /// and -1346: no drawing on the processor in anything atomos ships, the
    /// test images included). It has a VGA card's interface for the
    /// firmware, so that the firmware's screen and its logo are on it as on
    /// a PC; a mode set scans out a buffer of the guest's own and clears
    /// none.
    VirtioVgaGl,
    /// A virtio GPU without 3D (`virtio-vga`): a card a mode can be set on
    /// and nothing drawn on in 3D, as a machine without a graphics unit
    /// has -- what a desktop that needs one says it lacks on (roadmap
    /// 01-gpurequired) -- and the screen of a machine with monitors
    /// ([`Monitors`]), whose sizes QEMU tells over its D-Bus display alone:
    /// QEMU 10.0.13 joins no 3D card's frames to VNC beside that display,
    /// so such a machine draws on its processor, its pictures keyed by
    /// that drawer, until the block 03-monitorframes reads them with 3D
    /// (the coordinator's ruling of 2026-12-30). It is the screen, too, of
    /// the desktop machine its memory budgets are judged on, set on a
    /// machine drawn in software and held there until roadmap M0.703 sets
    /// one for a machine drawn on its GPU (the coordinator, 2026-12-30).
    VirtioVga,
}

impl Display {
    /// The device QEMU is told to plug in for it, where there is one.
    #[must_use]
    pub const fn device(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::VirtioVgaGl => Some("virtio-vga-gl"),
            Self::VirtioVga => Some("virtio-vga"),
        }
    }

    /// Whether it draws in 3D, on a render node of this host's
    /// ([`super::Machine::render_node`]).
    #[must_use]
    pub const fn draws_in_3d(self) -> bool {
        matches!(self, Self::VirtioVgaGl)
    }
}

/// The mode a screen's card offers its machine first, as its one monitor's
/// preferred mode, in pixels wide and high, where nothing asks another
/// ([`super::Machine::mode`]): told to the card by `Machine::arguments`
/// (its `xres` and `yres`), so that the mode a compositor sets there and
/// the size a test reads its screen at are one value, never a size a test
/// assumes of the card.
pub const MODE: (u32, u32) = (1280, 800);

impl Display {
    /// The adapter every machine a test boots an image on has: a screen, as
    /// the machine it stands for has one -- hardware's console is its
    /// screen, the first virtual terminal its kernel takes where its line
    /// names no console, and a virtual machine's is the screen and the
    /// serial line (Q-075), the screen a hypervisor gives every machine
    /// unless told not to (KubeVirt's `autoattachGraphicsDevice`) --
    /// whatever shows on it or does not: what the console's password agent
    /// asks and a failure says there is on a screen, as on the machine
    /// (archreview-r9 item 3a). A graphics unit, as every machine a desktop
    /// or a kiosk runs on has one (D-20261226-1715-2). Chosen here once, for
    /// `atomos test` and the acceptance tests alike, so that a machine's
    /// screen is asked of the same card wherever it is tested.
    pub const OF_A_MACHINE: Self = Self::VirtioVgaGl;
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
/// starts it lets it run once they are told. QEMU 10.0 makes the D-Bus
/// display only by `-display` -- `-object dbus-display` is refused -- so
/// it is the machine's one display, and one that draws in 3D keeps the
/// GL context to itself and serves no VNC client beside it: a machine
/// with monitors has [`Display::VirtioVga`].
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
    /// kiosk's and the desktop's acceptance tests, which read their screens
    /// over the VNC socket, and the kernel's console of a machine whose line
    /// names none, the first virtual terminal: every machine a test boots an
    /// image on has a GPU that draws in 3D on the render node it is given,
    /// in the display's slot, read back by `egl-headless` and served on the
    /// socket in its directory.
    #[test]
    fn every_machine_a_test_boots_has_a_gpu_that_draws_in_3d_on_its_render_node() {
        let machine = Machine {
            display: Display::OF_A_MACHINE,
            render_node: Some(PathBuf::from("/dev/dri/renderD129")),
            ..bare()
        };
        assert_eq!(Display::OF_A_MACHINE.device(), Some("virtio-vga-gl"));
        assert!(Display::OF_A_MACHINE.draws_in_3d());
        assert!(machine.slots().expect("placed").display.is_some());
        let said = told(&machine);
        assert!(
            said.contains(
                " -display egl-headless,rendernode=/dev/dri/renderD129 -vnc vnc=unix:screen.sock "
            ),
            "{said}"
        );
        assert!(
            said.ends_with(" -device virtio-vga-gl,xres=1280,yres=800,addr=0x01"),
            "{said}"
        );
        // Asked at another size, the card offers that mode first.
        let wide = told(&Machine {
            mode: (1920, 1080),
            ..machine
        });
        assert!(
            wide.ends_with(" -device virtio-vga-gl,xres=1920,yres=1080,addr=0x01"),
            "{wide}"
        );
        assert_eq!(super::MODE, (1280, 800));
    }

    #[test]
    fn a_screen_that_draws_in_3d_is_refused_without_a_render_node() {
        // Requirement: QEMU draws a 3D card's frames on the render node
        // the side that starts it chose; none is ever left for QEMU to
        // take (its first in the order the directory lists them, which may
        // be a GPU's or vgem's). Technique: partition (a 3D card with a
        // node, without one; the card without 3D and none, without one).
        // Oracle: QEMU 10.0's `egl-headless,rendernode=`.
        let without = Machine {
            display: Display::VirtioVgaGl,
            ..bare()
        };
        assert_eq!(without.arguments(), Err(Error::NoRenderNode));
        for display in [Display::VirtioVga, Display::None] {
            let machine = Machine { display, ..bare() };
            assert!(!display.draws_in_3d());
            assert!(machine.arguments().is_ok(), "{display:?}");
        }
    }

    #[test]
    fn the_card_without_3d_is_served_on_the_socket_beside_no_display_of_qemu_s() {
        // Requirement: a screen without 3D is read through the same VNC
        // socket as one with it, and no other display of QEMU's runs; a
        // machine without a screen serves none. Technique: partition.
        // Oracle: QEMU 10.0's `-display none` and `-vnc vnc=unix:`.
        let flat = told(&Machine {
            display: Display::VirtioVga,
            ..bare()
        });
        assert!(
            flat.contains(" -display none -vnc vnc=unix:screen.sock "),
            "{flat}"
        );
        assert!(
            flat.ends_with(" -device virtio-vga,xres=1280,yres=800,addr=0x01"),
            "{flat}"
        );
        let none = told(&bare());
        assert!(!none.contains("-vnc"), "{none}");
        // The socket below the directory, as every socket is.
        let elsewhere = Machine {
            display: Display::VirtioVga,
            screen: PathBuf::from("/run/other/screen.sock"),
            ..bare()
        };
        assert!(matches!(elsewhere.arguments(), Err(Error::Socket(_))));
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
                " -nodefaults -no-user-config -display dbus,addr=unix:path=display.bus \
                 -vnc vnc=unix:screen.sock -S "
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
        // Requirement: a monitor's size is told a virtio GPU without 3D
        // alone, which has one to sixteen heads. Technique: partition and
        // boundary (0, 1, 16, 17 monitors; each other screen). Oracle: the
        // virtio specification's VIRTIO_GPU_MAX_SCANOUTS and QEMU's
        // ui_info, which a virtio GPU alone takes, over a D-Bus display
        // that serves no VNC client beside a GL context.
        for display in [Display::None, Display::VirtioVgaGl] {
            let machine = Machine {
                display,
                render_node: Some(PathBuf::from("/dev/dri/renderD128")),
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
