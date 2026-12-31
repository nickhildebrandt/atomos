// SPDX-License-Identifier: Apache-2.0

//! The render nodes of this host's a machine whose screen draws in 3D is
//! drawn on (`machine::Display::VirtioVgaGl`): each `renderD<n>` the
//! kernel's DRM class lists (`/sys/class/drm`), its device node under
//! `/dev/dri`, and the driver its device is bound to -- read from the
//! class's links, never guessed from a name. QEMU, told no node, takes the
//! first its directory lists, a GPU's or vgem's alike (QEMU 10.0,
//! `qemu_drm_rendernode_open`); so the side that starts it chooses one and
//! tells it ([`crate::machine::Machine::render_node`]):
//!
//! - **A test's pictures** are drawn on vgem's node ([`of_vgem`]): vgem has
//!   no hardware, so Mesa's llvmpipe draws virglrenderer's commands on this
//!   host's processor, and a picture's pixels are those of the drawer its
//!   references were blessed under, never of whichever GPU the host has.
//! - **`atomos test`** takes no picture, and draws on a GPU's node where
//!   the host has one, vgem's else ([`for_atomos_test`]), and says which.
//!
//! Without a node, nothing that draws in 3D starts (D-20261226-1715-2: no
//! drawing on the processor in anything atomos ships, not as a fallback):
//! the caller says what to load, [`VGEM`].

use std::path::{Path, PathBuf};

/// Where the kernel lists its DRM devices: each a link to the device's
/// directory, whose `device/driver` links to the driver it is bound to.
pub const CLASS: &str = "/sys/class/drm";

/// Where udev makes the DRM devices' nodes.
pub const NODES: &str = "/dev/dri";

/// The kernel's virtual GEM provider, whose render node has no hardware
/// behind it (`CONFIG_DRM_VGEM`, Debian's `vgem.ko`): loaded by
/// `modprobe vgem`.
pub const VGEM: &str = "vgem";

/// The version of this host's Mesa, which draws a test's pictures on vgem's
/// node -- llvmpipe through virglrenderer, in QEMU's process -- as dpkg
/// writes it: the one `ci/tools.tsv` pins its Mesa packages at
/// (`libgl1-mesa-dri` and its kin), which the preflight holds the host to
/// and atomos-ci's tests hold this to. Half of the key a test's references
/// are blessed under (`atomos_testkit::screen::Drawer`): a picture's pixels
/// move with it.
pub const MESA: &str = "25.0.7-2+deb13u1";

/// What a render node's name begins with: `renderD` and its minor number.
const RENDER: &str = "renderD";

/// The bus of a device no hardware is behind, which vgem registers its own
/// on, under its own name and bound to no driver (Linux 6.12,
/// `drivers/gpu/drm/vgem/vgem_drv.c`, `platform_device_register_simple`).
const PLATFORM: &str = "platform";

/// A render node of the host's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderNode {
    /// Its device node: `/dev/dri/renderD128`.
    pub path: PathBuf,
    /// The driver its device is bound to, as the kernel names it --
    /// `amdgpu`, `i915` -- or, for a device on the platform bus that no
    /// driver binds, the name its module registered it under: `vgem`.
    pub driver: String,
}

impl RenderNode {
    /// Whether it is vgem's ([`VGEM`]).
    #[must_use]
    pub fn is_vgem(&self) -> bool {
        self.driver == VGEM
    }
}

impl std::fmt::Display for RenderNode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({})", self.path.display(), self.driver)
    }
}

/// The render nodes the DRM class at `class` lists, in the order of their
/// minor numbers, each its node under `nodes` and the driver its device is
/// bound to, by the kernel's links of the device: its `driver` link, or for
/// a platform device no driver binds, as vgem's, the device's own name. A
/// node whose device has neither is no node to draw on, and is left out.
///
/// # Errors
///
/// Where the class cannot be read: a kernel without DRM has no
/// `/sys/class/drm` (`ErrorKind::NotFound`).
pub fn listed(class: &Path, nodes: &Path) -> Result<Vec<RenderNode>, std::io::Error> {
    let mut listed: Vec<(u32, RenderNode)> = Vec::new();
    for entry in std::fs::read_dir(class)? {
        let name = entry?.file_name();
        let Some(minor) = name
            .to_str()
            .and_then(|name| name.strip_prefix(RENDER))
            .and_then(|minor| minor.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(driver) = driver_of(&class.join(&name).join("device")) else {
            continue;
        };
        listed.push((
            minor,
            RenderNode {
                path: nodes.join(&name),
                driver,
            },
        ));
    }
    listed.sort_by_key(|(minor, _)| *minor);
    Ok(listed.into_iter().map(|(_, node)| node).collect())
}

/// What drives the device at `device`, by the kernel's links of it: the
/// driver its `driver` link names; for a device on the [`PLATFORM`] bus --
/// its `subsystem` link's -- that no driver binds, as vgem's, the device's
/// own name, its module's; none for any other device bound to no driver.
fn driver_of(device: &Path) -> Option<String> {
    let named = |link: &Path| {
        let target = std::fs::read_link(link).ok()?;
        target.file_name()?.to_str().map(str::to_owned)
    };
    named(&device.join("driver")).or_else(|| {
        if named(&device.join("subsystem")).as_deref() == Some(PLATFORM) {
            named(device)
        } else {
            None
        }
    })
}

/// The render nodes of this host's ([`listed`] from [`CLASS`] and
/// [`NODES`]): none where the kernel has no DRM.
#[must_use]
pub fn host() -> Vec<RenderNode> {
    listed(Path::new(CLASS), Path::new(NODES)).unwrap_or_default()
}

/// vgem's node among `nodes`, which a test's pictures are drawn on.
#[must_use]
pub fn of_vgem(nodes: &[RenderNode]) -> Option<&RenderNode> {
    nodes.iter().find(|node| node.is_vgem())
}

/// The node `atomos test` draws on among `nodes`: a GPU's first, in the
/// order of their minor numbers, and vgem's where there is none.
#[must_use]
pub fn for_atomos_test(nodes: &[RenderNode]) -> Option<&RenderNode> {
    nodes
        .iter()
        .find(|node| !node.is_vgem())
        .or_else(|| of_vgem(nodes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::{CLASS, NODES, RenderNode, for_atomos_test, host, listed, of_vgem};

    /// How a device is driven, as the kernel's links say it.
    #[derive(Clone, Copy)]
    enum Driven {
        /// A PCI device bound to this driver: a GPU's.
        Bound(&'static str),
        /// A device on the platform bus under this name, bound to no
        /// driver: vgem's.
        Platform(&'static str),
        /// A PCI device bound to no driver.
        Unbound,
    }

    /// A DRM class in `class` as the kernel lays it out: each of `devices`
    /// a directory of its own -- on the platform bus under its name, or on
    /// PCI -- with its card's and its render node's entries, the link to
    /// its bus and the one to its driver where it is bound; the class's
    /// entries links to them.
    fn laid(class: &Path, devices: &[(&str, &str, Driven)]) {
        std::fs::create_dir_all(class.join("drm")).expect("the class");
        for bus in ["pci", "platform"] {
            std::fs::create_dir_all(class.join("bus").join(bus)).expect("the bus");
        }
        for (index, (card, render, driven)) in devices.iter().enumerate() {
            let (device, bus) = match driven {
                Driven::Platform(name) => (class.join("devices/platform").join(name), "platform"),
                Driven::Bound(_) | Driven::Unbound => (
                    class
                        .join("devices/pci")
                        .join(format!("0000:00:0{index}.0")),
                    "pci",
                ),
            };
            for node in [card, render] {
                std::fs::create_dir_all(device.join("drm").join(node)).expect("its node");
                symlink(device.join("drm").join(node), class.join("drm").join(node))
                    .expect("the class's link");
                symlink(&device, device.join("drm").join(node).join("device")).expect("its device");
            }
            symlink(class.join("bus").join(bus), device.join("subsystem")).expect("its bus");
            if let Driven::Bound(driver) = driven {
                let bound = class.join("drivers").join(driver);
                std::fs::create_dir_all(&bound).expect("the driver");
                symlink(&bound, device.join("driver")).expect("bound");
            }
        }
    }

    fn node(name: &str, driver: &str) -> RenderNode {
        RenderNode {
            path: Path::new("/dev/dri").join(name),
            driver: driver.to_owned(),
        }
    }

    /// The nodes of a class laid as `devices`.
    fn nodes_of(devices: &[(&str, &str, Driven)]) -> Vec<RenderNode> {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        laid(temporary.path(), devices);
        listed(&temporary.path().join("drm"), Path::new("/dev/dri")).expect("listed")
    }

    #[test]
    fn a_test_draws_on_vgem_and_atomos_test_on_a_gpu_where_the_host_has_one() {
        // Requirement: a test's pictures are drawn on vgem's node, never a
        // GPU's, and `atomos test` takes a GPU's first and vgem's where
        // there is none; neither takes a node without a driver, and none
        // is chosen on a host without one. Technique: partition -- none,
        // vgem alone, a GPU and vgem (the GPU listed first, and listed
        // after), a PCI node bound to no driver. Oracle: the class's links,
        // as the kernel lays them out (Documentation/ABI/testing/sysfs-class)
        // -- vgem's device on the platform bus, bound to no driver (Linux
        // 6.12's vgem_drv.c).
        let none = nodes_of(&[]);
        assert_eq!(none, []);
        assert_eq!(of_vgem(&none), None);
        assert_eq!(for_atomos_test(&none), None);

        let vgem = nodes_of(&[("card0", "renderD128", Driven::Platform("vgem"))]);
        assert_eq!(vgem, [node("renderD128", "vgem")]);
        assert_eq!(of_vgem(&vgem), Some(&node("renderD128", "vgem")));
        assert_eq!(for_atomos_test(&vgem), Some(&node("renderD128", "vgem")));

        // A GPU, vgem loaded after it; and vgem loaded first, the GPU's
        // node after it: the order of minor numbers, whichever the
        // directory lists first.
        for devices in [
            [
                ("card0", "renderD128", Driven::Bound("amdgpu")),
                ("card1", "renderD129", Driven::Platform("vgem")),
            ],
            [
                ("card1", "renderD129", Driven::Bound("amdgpu")),
                ("card0", "renderD128", Driven::Platform("vgem")),
            ],
        ] {
            let both = nodes_of(&devices);
            let gpu = both
                .iter()
                .find(|node| node.driver == "amdgpu")
                .expect("the GPU");
            let vgem = both.iter().find(|node| node.is_vgem()).expect("vgem");
            assert_eq!(of_vgem(&both), Some(vgem), "{both:?}");
            assert_eq!(for_atomos_test(&both), Some(gpu), "{both:?}");
            assert!(both.windows(2).all(|pair| pair[0].path < pair[1].path));
        }

        // A PCI device bound to no driver is no node, and a card's primary
        // node never one.
        let unbound = nodes_of(&[
            ("card0", "renderD128", Driven::Unbound),
            ("card1", "renderD129", Driven::Platform("vgem")),
        ]);
        assert_eq!(unbound, [node("renderD129", "vgem")]);
    }

    #[test]
    fn a_host_without_drm_lists_no_class_and_a_node_is_said_with_its_driver() {
        // Requirement: a kernel without DRM (the Azure cloud kernel's, no
        // `CONFIG_DRM`) has no class to read, which is said as the system
        // says it; a node is said by its path and its driver. Technique:
        // error guessing. Oracle: io::ErrorKind::NotFound.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let absent = listed(&temporary.path().join("drm"), Path::new("/dev/dri"));
        assert_eq!(
            absent.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
        assert_eq!(
            node("renderD128", "vgem").to_string(),
            "/dev/dri/renderD128 (vgem)"
        );
    }

    #[test]
    fn the_host_s_nodes_are_those_its_kernel_s_class_lists_or_none() {
        // Requirement: the host's render nodes are read from the kernel's
        // own class and node directories, and a kernel without DRM gives
        // none rather than an error. Technique: equivalence, on whichever
        // host runs it -- none on a kernel without DRM, vgem's on a build
        // host. Oracle: the class's listing itself, its absence as none.
        assert_eq!(
            host(),
            listed(Path::new(CLASS), Path::new(NODES)).unwrap_or_default()
        );
    }
}
