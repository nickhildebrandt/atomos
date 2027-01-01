// SPDX-License-Identifier: Apache-2.0

//! An EGL display: the surfaceless one, which draws without any surface
//! or output on one of the machine's EGL devices and is what the headless
//! compositor and every test draw on, or a GBM device's (the `gbm`
//! module).
//!
//! The surfaceless display's device is this crate's choice, never Mesa's:
//! it is made on EGL's device platform (`EGL_EXT_platform_device`), not on
//! Mesa's surfaceless platform (`EGL_MESA_platform_surfaceless`), which
//! chooses a render node itself and, in Mesa 25.0.7, closes that node's
//! descriptor twice where it cannot make a screen on it -- vgem's, on the
//! build machines, twice in each process. A close of a number another
//! thread was given in between closes that thread's file, whatever it is:
//! the compositor's tests aborted on it, a Rust descriptor found closed in
//! one program and libudev's in another (the block descriptorclosedtwice,
//! traced by `strace -k`). The device platform's refusal of the same node
//! closes it once.
//!
//! A GPU's device is taken only where Mesa draws its display with a driver
//! of the GPU. Where the render node has no driver, as vgem's has none,
//! Mesa 25.0.7 retries with its software rasteriser forced, and on the
//! device platform that is `kms_swrast` on the device's primary node
//! (`/dev/dri/card0`). Mesa opens that node itself, wherever the user may
//! open it (group video). Such a display imports a client's DMA-BUF as a
//! dumb buffer and maps it through the node, which the kernel refuses for
//! an imported object (`drm_gem_dumb_map_offset`), and llvmpipe then reads
//! the null map it is left with: the dmabuf tests ended by SIGSEGV on build9
//! (rows `4b5b36512f`, `3e11fc5698`). Its display is terminated, and the
//! next device is tried.
//!
//! A display knows the DRM node it draws on, which a compositor tells its
//! clients as their main device (`zwp_linux_dmabuf_v1`'s feedback): Mesa's
//! Wayland clients draw on the GPU only on a device they are told. A GBM
//! display is made on its node. The surfaceless display's is the render
//! node its chosen device names (`EGL_EXT_device_drm_render_node`), held
//! to be a DRM render node by its file, and learned once, with the choice:
//! a GPU's, which a GPU's driver draws on. A render node a software
//! rasteriser draws on is told to no client
//! ([`Renderer::node`](crate::Renderer::node)): Mesa's clients would take
//! the node for a GPU they draw on. Mesa's software device names no render
//! node.

use std::env;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::OnceLock;

use crate::error::Error;
use crate::gbm::{is_render_number, is_software};
use crate::khronos;
use crate::raw;

/// An initialised EGL display, and what it can do. It is `!Send`: EGL's
/// current context is a thread's, and everything made on a display is
/// used on the thread that made it.
#[derive(Debug, Clone)]
pub struct Display {
    pub(crate) inner: Rc<Inner>,
}

/// What a display holds, shared by every context made on it.
#[derive(Debug)]
pub(crate) struct Inner {
    /// The display (GR-1).
    pub(crate) handle: raw::DisplayHandle,
    /// The config every context and surface of the display is made with,
    /// where it needs one: none on the surfaceless display, which makes
    /// contexts without (`EGL_KHR_no_config_context`).
    pub(crate) config: Option<raw::ConfigHandle>,
    /// The EGL version the display speaks, major and minor.
    pub(crate) version: (i32, i32),
    /// The dmabuf queries, where the display has them (GR-7).
    pub(crate) dmabuf: Option<raw::DmabufQueries>,
    /// Whether the display makes contexts told of a reset of the graphics
    /// unit (`EGL_EXT_create_context_robustness`).
    pub(crate) robustness: bool,
    /// Whether the display makes fences of the kernel's own, a descriptor
    /// another process waits for (`EGL_ANDROID_native_fence_sync`).
    pub(crate) native_fences: bool,
    /// The GBM device of a GBM display, which the EGL display is made on and
    /// must outlive it (GR-1); it terminates the display when it goes.
    pub(crate) device: Option<crate::gbm::Device>,
    /// The device number of the DRM node the display's clients are told to
    /// draw on: for a GBM display, the render node of the GPU whose card it
    /// is made on, or the card itself where the GPU has none; for a
    /// surfaceless display, the render node its chosen EGL device names; or
    /// why it names none.
    pub(crate) node: Result<u64, Nodeless>,
    /// The files of the DRM device a surfaceless display draws on, where
    /// its EGL device names a render node.
    pub(crate) files: Option<DeviceFiles>,
    /// What becomes of a context of the display no renderer holds, once
    /// released: kept for the next renderer on the surfaceless display
    /// (GR-14), destroyed on a GBM display, whose device goes with it.
    pub(crate) retire: fn(&raw::DisplayHandle, &raw::ContextHandle),
}

impl Display {
    /// The surfaceless display, which draws without any surface or output:
    /// the display of the EGL device this crate chose for the process, once:
    /// a GPU's, where one of the machine's gives a display, Mesa's software
    /// rasteriser's where none does or where Mesa's `LIBGL_ALWAYS_SOFTWARE`
    /// asks for it; and the render node it draws on, as that device names
    /// it.
    ///
    /// # Errors
    ///
    /// When EGL cannot name its devices or none gives a display, its EGL is
    /// older than 1.5, or it lacks `EGL_KHR_no_config_context` or
    /// `EGL_KHR_surfaceless_context`.
    pub fn surfaceless() -> Result<Self, Error> {
        let ((handle, version), chosen) = chosen()?;
        let node = chosen.node.clone().map(|(number, _)| number);
        let files = chosen.node.clone().ok().map(|(_, files)| files);
        let extensions = checked(&handle, version)?;
        required(&extensions, "EGL_KHR_no_config_context")?;
        Ok(Self {
            inner: Rc::new(Inner {
                dmabuf: raw::dmabuf_queries(&extensions),
                robustness: has(&extensions, ROBUSTNESS),
                native_fences: has(&extensions, NATIVE_FENCES),
                node,
                files,
                handle,
                version,
                config: None,
                device: None,
                retire: crate::renderer::keep,
            }),
        })
    }

    /// The EGL version the display speaks, major and minor.
    #[must_use]
    pub fn version(&self) -> (i32, i32) {
        self.inner.version
    }
}

/// The extension of a display whose contexts are told of a reset of the
/// graphics unit.
pub(crate) const ROBUSTNESS: &str = "EGL_EXT_create_context_robustness";

/// The extension of a display whose fences are the kernel's own.
pub(crate) const NATIVE_FENCES: &str = "EGL_ANDROID_native_fence_sync";

/// Whether the space-separated `extensions` name `name`: the crate's one
/// test of an extension string, `raw`'s too.
pub(crate) fn has(extensions: &str, name: &str) -> bool {
    extensions
        .split_ascii_whitespace()
        .any(|extension| extension == name)
}

/// The device extension that marks Mesa's software rasteriser
/// (`EGL_MESA_device_software`).
const SOFTWARE_DEVICE: &str = "EGL_MESA_device_software";

/// The drivers of Mesa's software rasteriser, as `EGL_MESA_query_driver`
/// names them: `swrast`, which holds no DRM node, and `kms_swrast`, which
/// draws into a DRM node's dumb buffers.
const SOFTWARE_DRIVERS: [&str; 2] = ["swrast", "kms_swrast"];

/// The device the process's surfaceless displays are made on, chosen once
/// by the first of them, with what it names of its DRM node; where no
/// device gave a display, how many devices EGL named.
static CHOSEN: OnceLock<Result<Chosen, usize>> = OnceLock::new();

/// The process's device, and the render node it names with the device's
/// files, or why it names none: learned once, as it is chosen, since EGL
/// keeps the device until the process ends (GR-25).
#[derive(Debug)]
pub(crate) struct Chosen {
    device: raw::DeviceHandle,
    node: Result<(u64, DeviceFiles), Nodeless>,
}

/// A display, initialised, and the EGL version it speaks.
pub(crate) type Initialised = (raw::DisplayHandle, (i32, i32));

/// The surfaceless display, initialised, the EGL version it speaks and the
/// device chosen for the process. The first call chooses, and every other
/// that comes meanwhile waits for it: the machine's devices in EGL's order,
/// as [`ordered`] puts them, and the first that [`tried`] gives a display.
/// Every later call makes the display of the same device again, which EGL
/// keeps initialised (GR-1), and asks EGL nothing else: no device that
/// failed is asked again.
pub(crate) fn chosen() -> Result<(Initialised, &'static Chosen), Error> {
    let again = |chosen: &Chosen| raw::display(chosen.device.native());
    if let Some(chosen) = CHOSEN.get() {
        return settled(None, chosen.as_ref().map_err(|devices| *devices), again);
    }
    let queries = raw::device_queries(&raw::client_extensions()?)?;
    let devices = queries.devices(queries.device_count()?)?;
    let forced = crate::gbm::is_true(env::var_os("LIBGL_ALWAYS_SOFTWARE").as_deref());
    let mut made = None;
    let chosen = CHOSEN.get_or_init(|| {
        let count = devices.len();
        let kinds = devices
            .into_iter()
            .map(|device| {
                let software = is_software_device(queries, device);
                ((device, software), software)
            })
            .collect();
        ordered(kinds, forced)
            .into_iter()
            .find_map(|(device, software)| {
                made = Some(tried(device, software)?);
                Some(device)
            })
            .map(|device| Chosen {
                device,
                node: device_files(queries, device).and_then(located),
            })
            .ok_or(count)
    });
    settled(made, chosen.as_ref().map_err(|devices| *devices), again)
}

/// The display of `device`, initialised, where it draws as the device says:
/// the display of Mesa's software rasteriser (`software`), or a GPU's that
/// [`drawn_by_its_gpu`]. Any other display is terminated (GR-1), and none
/// is given.
fn tried(device: raw::DeviceHandle, software: bool) -> Option<Initialised> {
    let display = raw::display(device.native()).ok()?;
    if software || drawn_by_its_gpu(&display.0) {
        return Some(display);
    }
    raw::terminate(&display.0);
    None
}

/// Whether Mesa draws `display`, a GPU device's, with a driver of the GPU,
/// as [`by_a_gpu_driver`] reads its answer. A display whose extensions
/// cannot be read is not taken for a GPU's.
fn drawn_by_its_gpu(display: &raw::DisplayHandle) -> bool {
    raw::query_string(display, khronos::EGL_EXTENSIONS).is_ok_and(|extensions| {
        by_a_gpu_driver(raw::driver_queries(&extensions).map(|queries| queries.name(display)))
    })
}

/// Whether the `driver` a display names (`EGL_MESA_query_driver`) is a
/// GPU's: a name, and none of [`SOFTWARE_DRIVERS`]. A display that names
/// no driver, because it lacks the extension or the call fails, is not
/// taken for a GPU's, since whether Mesa draws it in software, on a node it
/// opened itself, cannot be told. atomos's own Mesa has the extension and
/// builds no software driver at all (D-20261226-1715-2, held by
/// atomos-base-line's
/// `mesa_builds_the_supported_hardware_s_drivers_for_wayland_without_llvm`).
fn by_a_gpu_driver(driver: Option<Result<String, Error>>) -> bool {
    driver
        .and_then(Result::ok)
        .is_some_and(|driver| !SOFTWARE_DRIVERS.contains(&driver.as_str()))
}

/// Whether `device` is Mesa's software rasteriser, as its extensions say.
/// A device whose extensions cannot be read is taken for a GPU and tried
/// among them: where it is none it gives no display, and where it is the
/// software rasteriser after all, its display is the one taken.
fn is_software_device(queries: raw::DeviceQueries, device: raw::DeviceHandle) -> bool {
    queries
        .string(device, khronos::EGL_EXTENSIONS)
        .is_ok_and(|extensions| has(&String::from_utf8_lossy(&extensions), SOFTWARE_DEVICE))
}

/// The devices of `kinds`, each with whether it is a software rasteriser,
/// in the order they are tried: every GPU first, then every software
/// rasteriser -- or, where the software rasteriser is `forced` (Mesa's
/// `LIBGL_ALWAYS_SOFTWARE`, which its device platform does not heed for a
/// GPU's device, as its surfaceless platform did), the software
/// rasterisers first --, each kind in the order given.
fn ordered<D>(kinds: Vec<(D, bool)>, forced: bool) -> Vec<D> {
    let (software, gpus): (Vec<_>, Vec<_>) = kinds.into_iter().partition(|(_, soft)| *soft);
    let (first, then) = if forced {
        (software, gpus)
    } else {
        (gpus, software)
    };
    first
        .into_iter()
        .chain(then)
        .map(|(device, _)| device)
        .collect()
}

/// The surfaceless display once the process's device is `chosen`, with
/// that device: the display `made` while this call chose it; else the
/// display of the device chosen before, made `again`; else none, of as
/// many devices as EGL named.
fn settled<T, D: Copy>(
    made: Option<T>,
    chosen: Result<D, usize>,
    again: impl FnOnce(D) -> Result<T, Error>,
) -> Result<(T, D), Error> {
    match (made, chosen) {
        (_, Err(devices)) => Err(Error::NoDevice { devices }),
        (Some(made), Ok(device)) => Ok((made, device)),
        (None, Ok(device)) => again(device).map(|display| (display, device)),
    }
}

/// The files of the DRM device a surfaceless display draws on, as its EGL
/// device names them: its render node, and its primary node -- the card --
/// where EGL names one (`EGL_DRM_DEVICE_FILE_EXT`). Only their names: the
/// compositor opens neither (decision 0293).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFiles {
    /// The render node's file, `/dev/dri/renderD128`.
    pub render: PathBuf,
    /// The primary node's file, `/dev/dri/card0`, where EGL names it.
    pub primary: Option<PathBuf>,
}

atomos_error::error! {
    /// Why a display tells its clients of no DRM node: they then draw in
    /// software, into shared memory.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Nodeless {
        /// The display's device names no render node: Mesa's software device,
        /// which answers with none and `EGL_SUCCESS` (Mesa 25.0.7, measured), a
        /// DRM device without one, or a device that has no such string
        /// (`EGL_BAD_PARAMETER`).
        #[error("the display's device names no DRM render node (EGL said {code:#x})")]
        NoRenderNode {
            /// `eglGetError`'s code.
            code: i32,
        },
        /// The file the display's device names as its render node could not be
        /// asked what it is.
        #[error("the render node {path:?} the display's device names could not be asked: {kind}")]
        Unreadable {
            /// The file.
            path: PathBuf,
            /// What the kernel said.
            kind: io::ErrorKind,
        },
        /// The file the display's device names as its render node is no DRM
        /// render node: not a character device of DRM's major number and a
        /// render node's minor.
        #[error("the file {path:?} the display's device names is no DRM render node")]
        NotRenderNode {
            /// The file.
            path: PathBuf,
        },
        /// The render node is drawn on by a software rasteriser, which Mesa
        /// loads on a node it has no driver for: a client told it would take it
        /// for a GPU.
        #[error("the display's render node is drawn on by {renderer}, a software rasteriser")]
        Software {
            /// What GL said it renders with.
            renderer: String,
        },
    }
}

/// The files `device`, the chosen one, names (GR-25): its render node's,
/// or why there is none, and its primary node's where it names one --
/// Mesa's software device names neither.
fn device_files(
    queries: raw::DeviceQueries,
    device: raw::DeviceHandle,
) -> Result<(Vec<u8>, Option<Vec<u8>>), Nodeless> {
    let primary = queries
        .string(device, khronos::EGL_DRM_DEVICE_FILE_EXT)
        .ok();
    let render = queries
        .string(device, khronos::EGL_DRM_RENDER_NODE_FILE_EXT)
        .map_err(|code| Nodeless::NoRenderNode { code });
    render.map(|render| (render, primary))
}

/// The device number of the render node `render` names, with the device's
/// files -- their names as EGL gave their bytes, never read lossily --,
/// once the file is a DRM render node's.
fn located((render, primary): (Vec<u8>, Option<Vec<u8>>)) -> Result<(u64, DeviceFiles), Nodeless> {
    let render = PathBuf::from(OsString::from_vec(render));
    let primary = primary.map(|primary| PathBuf::from(OsString::from_vec(primary)));
    render_node_number(render.clone()).map(|number| (number, DeviceFiles { render, primary }))
}

/// The device number of the render node `path` names, once its file is a
/// DRM render node's.
fn render_node_number(path: PathBuf) -> Result<u64, Nodeless> {
    match std::fs::metadata(&path) {
        Ok(metadata) => render_number(path, metadata.file_type().is_char_device(), metadata.rdev()),
        Err(error) => Err(Nodeless::Unreadable {
            path,
            kind: error.kind(),
        }),
    }
}

/// `number`, the device number of the file `path`, where the file is a
/// character device (`character`) of a DRM render node's number.
fn render_number(path: PathBuf, character: bool, number: u64) -> Result<u64, Nodeless> {
    if character && is_render_number(number) {
        return Ok(number);
    }
    Err(Nodeless::NotRenderNode { path })
}

/// What a display's clients are told is the node they draw on, of the
/// display's `node` and `renderer`, what GL renders with: a surfaceless
/// display's only where a GPU's driver draws on it, since Mesa's clients
/// take a node they are told for a GPU they draw on; a GBM display's
/// (`scanned`) node whatever draws on it, the compositor scanning out
/// from it -- the desktop machine's software drawing on its card tells
/// clients the card (decision 0113's amendment of 2026-12-26 names the
/// question).
pub(crate) fn advertised_node(
    node: &Result<u64, Nodeless>,
    scanned: bool,
    renderer: &str,
) -> Result<u64, Nodeless> {
    let number = node.clone()?;
    if !scanned && is_software(renderer) {
        return Err(Nodeless::Software {
            renderer: renderer.to_owned(),
        });
    }
    Ok(number)
}

/// The display's extensions, once its version is checked to be 1.5 or
/// newer and it has `EGL_KHR_surfaceless_context`, which every context of
/// this crate is first made current with.
pub(crate) fn checked(
    handle: &raw::DisplayHandle,
    (major, minor): (i32, i32),
) -> Result<String, Error> {
    if (major, minor) < (1, 5) {
        return Err(Error::Version { major, minor });
    }
    let extensions = raw::query_string(handle, khronos::EGL_EXTENSIONS)?;
    required(&extensions, "EGL_KHR_surfaceless_context")?;
    Ok(extensions)
}

/// Whether the space-separated `extensions` name `name`.
pub(crate) fn required(extensions: &str, name: &'static str) -> Result<(), Error> {
    if has(extensions, name) {
        return Ok(());
    }
    Err(Error::EglExtension { name })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::{
        Display, Nodeless, advertised_node, by_a_gpu_driver, checked, chosen, is_software_device,
        located, ordered, render_node_number, render_number, required, settled, tried,
    };
    use crate::error::Error;
    use crate::gbm::is_render_number;
    use crate::raw;
    use crate::renderer::Renderer;

    /// The variable that tells this test binary, started again by
    /// [`no_descriptor_another_thread_holds_is_closed_while_the_device_is_chosen`],
    /// that it is the run whose first surfaceless display is chosen beside a
    /// thread that opens files.
    const BESIDE_OPENS: &str = "ATOMOS_TEST_SURFACELESS_BESIDE_OPENS";

    /// How many processes choose their device beside a thread that opens
    /// files: each chooses once, as its first EGL call.
    const PROCESSES: usize = 8;

    /// Verifies: REQ-GRAPHICS-20. Technique: scenario. Oracle: observation.
    ///
    /// Every file the other thread opened is still the file it opened. The
    /// breaker of the block descriptorclosedtwice: Mesa 25.0.7's
    /// surfaceless platform closed the render node's descriptor twice
    /// where it could not make a screen on it (vgem's, on the build
    /// machines), and the second close took the number the opening thread
    /// had been given in between. Each process here makes its first
    /// surfaceless display while a thread opens `/dev/null` again and again
    /// and asks each file what it is before it closes it.
    #[test]
    fn no_descriptor_another_thread_holds_is_closed_while_the_device_is_chosen() {
        if std::env::var_os(BESIDE_OPENS).is_some() {
            choose_beside_opens();
            return;
        }
        for _ in 0..PROCESSES {
            passes_alone(
                "display::tests::no_descriptor_another_thread_holds_is_closed_while_the_device_is_chosen",
                BESIDE_OPENS,
            );
        }
    }

    /// This test binary, run again for the test `name` alone on one thread
    /// with `variable` set, passes.
    fn passes_alone(name: &str, variable: &str) {
        let run = atomos_testkit::run::command(std::env::current_exe().expect("this test binary"))
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(variable, "1")
            .output()
            .expect("the test run again");
        assert!(
            run.status.success(),
            "{name} alone:\n{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }

    /// The process's device chosen while another thread opens `/dev/null`,
    /// asks each file it opened what it is and closes it; every one is
    /// still `/dev/null`, and the choice gave a display.
    fn choose_beside_opens() {
        let null = std::fs::metadata("/dev/null").expect("/dev/null").rdev();
        let stop = Arc::new(AtomicBool::new(false));
        let started = Arc::new(Barrier::new(2));
        let opening = {
            let (stop, started) = (Arc::clone(&stop), Arc::clone(&started));
            thread::spawn(move || {
                let (mut opened, mut other) = (0_usize, 0_usize);
                let mut first = true;
                // Ordering: Relaxed -- a stop flag only polled, which publishes
                // no data: the counts go back through the join.
                while !stop.load(Ordering::Relaxed) {
                    let files: Vec<File> = (0..32)
                        .map(|_| File::open("/dev/null").expect("/dev/null opened"))
                        .collect();
                    if first {
                        started.wait();
                        first = false;
                    }
                    opened += files.len();
                    for file in files {
                        if file
                            .metadata()
                            .is_ok_and(|metadata| metadata.rdev() == null)
                        {
                            drop(file);
                        } else {
                            // Closed under it, or another's file now: neither
                            // is this thread's to close.
                            other += 1;
                            std::mem::forget(file);
                        }
                    }
                }
                (opened, other)
            })
        };
        started.wait();
        let made = Display::surfaceless();
        // Ordering: Relaxed -- the stop flag publishes no data; the join
        // below orders what the thread counted.
        stop.store(true, Ordering::Relaxed);
        let (opened, other) = opening.join().expect("the opening thread");
        made.expect("the surfaceless display");
        assert!(opened >= 32, "{opened}");
        assert_eq!(
            other, 0,
            "of {opened} files opened, {other} were no longer /dev/null"
        );
    }

    /// The variable that tells this test binary, started again by
    /// [`the_surfaceless_display_holds_no_drm_node_but_a_chosen_gpu_s`],
    /// that it is the run whose descriptors are read after its first
    /// surfaceless display.
    const NODES_AFTER: &str = "ATOMOS_TEST_SURFACELESS_NODES_AFTER";

    /// Verifies: REQ-GRAPHICS-21. Technique: scenario. Oracle: observation.
    ///
    /// After its first surfaceless display, a process holds no DRM primary
    /// node (`/dev/dri/card*`), and where the chosen device is Mesa's
    /// software rasteriser, no DRM node at all. So a test's user who may
    /// open the build machines' vgem `card0` (group video) draws as one who
    /// may not. Mesa 25.0.7 kept `card0` open for such a user, on its
    /// surfaceless platform and on the device platform's vgem device alike,
    /// and drew there through its `kms_swrast` path. Then an
    /// imported dmabuf was mapped as a dumb buffer, the kernel refused that
    /// for an imported object, and llvmpipe read the null map (SIGSEGV,
    /// `tests/dmabuf.rs` on build9).
    #[test]
    fn the_surfaceless_display_holds_no_drm_node_but_a_chosen_gpu_s() {
        if std::env::var_os(NODES_AFTER).is_some() {
            nodes_after_the_display();
            return;
        }
        passes_alone(
            "display::tests::the_surfaceless_display_holds_no_drm_node_but_a_chosen_gpu_s",
            NODES_AFTER,
        );
    }

    /// The process's first surfaceless display made, the DRM nodes its
    /// descriptors name: none a primary node, and none at all where the
    /// device chosen is the software rasteriser.
    fn nodes_after_the_display() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let nodes = drm_minors();
        let device = super::CHOSEN
            .get()
            .and_then(|chosen| chosen.as_ref().ok())
            .map(|chosen| chosen.device)
            .expect("a device chosen");
        let queries =
            raw::device_queries(&raw::client_extensions().expect("the client extensions"))
                .expect("the device queries");
        let software = is_software_device(queries, device);
        drop(display);
        let primary: Vec<u64> = nodes.iter().copied().filter(|minor| *minor < 64).collect();
        assert_eq!(primary, [0_u64; 0], "the DRM minors held: {nodes:?}");
        if software {
            assert_eq!(nodes, [0_u64; 0], "the software rasteriser's DRM minors");
        }
    }

    /// The variable that tells this test binary, started again by
    /// [`a_display_mesa_draws_in_software_is_refused_as_a_gpu_s_and_ended`],
    /// that it is the run that tries the software rasteriser's display as a
    /// GPU's.
    const SOFTWARE_AS_A_GPU: &str = "ATOMOS_TEST_SURFACELESS_SOFTWARE_AS_A_GPU";

    /// Verifies: REQ-GRAPHICS-21. Technique: scenario. Oracle: specification.
    ///
    /// The software rasteriser's display, tried as if its device were a
    /// GPU's, is refused, since Mesa names `swrast` for it, and is ended.
    /// A surfaceless display is made all the same afterwards. This is the
    /// refusal of a GPU's display that Mesa draws in software, on every
    /// machine: the build machines' vgem device reaches it only for a user
    /// in group video. It runs in a process of its own, because the refusal
    /// terminates the display every other test of the process draws on.
    #[test]
    fn a_display_mesa_draws_in_software_is_refused_as_a_gpu_s_and_ended() {
        if std::env::var_os(SOFTWARE_AS_A_GPU).is_some() {
            software_as_a_gpu();
            return;
        }
        passes_alone(
            "display::tests::a_display_mesa_draws_in_software_is_refused_as_a_gpu_s_and_ended",
            SOFTWARE_AS_A_GPU,
        );
    }

    /// The software rasteriser's display taken as itself, refused as a
    /// GPU's, and the surfaceless display made after the refusal.
    fn software_as_a_gpu() {
        let queries =
            raw::device_queries(&raw::client_extensions().expect("the client extensions"))
                .expect("the device queries");
        let software = queries
            .devices(queries.device_count().expect("the count"))
            .expect("the devices")
            .into_iter()
            .find(|device| is_software_device(queries, *device))
            .expect("Mesa's software rasteriser");
        assert!(tried(software, true).is_some(), "taken as itself");
        assert!(tried(software, false).is_none(), "taken as a GPU's");
        let display = Display::surfaceless().expect("the surfaceless display after the refusal");
        assert!(display.version() >= (1, 5), "{:?}", display.version());
    }

    /// The minors of the DRM nodes (character devices of major 226) the
    /// process's descriptors name, in `/proc/self/fd`'s order.
    fn drm_minors() -> Vec<u64> {
        std::fs::read_dir("/proc/self/fd")
            .expect("the process's descriptors")
            .filter_map(|entry| std::fs::metadata(entry.ok()?.path()).ok())
            .filter(|metadata| metadata.file_type().is_char_device())
            .map(|metadata| metadata.rdev())
            .filter(|rdev| ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff) == 226)
            .map(|rdev| (rdev & 0xff) | ((rdev >> 12) & !0xff))
            .collect()
    }

    /// Verifies: REQ-GRAPHICS-20. Technique: scenario. Oracle: observation.
    #[test]
    fn the_surfaceless_display_is_the_first_device_s_that_gives_one_gpus_first() {
        // The process's choice, made by whichever test came first, is the
        // device a choice made anew here finds -- asking again, as the
        // choice itself never does, the devices that failed: on the build
        // machines vgem's render node gives no display and Mesa's software
        // rasteriser one.
        let ((made, version), _) = chosen().expect("the surfaceless display");
        assert!(version >= (1, 5), "{version:?}");
        let queries =
            raw::device_queries(&raw::client_extensions().expect("the client extensions"))
                .expect("the device queries");
        let count = queries.device_count().expect("the count");
        let kinds = queries
            .devices(count)
            .expect("the devices")
            .into_iter()
            .map(|device| {
                let software = is_software_device(queries, device);
                ((device, software), software)
            })
            .collect();
        let first = ordered(kinds, false)
            .into_iter()
            .find_map(|(device, software)| tried(device, software))
            .expect("a device that gives a display");
        assert_eq!(first.0, made);
        // Asked again, the same display, initialised already (GR-1).
        assert_eq!(chosen().expect("the display again").0.0, made);
    }

    /// Verifies: REQ-GRAPHICS-20. Technique: partition. Oracle: specification.
    #[test]
    fn every_gpu_comes_before_every_software_rasteriser_unless_software_is_forced() {
        let kinds = || vec![(1, true), (2, false), (3, true), (4, false)];
        assert_eq!(ordered(kinds(), false), [2, 4, 1, 3]);
        assert_eq!(ordered(kinds(), true), [1, 3, 2, 4]);
        assert_eq!(ordered(vec![(1, true)], false), [1]);
        assert_eq!(ordered(vec![(1, false), (2, false)], true), [1, 2]);
        assert_eq!(ordered(Vec::<(u8, bool)>::new(), false), [0_u8; 0]);
    }

    /// Verifies: REQ-GRAPHICS-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_gpu_s_display_is_taken_unless_mesa_names_a_software_driver_for_it() {
        let named = |driver: &str| Some(Ok(driver.to_owned()));
        assert!(by_a_gpu_driver(named("iris")));
        assert!(by_a_gpu_driver(named("radeonsi")));
        assert!(by_a_gpu_driver(named("virtio_gpu")));
        assert!(!by_a_gpu_driver(named("kms_swrast")));
        assert!(!by_a_gpu_driver(named("swrast")));
        assert!(!by_a_gpu_driver(None));
        assert!(!by_a_gpu_driver(Some(Err(Error::DriverName {
            code: 0x3001
        }))));
    }

    /// Verifies: REQ-GRAPHICS-20. Technique: partition. Oracle: specification.
    #[test]
    fn the_display_made_while_choosing_is_taken_else_the_chosen_device_s_else_none() {
        let never = |_: u8| -> Result<u8, Error> { panic!("asked again") };
        assert_eq!(settled(Some(7), Ok(1_u8), never).ok(), Some((7, 1)));
        assert_eq!(
            settled(None, Ok(1_u8), |device| Ok(device + 10)).ok(),
            Some((11, 1))
        );
        assert!(matches!(
            settled(None::<u8>, Err(2), never),
            Err(Error::NoDevice { devices: 2 })
        ));
        assert!(matches!(
            settled(Some(7_u8), Err(2), never),
            Err(Error::NoDevice { devices: 2 })
        ));
    }

    /// `makedev(226, 128)`, the first render node's device number.
    const RENDER_D128: u64 = (226 << 8) | 128;

    /// `makedev(226, 0)`, the first primary node's.
    const CARD0: u64 = 226 << 8;

    /// Technique: equivalence partitioning over the machines a surfaceless
    /// display is made on -- a GPU Mesa drives, a render node only its
    /// software rasteriser draws on, no DRM device at all (every build
    /// machine). Oracle: `EGL_EXT_device_query` and
    /// `EGL_EXT_device_drm_render_node` (Khronos), a device without a render
    /// node answering with none -- Mesa's software device, which advertises
    /// the extension, with `EGL_SUCCESS` (Mesa 25.0.7, measured) -- and the
    /// rule that a node is told only where a GPU's driver draws on it.
    #[test]
    fn the_surfaceless_display_tells_the_render_node_a_gpu_draws_on_and_otherwise_why_not() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let renderer = Renderer::new(&display).expect("a renderer");
        match renderer.node() {
            Ok(number) => {
                assert!(is_render_number(number), "{number:#x}");
                let files = renderer.device_files().expect("the device's files");
                assert!(files.render.starts_with("/dev/dri/"), "{files:?}");
                assert!(!renderer.is_software(), "{}", renderer.name());
            }
            Err(Nodeless::Software { renderer: name }) => {
                assert!(renderer.is_software(), "{name}");
                assert!(
                    display
                        .inner
                        .node
                        .as_ref()
                        .is_ok_and(|n| is_render_number(*n))
                );
            }
            Err(Nodeless::NoRenderNode { code }) => {
                // EGL_SUCCESS: Mesa's software device, which every build
                // machine's surfaceless display is, names none, and no
                // file of a device.
                assert_eq!(code, 0x3000);
                assert_eq!(renderer.device_files(), None);
                assert!(renderer.is_software(), "{}", renderer.name());
            }
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
        // The importer tells clients the same.
        let importer = renderer.importer().expect("an importer");
        assert_eq!(importer.device(), renderer.node().ok());
    }

    /// Technique: state transition -- the process's surfaceless display had
    /// and initialised again. Oracle: GR-1 and GR-25, one device chosen a
    /// process: what the choice learned of its device holds for every
    /// display made on it again.
    #[test]
    fn the_surfaceless_display_had_again_names_what_it_named_first() {
        let first = Display::surfaceless().expect("the surfaceless display");
        let again = Display::surfaceless().expect("the surfaceless display, again");
        assert_eq!(again.inner.node, first.inner.node);
        // The device's answer: its render node, or none it names (every
        // build machine's software device).
        assert!(
            matches!(again.inner.node, Ok(_) | Err(Nodeless::NoRenderNode { .. })),
            "{:?}",
            again.inner.node
        );
    }

    /// Technique: equivalence partitioning of the file a device names --
    /// a DRM render node, a primary node, a character device of another
    /// major, no character device, no file. Oracle: DRM's numbering
    /// (`<drm/drm.h>`'s minors: render nodes from 128) and `stat(2)`.
    #[test]
    fn only_a_drm_render_node_s_file_is_told() {
        let path = PathBuf::from("/dev/dri/renderD128");
        assert_eq!(
            render_number(path.clone(), true, RENDER_D128),
            Ok(RENDER_D128)
        );
        let not = Err(Nodeless::NotRenderNode { path: path.clone() });
        assert_eq!(render_number(path.clone(), true, CARD0), not);
        assert_eq!(render_number(path.clone(), false, RENDER_D128), not);
        // A regular file: this crate's manifest.
        let manifest = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        assert_eq!(
            render_node_number(manifest.clone()),
            Err(Nodeless::NotRenderNode { path: manifest })
        );
        // A device's files, its render node's no render node: refused, the
        // primary node's name with it.
        assert_eq!(
            located((b"/dev/null".to_vec(), Some(b"/dev/dri/card0".to_vec()))),
            Err(Nodeless::NotRenderNode {
                path: PathBuf::from("/dev/null")
            })
        );
        // /dev/null: a character device, of the memory devices' major 1.
        assert_eq!(
            render_node_number(PathBuf::from("/dev/null")),
            Err(Nodeless::NotRenderNode {
                path: PathBuf::from("/dev/null")
            })
        );
        assert_eq!(
            render_node_number(PathBuf::from("/dev/dri/atomos-no-such-node")),
            Err(Nodeless::Unreadable {
                path: PathBuf::from("/dev/dri/atomos-no-such-node"),
                kind: io::ErrorKind::NotFound,
            })
        );
    }

    /// Technique: decision table over a node named or not, the display a
    /// GBM one or surfaceless, and the renderer a GPU's driver or a
    /// software rasteriser. Oracle: the rule of `advertised_node` -- a GBM
    /// display's node is told whatever draws, the compositor scanning out
    /// from it; a surfaceless display's only where a GPU's driver draws on
    /// it.
    #[test]
    fn a_node_is_told_where_a_gpu_draws_on_it_or_the_compositor_scans_out_from_it() {
        let llvmpipe = "llvmpipe (LLVM 19.1.7, 256 bits)";
        let iris = "Mesa Intel(R) Graphics (ADL GT2)";
        assert_eq!(
            advertised_node(&Ok(RENDER_D128), false, iris),
            Ok(RENDER_D128)
        );
        assert_eq!(
            advertised_node(&Ok(RENDER_D128), false, llvmpipe),
            Err(Nodeless::Software {
                renderer: llvmpipe.to_owned()
            })
        );
        assert_eq!(advertised_node(&Ok(CARD0), true, llvmpipe), Ok(CARD0));
        assert_eq!(
            advertised_node(&Ok(RENDER_D128), true, iris),
            Ok(RENDER_D128)
        );
        let none = Err(Nodeless::NoRenderNode { code: 0x300C });
        assert_eq!(advertised_node(&none, false, iris), none);
        assert_eq!(advertised_node(&none, true, llvmpipe), none);
    }

    /// Technique: one case per reason. Oracle: each says what is missing
    /// and, where there is one, the file or EGL's code.
    #[test]
    fn each_reason_for_no_node_says_itself() {
        let said = [
            Nodeless::NoRenderNode { code: 0x300C },
            Nodeless::Unreadable {
                path: PathBuf::from("/dev/dri/renderD128"),
                kind: io::ErrorKind::PermissionDenied,
            },
            Nodeless::NotRenderNode {
                path: PathBuf::from("/dev/null"),
            },
            Nodeless::Software {
                renderer: String::from("softpipe"),
            },
        ]
        .map(|why| why.to_string());
        assert_eq!(
            said,
            [
                "the display's device names no DRM render node (EGL said 0x300c)",
                "the render node \"/dev/dri/renderD128\" the display's device names could not be asked: permission denied",
                "the file \"/dev/null\" the display's device names is no DRM render node",
                "the display's render node is drawn on by softpipe, a software rasteriser",
            ]
        );
    }

    #[test]
    fn the_surfaceless_display_speaks_egl_1_5_at_least() {
        let display = Display::surfaceless().expect("the surfaceless display");
        assert!(display.version() >= (1, 5), "{:?}", display.version());
        // A second display of the same platform is the same EGL display,
        // initialised again, which nothing terminates (GR-1).
        let again = Display::surfaceless().expect("the surfaceless display, again");
        assert_eq!(again.version(), display.version());
    }

    #[test]
    fn an_old_egl_or_a_missing_extension_is_refused() {
        let display = Display::surfaceless().expect("the surfaceless display");
        assert!(matches!(
            checked(&display.inner.handle, (1, 4)),
            Err(Error::Version { major: 1, minor: 4 })
        ));
        assert!(required("EGL_A EGL_B", "EGL_B").is_ok());
        assert!(matches!(
            required("EGL_A EGL_BB", "EGL_B"),
            Err(Error::EglExtension { name: "EGL_B" })
        ));
    }
}
