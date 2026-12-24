// SPDX-License-Identifier: Apache-2.0

//! Pixels read back without the renderer's thread waiting for the GPU
//! (roadmap M22.81: "the readback asynchronous, a PBO and a fence, never a
//! GPU wait on the compositor's thread").
//!
//! `glReadPixels` into the process's memory returns only once the GPU has
//! drawn what it reads and copied it over: a compositor that reads a
//! picture so holds its thread, and every client's frame with it, for as
//! long as the GPU takes. By what is known of their sources, Mutter's
//! screen cast does so for every frame it hands over in shared memory
//! (`meta-screen-cast-stream-src.c`:
//! `cogl_framebuffer_read_pixels_into_bitmap`), and gnome-shell's
//! screenshot as well -- not yet checked against Mutter's main branch and
//! its open issues, which the screen cast's next block reads first.
//!
//! Here a read back takes the framebuffer its picture was drawn into and
//! goes through two waits, neither on the renderer's thread:
//!
//! 1. [`Readbacks::start`]: a fence put behind the drawing, the commands
//!    flushed to the GPU. It returns as soon as GL has them.
//! 2. Once the drawing is done, the pixels asked to be copied into a pixel
//!    pack buffer -- GL's memory, which a GPU writes by a copy of its own
//!    -- and a second fence put behind that copy.
//! 3. Once the copy is done, the buffer mapped and copied out, which then
//!    waits for nothing.
//!
//! A thread of the read backs' own waits for each fence in turn -- EGL lets
//! any thread wait for a display's fence, without a context of its own --
//! and, once one signalled, makes the read backs' descriptor readable. The
//! renderer's thread polls that descriptor with its others, so the end of
//! the GPU's work is an event of its loop, and [`Readbacks::finished`] takes
//! each read back on by one step. Why the copy waits for the drawing first:
//! a driver may pack into the buffer on the processor, and must then wait
//! for the drawing on the calling thread -- Mesa's software rasteriser
//! does, measured on Mesa 25.0.7's llvmpipe (2026-12-24): a 1920x1080 read
//! back started right behind its drawing held the thread as long as
//! `glReadPixels` into memory did, 58 ms at the median (measurement 0338).
//! Behind a signalled fence that wait is gone, whoever copies; a GPU's copy
//! costs the renderer's thread nothing at all.
//!
//! **Why a thread and not a sync file.** `EGL_ANDROID_native_fence_sync`
//! turns a fence into a descriptor the loop could poll itself, but Mesa's
//! software rasteriser does not have it (measured on Mesa 25.0.7's
//! llvmpipe, which every build machine and the desktop's QEMU machine
//! draw with, 2026-12-24), while `EGL_KHR_fence_sync`, core in EGL 1.5,
//! which this crate already requires, every driver has. One way, on every
//! machine.
//!
//! **Bounded.** A fence still not signalled after [`FINISHED_WITHIN`] is a
//! read back failed: a GPU's own scheduler resets a job that runs longer,
//! and its fence then signals with the reset, so a fence silent past it
//! is a driver that lost it.
//!
//! Reading back needs OpenGL ES 3.0 or newer, whose core the pack buffer
//! and its mapping are. Every integrated GPU beside a processor atomos runs
//! on -- x86-64-v3 (`docs/building.md`) -- has it; an old discrete card
//! whose Mesa driver stops at 2.0 (nv30, nv40, r300) does not, and there
//! every read back is refused as it starts, while nothing else of the
//! renderer needs it.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_syscall::event::{EventfdFlags, eventfd};

use crate::error::{Error, Operation};
use crate::geometry::Rect;
use crate::raw;
use crate::renderer::{Context, Offscreen, Renderer, checked, in_context, made_here};

/// How long a read back's fence may take to signal: the longest a GPU's
/// scheduler lets a job run before it resets it, whose fence then signals
/// (amdgpu's and the DRM scheduler's default of 10 s; i915's heartbeat
/// resets sooner).
pub const FINISHED_WITHIN: Duration = Duration::from_secs(10);

/// A read back started, named until it is finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket(u64);

/// A read back finished: its ticket, and its pixels -- RGBA bytes, rows
/// from the top, none padded -- or why it has none.
pub type Finished = (Ticket, Result<Vec<u8>, Error>);

/// How a fence's wait ended, as the waiting thread tells it: whether it
/// signalled (`false`: not within [`FINISHED_WITHIN`]), or EGL's failure.
type Waited = Result<bool, Error>;

/// Where a read back is: its picture still being drawn into the
/// framebuffer it took, or its pixels being copied into a pack buffer.
#[derive(Debug)]
enum Stage {
    /// The drawing's fence is waited for.
    Drawing {
        /// The framebuffer the picture is drawn into.
        target: Offscreen,
        /// What of it is read.
        rect: Rect,
    },
    /// The copy's fence is waited for.
    Copying(PackBuffer),
}

/// A pixel pack buffer of a read back, deleted in its own context when it
/// goes (GR-8), and how many bytes it holds. Its fence is the waiting
/// thread's, destroyed there once its wait ended (GR-18).
#[derive(Debug)]
struct PackBuffer {
    context: Rc<Context>,
    name: u32,
    length: usize,
}

impl PackBuffer {
    /// A buffer of `context`, current, for `length` bytes: its name made,
    /// its storage given when the copy is sent.
    fn new(context: &Rc<Context>, length: usize) -> Self {
        Self {
            context: Rc::clone(context),
            name: raw::create_buffer(),
            length,
        }
    }
}

impl Drop for PackBuffer {
    fn drop(&mut self) {
        in_context(&self.context.current(None), || {
            raw::delete_buffer(self.name);
        });
    }
}

/// What the waiting thread and the renderer's thread share: the waits
/// ended, and the descriptor that says some did.
#[derive(Debug)]
struct Shared {
    ended: Mutex<Vec<(Ticket, Waited)>>,
    told: File,
}

impl Shared {
    /// `ticket`'s wait ended as `waited`: kept, and told -- both under the
    /// lock, so that the descriptor is readable exactly while something
    /// is kept.
    fn tell(&self, ticket: Ticket, waited: Waited) {
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        ended.push((ticket, waited));
        // An eventfd's counter is written eight bytes at a time; one that
        // would overflow -- 2^64 - 2 tellings unread -- is readable all the
        // same, which is all that is told.
        let _told = (&self.told).write(&1_u64.to_ne_bytes());
    }

    /// The waits ended since the last call, the descriptor read empty
    /// under the same lock.
    fn take(&self) -> Vec<(Ticket, Waited)> {
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        let mut counter = [0_u8; 8];
        // A descriptor read empty already answers EAGAIN: nothing is lost.
        let _read = (&self.told).read(&mut counter);
        std::mem::take(&mut *ended)
    }
}

/// The read backs of a renderer: each started, waited for by a thread of
/// their own, and taken on by the renderer's thread whenever its descriptor
/// ([`AsFd`]) is readable. It is `!Send`, as its renderer is.
#[derive(Debug)]
pub struct Readbacks {
    context: Rc<Context>,
    /// The context's version, where it is older than OpenGL ES 3.0: every
    /// read back refused.
    refused: Option<String>,
    pending: BTreeMap<Ticket, Stage>,
    next: u64,
    shared: Arc<Shared>,
    waits: Option<mpsc::Sender<(Ticket, raw::FenceHandle)>>,
    waiter: Option<JoinHandle<()>>,
}

impl Readbacks {
    /// The read backs of `renderer`, their thread started.
    ///
    /// # Errors
    ///
    /// [`Error::Waiter`] where the descriptor or the thread cannot be made.
    pub fn new(renderer: &Renderer) -> Result<Self, Error> {
        let version = renderer.version();
        let refused = (!reads_back(version)).then(|| version.to_owned());
        let told = eventfd(0, EventfdFlags::NONBLOCK | EventfdFlags::CLOEXEC)
            .map_err(|errno| Error::Waiter(errno.into()))?;
        let shared = Arc::new(Shared {
            ended: Mutex::new(Vec::new()),
            told: File::from(told),
        });
        let (waits, waiting) = mpsc::channel::<(Ticket, raw::FenceHandle)>();
        let telling = Arc::clone(&shared);
        let waiter = std::thread::Builder::new()
            .name(String::from("readbacks"))
            .spawn(move || {
                // Fences signal in the order they were made, so each is
                // waited for in turn; the loop ends once the readbacks
                // drop their end of the channel. Each fence is destroyed
                // here, its one wait ended (GR-18).
                for (ticket, fence) in waiting {
                    let waited = raw::wait_fence(&fence, FINISHED_WITHIN);
                    drop(fence);
                    telling.tell(ticket, waited);
                }
            })
            .map_err(Error::Waiter)?;
        Ok(Self {
            context: Rc::clone(&renderer.context),
            refused,
            pending: BTreeMap::new(),
            next: 0,
            shared,
            waits: Some(waits),
            waiter: Some(waiter),
        })
    }

    /// Starts reading `rect` of `target`, which `renderer` drew and which
    /// the read back takes -- nothing is drawn into it again, so the frame
    /// read is the one drawn: a fence behind the drawing sent to the GPU,
    /// nothing waited for. The pixels come from [`Readbacks::finished`]
    /// under the ticket returned.
    ///
    /// # Errors
    ///
    /// [`Error::GlVersion`] where the renderer's context is older than
    /// OpenGL ES 3.0; and when another renderer made the target or the read
    /// backs, the rectangle does not lie inside the target, the fence
    /// cannot be made, or the waiting thread has ended.
    pub fn start(
        &mut self,
        renderer: &mut Renderer,
        target: Offscreen,
        rect: Rect,
    ) -> Result<Ticket, Error> {
        if let Some(version) = &self.refused {
            return Err(Error::GlVersion {
                version: version.clone(),
            });
        }
        made_here(&renderer.context, &self.context, "readbacks")?;
        made_here(&renderer.context, &target.context, "offscreen target")?;
        if !rect.is_inside(target.size) {
            return Err(Error::Outside {
                rect,
                size: target.size,
            });
        }
        self.context.current(None)?;
        let ticket = Ticket(self.next);
        self.fenced(ticket)?;
        self.next += 1;
        self.pending.insert(ticket, Stage::Drawing { target, rect });
        Ok(ticket)
    }

    /// A fence behind every command sent so far, flushed and handed to the
    /// waiting thread under `ticket`.
    fn fenced(&self, ticket: Ticket) -> Result<(), Error> {
        let fence = raw::create_fence(&self.context.display().handle)?;
        raw::flush();
        let waits = self.waits.as_ref().ok_or(Error::WaiterGone)?;
        waits.send((ticket, fence)).map_err(|_| Error::WaiterGone)
    }

    /// Every read back the GPU finished since the last call, with its
    /// pixels or why it has none; each whose drawing is done has its copy
    /// sent meanwhile. Call it when the descriptor is readable; it waits
    /// for nothing, and returns none where nothing finished.
    ///
    /// # Errors
    ///
    /// When another renderer made the read backs: nothing is taken.
    pub fn finished(&mut self, renderer: &Renderer) -> Result<Vec<Finished>, Error> {
        made_here(&renderer.context, &self.context, "readbacks")?;
        let ended = self.shared.take();
        Ok(ended
            .into_iter()
            .filter_map(|(ticket, waited)| {
                let stage = self.pending.remove(&ticket)?;
                let taken = signalled(waited).and_then(|()| self.taken_on(ticket, stage));
                taken.transpose().map(|pixels| (ticket, pixels))
            })
            .collect())
    }

    /// `ticket`'s read back taken on from `stage`, whose fence signalled:
    /// its copy sent, and none yet, or its pixels.
    fn taken_on(&mut self, ticket: Ticket, stage: Stage) -> Result<Option<Vec<u8>>, Error> {
        match stage {
            Stage::Drawing { target, rect } => {
                let buffer = self.copied(ticket, &target, rect)?;
                self.pending.insert(ticket, Stage::Copying(buffer));
                Ok(None)
            }
            Stage::Copying(buffer) => self.mapped(&buffer).map(Some),
        }
    }

    /// `rect` of `target`, drawn, copied into a pack buffer of its own, and
    /// a fence behind the copy handed to the waiting thread under `ticket`.
    fn copied(&self, ticket: Ticket, target: &Offscreen, rect: Rect) -> Result<PackBuffer, Error> {
        // Inside the target, checked when it started: its bytes fit.
        let length = raw::bytes_read(rect.width, rect.height, rect.width).unwrap_or(usize::MAX);
        self.context.current(None)?;
        let buffer = PackBuffer::new(&self.context, length);
        raw::bind_pack_buffer(buffer.name);
        raw::pack_buffer_storage(buffer.length);
        raw::bind_framebuffer(target.framebuffer);
        raw::read_pixels_packed(rect.x, rect.y, rect.width, rect.height);
        // Unbound again: a frame's reads go to memory.
        raw::bind_pack_buffer(0);
        checked(Operation::Read)?;
        self.fenced(ticket)?;
        Ok(buffer)
    }

    /// The pixels of `buffer`, whose copy's fence signalled: they wait for
    /// nothing.
    fn mapped(&self, buffer: &PackBuffer) -> Result<Vec<u8>, Error> {
        self.context.current(None)?;
        raw::bind_pack_buffer(buffer.name);
        let pixels = raw::read_pack_buffer(buffer.length);
        raw::bind_pack_buffer(0);
        checked(Operation::Read)?;
        pixels.ok_or(Error::Unmapped)
    }
}

impl AsFd for Readbacks {
    /// Readable once a read back's fence signalled, or its wait ended
    /// otherwise.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.shared.told.as_fd()
    }
}

impl Drop for Readbacks {
    fn drop(&mut self) {
        // The thread ends once its channel closes and its last wait ended,
        // within FINISHED_WITHIN each; joined before the context -- and the
        // display every fence was made on -- can go (GR-18). The targets
        // and buffers still pending go after it, each in its own context.
        drop(self.waits.take());
        // A thread that panicked has nothing left to wait for.
        let _joined = self.waiter.take().map(JoinHandle::join);
    }
}

/// Whether a wait that ended as `waited` lets its read back go on: its
/// fence signalled, or why not.
fn signalled(waited: Waited) -> Result<(), Error> {
    if waited? {
        Ok(())
    } else {
        Err(Error::Late {
            within: FINISHED_WITHIN,
        })
    }
}

/// Whether a context whose `GL_VERSION` says `version` reads back without
/// waiting: OpenGL ES 3.0 or newer -- `OpenGL ES 3.2 Mesa 25.0.7` does, an
/// ES 2.0 context or a string not of that form does not.
fn reads_back(version: &str) -> bool {
    version
        .strip_prefix("OpenGL ES ")
        .and_then(|rest| rest.split_once('.'))
        .and_then(|(major, _)| major.parse::<u32>().ok())
        .is_some_and(|major| major >= 3)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::sync::{Mutex, mpsc};

    use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
    use atomos_syscall::time::Timespec;

    use super::{FINISHED_WITHIN, Readbacks, Shared, Ticket, reads_back, signalled};
    use crate::{Display, Error, Rect, Renderer, Size};

    #[test]
    fn a_context_reads_back_from_opengl_es_3_0() {
        for reads in [
            "OpenGL ES 3.2 Mesa 25.0.7-2+deb13u1",
            "OpenGL ES 3.0 Mesa 10.0",
            "OpenGL ES 31.0",
        ] {
            assert!(reads_back(reads), "{reads:?}");
        }
        for not in [
            "",
            "OpenGL ES 2.0 Mesa 10.1",
            "OpenGL ES",
            "OpenGL ES 3",
            "OpenGL ES x.0",
            "4.6 (Core Profile) Mesa 25.0.7",
            "OpenGL ES-CM 1.1",
        ] {
            assert!(!reads_back(not), "{not:?}");
        }
    }

    #[test]
    fn a_read_back_goes_on_only_once_its_fence_signalled() {
        assert!(signalled(Ok(true)).is_ok());
        assert!(matches!(
            signalled(Ok(false)),
            Err(Error::Late { within }) if within == FINISHED_WITHIN
        ));
        assert!(matches!(
            signalled(Err(Error::Fence { code: 0x300c })),
            Err(Error::Fence { code: 0x300c })
        ));
    }

    #[test]
    fn what_the_thread_tells_is_taken_once_and_the_descriptor_read_empty() {
        let told = eventfd(0, EventfdFlags::NONBLOCK | EventfdFlags::CLOEXEC).expect("an eventfd");
        let shared = Shared {
            ended: Mutex::new(Vec::new()),
            told: File::from(told),
        };
        let readable = |shared: &Shared| {
            let none = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let mut asked = [PollFd::new(&shared.told, PollFlags::IN)];
            poll(&mut asked, Some(&none)).expect("polled") == 1
        };
        assert!(!readable(&shared));
        shared.tell(Ticket(4), Ok(true));
        shared.tell(Ticket(5), Ok(false));
        assert!(readable(&shared));
        let taken = shared.take();
        assert!(matches!(
            taken.as_slice(),
            [(Ticket(4), Ok(true)), (Ticket(5), Ok(false))]
        ));
        assert!(!readable(&shared));
        assert!(shared.take().is_empty());
    }

    #[test]
    fn on_a_context_older_than_es_3_every_read_back_is_refused_as_it_starts() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let size = Size {
            width: 4,
            height: 4,
        };
        let mut readbacks = Readbacks::new(&renderer).expect("read backs");
        assert_eq!(readbacks.refused, None);
        // What `new` keeps for a context whose version says 2.0.
        readbacks.refused = Some("OpenGL ES 2.0 Mesa 10.1".to_owned());
        let target = renderer.offscreen(size).expect("an offscreen");
        assert!(matches!(
            readbacks.start(&mut renderer, target, Rect::of(size)),
            Err(Error::GlVersion { version }) if version == "OpenGL ES 2.0 Mesa 10.1"
        ));
        assert!(readbacks.pending.is_empty());
    }

    #[test]
    fn a_read_back_whose_waiting_thread_ended_is_refused_and_keeps_nothing() {
        let display = Display::surfaceless().expect("the surfaceless display");
        let mut renderer = Renderer::new(&display).expect("a renderer");
        let size = Size {
            width: 4,
            height: 4,
        };
        let mut readbacks = Readbacks::new(&renderer).expect("read backs");
        // A channel whose receiver is gone: the thread's end, as a panic
        // of it would leave it.
        let (ended, gone) = mpsc::channel();
        drop(gone);
        readbacks.waits = Some(ended);
        let target = renderer.offscreen(size).expect("an offscreen");
        assert!(matches!(
            readbacks.start(&mut renderer, target, Rect::of(size)),
            Err(Error::WaiterGone)
        ));
        assert!(readbacks.pending.is_empty());
        readbacks.waits = None;
        let target = renderer.offscreen(size).expect("an offscreen");
        assert!(matches!(
            readbacks.start(&mut renderer, target, Rect::of(size)),
            Err(Error::WaiterGone)
        ));
        assert!(readbacks.pending.is_empty());
    }
}
