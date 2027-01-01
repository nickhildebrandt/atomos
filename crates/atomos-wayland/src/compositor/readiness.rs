// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The readiness of a content update's buffers: the third constraint of the
//! queue ([`super::queue`]), beside fifo-v1's barrier and commit-timing-v1's
//! target time (the porting record's D-28; roadmap M22.6, M22.70).
//!
//! **A buffer not ready keeps what the surface showed.** As a commit is
//! made, each plane of a DMA-BUF it attaches is asked at once, without a
//! wait, whether its writers are done (`poll(2)` of the DMA-BUF, `POLLIN`).
//! Where one is not, the writers' fences are taken as a sync file
//! (`DMA_BUF_IOCTL_EXPORT_SYNC_FILE`, [`atomos_syscall::dmabuf`]) and the
//! update waits for it: held in its surface's queue with its frame
//! callbacks, its presentation feedback and its release callbacks, the
//! surface's later updates behind it in their order, and -- where a
//! synchronised subsurface's commit waits -- the ancestor's update that
//! claimed it held too; no other surface, nor any other client, waits for
//! it. The compositor is handed a copy of each fence to watch once on its
//! loop ([`super::CompositorHandler::await_fence`]); as one turns readable
//! it releases what waits ([`super::release`]), which finds the fences done
//! with no wait. Mutter waits so (`meta-wayland-dma-buf.c`,
//! `meta_wayland_dma_buf_create_source`), and so does wlroots'
//! `wlr_compositor` with its `wlr_surface_synced`.
//!
//! **One path.** Every kernel with KMS has sync files (`DRM` selects
//! `SYNC_FILE`, the porting record's D-7), so a fence is waited for in one
//! way; an export the kernel refuses all the same is told to the
//! compositor and the commit applied ([`Unready::Unexported`]), with no
//! second way of waiting. A fence that signals with an error -- the GPU's
//! work failed -- applies the commit as one that signalled, and is told
//! ([`Unready::Failed`]).
//!
//! **Every way out ends the wait; no time does.** A surface destroyed --
//! its client gone among the ways -- gives its waiting updates up, as it
//! does any; a buffer destroyed waits for nothing; a subsurface re-parented
//! or destroyed while its claimed commit waits holds its old ancestor no
//! longer. A surface not shown waits as one shown: unlike the fifo barrier,
//! which only a surface "being updated" waits for, a buffer not ready shown
//! later would stall the frame that first shows it.
//!
//! **A fence of the compositor's own.** [`await_ready`] adds any descriptor
//! that turns readable when its work is done to a surface's next commit --
//! what `linux-drm-syncobj-v1`'s acquire point becomes, and what the tests
//! stand in for a GPU's fences with (an eventfd).

use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::sync_file::State;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::Resource as _;

use super::{CompositorHandler, with_inner};
use crate::access::{ClientAccess, SaidOnce};
use crate::linux_dmabuf::{Dmabuf, Plane};

/// Why a content update applies without its buffer's writers waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unready {
    /// The writers' fences of the buffer's DMA-BUF could not be taken as a
    /// sync file: the kernel refused the export with this error.
    Unexported(Errno),
    /// A fence signalled with this error: the work on the buffer failed --
    /// a GPU's driver reset the GPU, or cancelled the work.
    Failed(Errno),
}

/// A fence a content update waits for: a descriptor that turns readable
/// once the work it stands for is done.
#[derive(Debug)]
pub(crate) struct Fence {
    /// The sync file of a DMA-BUF's writers, or a fence handed in
    /// ([`await_ready`]).
    file: OwnedFd,
    /// The buffer it is the writers' fence of, where it is one: a buffer
    /// destroyed is waited for no more.
    buffer: Option<WlBuffer>,
}

impl Fence {
    /// A copy of its descriptor, for the compositor to watch; none where
    /// the descriptor cannot be copied, which leaves the update to the next
    /// release that finds it done.
    pub(crate) fn watched(&self) -> Option<OwnedFd> {
        self.file.try_clone().ok()
    }

    /// Whether it is done -- signalled, its buffer destroyed, or its
    /// descriptor answering with anything at all -- and with what error
    /// where it ended with one; none while it waits. A descriptor hung up
    /// unreadable -- a fence handed in whose signaller went without
    /// signalling -- failed ([`Errno::PIPE`]).
    fn settled(&self) -> Option<Result<(), Errno>> {
        if self
            .buffer
            .as_ref()
            .is_some_and(|buffer| !buffer.is_alive())
        {
            return Some(Ok(()));
        }
        let answered = answered(&self.file)?;
        if answered.contains(PollFlags::HUP) && !answered.contains(PollFlags::IN) {
            return Some(Err(Errno::PIPE));
        }
        Some(outcome(atomos_syscall::sync_file::state(&self.file)))
    }
}

/// How a fence's work ended, as its sync file's `state` says: with an
/// error where a fence signalled with one; well otherwise -- a descriptor
/// that is no sync file, a fence handed in, says nothing of how its work
/// ended.
fn outcome(state: Result<State, Errno>) -> Result<(), Errno> {
    match state {
        Ok(State::Failed(errno)) => Err(errno),
        _ => Ok(()),
    }
}

/// What `file` answers at once, without a wait -- readable, or an error
/// or a hang-up, which no later wait would change --; none while it would
/// wait.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn answered(file: &impl AsFd) -> Option<PollFlags> {
    let mut polled = [PollFd::new(file, PollFlags::IN)];
    let now = Timespec::from(Duration::ZERO);
    let answered = atomos_syscall::event::poll(&mut polled, Some(&now)).ok()?;
    (answered > 0).then(|| polled[0].revents())
}

/// The fences of `buffer`'s writers that are not done, a fence per plane
/// of a DMA-BUF whose writers are not done, asked at once; none for a
/// buffer of another kind, or a DMA-BUF whose writers are all done. Where
/// the kernel refuses an export, none and the refusal: the commit applies.
pub(crate) fn of_buffer(buffer: &WlBuffer) -> (Vec<Fence>, Option<Unready>) {
    let Some(dmabuf) = buffer.data::<Dmabuf>() else {
        return (Vec::new(), None);
    };
    let planes = dmabuf.planes().iter().map(Plane::fd);
    split(unready(
        buffer,
        planes,
        atomos_syscall::dmabuf::export_write_fences,
    ))
}

/// The fences taken, and why none were where an export was refused.
fn split(taken: Result<Vec<Fence>, Errno>) -> (Vec<Fence>, Option<Unready>) {
    match taken {
        Ok(fences) => (fences, None),
        Err(errno) => (Vec::new(), Some(Unready::Unexported(errno))),
    }
}

/// Each of `unready` told to `state` for `surface` -- a commit that
/// applies without its buffer's writers waited for -- once of each client
/// that carries [`ClientAccess`], each time for any other.
pub(crate) fn tell<D: CompositorHandler>(
    surface: &WlSurface,
    state: &mut D,
    unready: impl IntoIterator<Item = Unready>,
) {
    for why in unready {
        let first = surface
            .client()
            .and_then(|client| {
                client
                    .get_data::<ClientAccess>()
                    .map(|access| access.first_said(SaidOnce::Unready))
            })
            .unwrap_or(true);
        if first {
            state.unready(surface, why);
        }
    }
}

/// The fences of `files`, the descriptors of `buffer`'s planes, whose
/// work is not done, each asked at once and its fences taken by `export`:
/// none and the first refusal where `export` refuses one.
fn unready<'a>(
    buffer: &WlBuffer,
    files: impl IntoIterator<Item = &'a OwnedFd>,
    export: impl Fn(&'a OwnedFd) -> Result<OwnedFd, Errno>,
) -> Result<Vec<Fence>, Errno> {
    let mut fences = Vec::new();
    for file in files {
        if answered(file).is_some() {
            continue;
        }
        fences.push(Fence {
            file: export(file)?,
            buffer: Some(buffer.clone()),
        });
    }
    Ok(fences)
}

/// `fence` added to what `surface`'s next commit waits for, beside its
/// buffer's writers: a descriptor that turns readable once the work it
/// stands for is done -- `linux-drm-syncobj-v1`'s acquire point, as an
/// eventfd or a sync file -- and that the compositor is handed a copy of to
/// watch with the commit ([`super::CompositorHandler::await_fence`]).
/// Nothing for a surface this crate did not make.
pub fn await_ready(surface: &WlSurface, fence: OwnedFd) {
    with_inner(surface, |inner| {
        inner.queue.fences.push(Fence {
            file: fence,
            buffer: None,
        });
    });
}

/// `fences` without those done, each error a fence signalled with added to
/// `failed`.
pub(crate) fn pending(fences: Vec<Fence>, failed: &mut Vec<Errno>) -> Vec<Fence> {
    fences
        .into_iter()
        .filter(|fence| match fence.settled() {
            None => true,
            Some(Ok(())) => false,
            Some(Err(errno)) => {
                failed.push(errno);
                false
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::OwnedFd;

    use atomos_syscall::event::{EventfdFlags, eventfd};
    use atomos_syscall::sync_file::State;
    use atomos_syscall_process::Errno;
    use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
    use atomos_wayland_server::{Display, ObjectId, Resource as _};

    use super::{Fence, Unready, outcome, pending, split, unready};

    #[test]
    fn a_fence_is_pending_until_its_descriptor_turns_readable_and_then_let_go() {
        let file = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
        let fence = Fence {
            file: file.try_clone().expect("a copy"),
            buffer: None,
        };
        assert!(fence.watched().is_some());
        let mut failed = Vec::new();
        let left = pending(vec![fence], &mut failed);
        assert_eq!(left.len(), 1, "an eventfd at nought waits");
        File::from(file)
            .write_all(&1_u64.to_ne_bytes())
            .expect("signalled");
        assert!(pending(left, &mut failed).is_empty());
        // An eventfd is no sync file: it says no error.
        assert_eq!(failed, Vec::<Errno>::new());
    }

    #[test]
    fn a_plane_whose_work_is_not_done_gives_a_fence_of_its_buffer_and_a_refusal_gives_none() {
        // Eventfds stand in for planes: one at nought is not done, one
        // signalled is.
        let waiting = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
        let done = eventfd(1, EventfdFlags::NONBLOCK).expect("an eventfd");
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let buffer =
            WlBuffer::from_id(&display.handle(), ObjectId::null()).expect("an inert object");
        let export = |file: &OwnedFd| file.try_clone().map_err(|_| Errno::BADF);
        let fences = unready(&buffer, [&waiting, &done], export).expect("taken");
        assert_eq!(fences.len(), 1, "the plane not done alone");
        // The buffer is inert -- destroyed, to the compositor --: its fence
        // waits for nothing.
        let mut failed = Vec::new();
        assert!(pending(fences, &mut failed).is_empty());
        assert_eq!(failed, Vec::<Errno>::new());
        // An export refused: no fence, and the refusal.
        let refused = split(unready(&buffer, [&waiting], |_| Err(Errno::NOTTY)));
        assert!(refused.0.is_empty());
        assert_eq!(refused.1, Some(Unready::Unexported(Errno::NOTTY)));
        let taken = split(unready(&buffer, [&waiting], export));
        assert_eq!((taken.0.len(), taken.1), (1, None));
        assert!(!buffer.is_alive());
    }

    #[test]
    fn a_fence_whose_signaller_hung_up_without_signalling_failed() {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let fence = Fence {
            file: OwnedFd::from(reader),
            buffer: None,
        };
        let mut failed = Vec::new();
        let left = pending(vec![fence], &mut failed);
        assert_eq!(left.len(), 1, "a pipe with nothing in it waits");
        drop(writer);
        assert!(pending(left, &mut failed).is_empty());
        assert_eq!(failed, [Errno::PIPE]);
    }

    #[test]
    fn a_fence_that_signalled_with_an_error_says_it_and_any_other_ended_well() {
        assert_eq!(outcome(Ok(State::Failed(Errno::IO))), Err(Errno::IO));
        assert_eq!(outcome(Ok(State::Signalled { at_ns: 5 })), Ok(()));
        // No sync file: an eventfd handed in.
        assert_eq!(outcome(Err(Errno::NOTTY)), Ok(()));
    }
}
