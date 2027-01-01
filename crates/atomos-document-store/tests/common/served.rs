// SPDX-License-Identifier: Apache-2.0

//! One app's view served on a thread of the test's own, as the store
//! serves each, and attached at a directory of the test's own, as the
//! app's sandbox helper attaches it: the kernel's own requests, from the
//! test's file operations, answered by the view over a table of documents
//! the test changes between them.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use atomos_document_store::documents::Documents;
use atomos_document_store::view::{VALID, View};
use atomos_document_store::{mount, protocol};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::fs::CWD;
use atomos_syscall::mount::{UnmountFlags, move_mount_attach, unmount};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// A view served and attached.
pub(crate) struct Served {
    place: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Served {
    /// `app`'s view over `documents`, attached at `place`.
    pub(crate) fn new(app: &str, documents: &Arc<Mutex<Documents>>, place: &Path) -> Self {
        let owner = super::person();
        let connected = mount::connected(owner.0, owner.1).expect("a view");
        std::fs::create_dir_all(place).expect("made");
        move_mount_attach(&connected.mount, CWD, place).expect("attached");
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (stop, documents, app) = (Arc::clone(&stop), Arc::clone(documents), app.to_owned());
            let device = File::from(connected.device);
            std::thread::spawn(move || serve(&app, &device, &documents, &stop))
        };
        Self {
            place: place.to_owned(),
            stop,
            thread: Some(thread),
        }
    }

    /// Where it is attached.
    pub(crate) fn place(&self) -> &Path {
        &self.place
    }
}

impl Drop for Served {
    /// Detached, and its thread ended.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = unmount(&self.place, UnmountFlags::DETACH);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Every request on `device` answered by `app`'s view until `stop`, or
/// until the device ends -- its file system gone.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn serve(app: &str, device: &File, documents: &Mutex<Documents>, stop: &AtomicBool) {
    let owner = super::person();
    let mut view = View::new(app, owner, VALID);
    let mut buffer = vec![0_u8; protocol::BUFFER];
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    while !stop.load(Ordering::SeqCst) {
        let mut watched = [PollFd::new(device, PollFlags::IN)];
        if atomos_syscall::event::poll(&mut watched, Some(&tick)).unwrap_or(0) == 0 {
            continue;
        }
        let read = match (&*device).read(&mut buffer) {
            Ok(read) => read,
            // Nothing now, or a request the kernel took back.
            Err(error)
                if matches!(
                    Errno::from_io_error(&error),
                    Some(Errno::AGAIN | Errno::NOENT)
                ) =>
            {
                continue;
            }
            Err(_) => return,
        };
        let Ok((header, operation)) = protocol::read(&buffer[..read]) else {
            continue;
        };
        let documents = documents.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(reply) = view.answer(&documents, &header, &operation) {
            let _ = (&*device).write(&reply);
        }
    }
}
