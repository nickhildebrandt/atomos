// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/io.rs`; the streams' error fields named by
//! atomos's rules; its names, errors, documentation and tests by atomos's
//! rules, a poisoned lock taken on rather than unwrapped, and a redirection's
//! open flags asked of its mode alone.

use std::{
    fmt,
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
};

use atomos_aosh_widestring::{bytes2wcstring, wcs2bytes};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::Errno;

use crate::{
    builtins::{STATUS_CMD_ERROR, STATUS_CMD_OK, STATUS_READ_TOO_MUCH},
    fd_monitor::{Callback, FdMonitor, FdMonitorItemId},
    fds::{BorrowedFdFile, PIPE_ERROR, make_autoclose_pipes, make_fd_nonblocking, wopen_cloexec},
    flog::{flog, should_flog},
    nix::isatty,
    path::path_apply_working_directory,
    prelude::*,
    proc::JobGroupRef,
    redirection::{RedirectionMode, RedirectionSpec, RedirectionSpecList},
    wutil::{perror, unescape_bytes_and_write_to_fd, wdirname, wstat},
};

/// How an element of a [`SeparatedBuffer`] is split further when the buffer becomes a
/// variable: most commands produce a stream of bytes, whose separation is inferred and may be
/// split by IFS (or not, depending on its value); others, `string collect` and `string split0`
/// among them, produce explicitly separated elements, which are not split further.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SeparationType {
    /// this element should be further separated by IFS
    Inferred,
    /// this element is explicitly separated and should not be further split
    Explicitly,
}

/// One element of a `SeparatedBuffer`: bytes a command wrote, and how they are split further.
#[derive(Debug)]
pub struct BufferElement {
    /// The bytes of the element.
    pub contents: Vec<u8>,
    /// Whether the element is split further by IFS.
    pub separation: SeparationType,
}

impl BufferElement {
    /// An element of `contents`, split further as `separation` says.
    #[must_use]
    pub fn new(contents: Vec<u8>, separation: SeparationType) -> Self {
        BufferElement {
            contents,
            separation,
        }
    }

    /// Whether the element is separated explicitly, and so not split further.
    #[must_use]
    pub fn is_explicitly_separated(&self) -> bool {
        self.separation == SeparationType::Explicitly
    }
}

/// A `SeparatedBuffer` contains a list of elements, some of which may be separated explicitly and
/// others which must be separated further by the user (e.g. via IFS).
#[derive(Debug)]
pub struct SeparatedBuffer {
    /// Limit on how much data we'll buffer. Zero means no limit.
    buffer_limit: usize,
    /// Current size of all contents.
    contents_size: usize,
    /// List of buffer elements.
    elements: Vec<BufferElement>,
    /// True if we're discarding input because our `buffer_limit` has been exceeded.
    discard: bool,
}

impl SeparatedBuffer {
    /// An empty buffer that takes at most `limit` bytes, or any number where `limit` is zero.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        SeparatedBuffer {
            buffer_limit: limit,
            contents_size: 0,
            elements: vec![],
            discard: false,
        }
    }

    /// Return the buffer limit size, or 0 for no limit.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.buffer_limit
    }

    /// Return the contents size.
    #[must_use]
    pub fn len(&self) -> usize {
        self.contents_size
    }

    /// Return whether the buffer holds no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.contents_size == 0
    }

    /// Return whether the output has been discarded.
    #[must_use]
    pub fn discarded(&self) -> bool {
        self.discard
    }

    /// Serialize the contents to a single string, where explicitly separated elements have a
    /// newline appended.
    #[must_use]
    pub fn newline_serialised(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(self.len());
        for element in &self.elements {
            result.extend_from_slice(&element.contents);
            if element.is_explicitly_separated() {
                result.push(b'\n');
            }
        }
        result
    }

    /// Return the list of elements.
    #[must_use]
    pub fn elements(&self) -> &[BufferElement] {
        &self.elements
    }

    /// Append the given data with separation `separation`. Returns false where the limit is
    /// exceeded, and the buffer then discards everything.
    pub fn append(&mut self, data: &[u8], separation: SeparationType) -> bool {
        if !self.try_add_size(data.len()) {
            return false;
        }
        // Try merging with the last element.
        if separation == SeparationType::Inferred
            && let Some(last) = self
                .elements
                .last_mut()
                .filter(|last| !last.is_explicitly_separated())
        {
            last.contents.extend_from_slice(data);
            return true;
        }
        self.elements
            .push(BufferElement::new(data.to_vec(), separation));
        true
    }

    /// Remove all elements and unset the discard flag.
    pub fn clear(&mut self) {
        self.elements.clear();
        self.contents_size = 0;
        self.discard = false;
    }

    /// Mark that we are about to add the given size `delta` to the buffer. Return true if we
    /// succeed, false if we exceed `buffer_limit`.
    fn try_add_size(&mut self, delta: usize) -> bool {
        if self.discard {
            return false;
        }
        let Some(proposed_size) = self
            .contents_size
            .checked_add(delta)
            .filter(|&size| self.buffer_limit == 0 || size <= self.buffer_limit)
        else {
            self.clear();
            self.discard = true;
            return false;
        };
        self.contents_size = proposed_size;
        true
    }
}

/// Describes what type of IO operation an `IoData` represents.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IoMode {
    /// A redirection to or from an opened file.
    File,
    /// One end of a pipe.
    Pipe,
    /// A descriptor duplicated onto another.
    Fd,
    /// A descriptor closed.
    Close,
    /// The write end of a pipe whose read end fills a buffer.
    BufferFill,
}

/// Represents a FD redirection.
pub trait IoData: Send + Sync + fmt::Debug {
    /// Type of redirect.
    fn io_mode(&self) -> IoMode;
    /// FD to redirect.
    fn fd(&self) -> RawFd;
    /// Source fd. This is dup2'd to fd, or if it is -1, then fd is closed.
    /// That is, we call `dup2(source_fd, fd)`.
    fn source_fd(&self) -> RawFd;
    /// The redirection described on a line, for debugging: its kind and its descriptors.
    fn description(&self) -> WString;

    /// If this is an `IoBufferfill`, return a reference to it.
    fn as_bufferfill(&self) -> Option<&IoBufferfill> {
        None
    }
}

/// A redirection that closes a descriptor: `2>&-`.
#[derive(Debug)]
pub struct IoClose {
    fd: RawFd,
}
impl IoClose {
    /// The closing of `fd`.
    #[must_use]
    pub fn new(fd: RawFd) -> Self {
        IoClose { fd }
    }
}
impl IoData for IoClose {
    fn io_mode(&self) -> IoMode {
        IoMode::Close
    }
    fn fd(&self) -> RawFd {
        self.fd
    }
    fn source_fd(&self) -> RawFd {
        -1
    }
    fn description(&self) -> WString {
        sprintf!("close %d", self.fd)
    }
}

/// A redirection that duplicates one descriptor onto another: `2>&1`.
#[derive(Debug)]
pub struct IoFd {
    fd: RawFd,
    source_fd: RawFd,
}
impl IoFd {
    /// fd to redirect specified fd to. For example, in 2>&1, `source_fd` is 1, and `fd`
    /// is 2.
    #[must_use]
    pub fn new(fd: RawFd, source_fd: RawFd) -> Self {
        IoFd { fd, source_fd }
    }
}
impl IoData for IoFd {
    fn io_mode(&self) -> IoMode {
        IoMode::Fd
    }
    fn fd(&self) -> RawFd {
        self.fd
    }
    fn source_fd(&self) -> RawFd {
        self.source_fd
    }
    fn description(&self) -> WString {
        sprintf!("FD map %d -> %d", self.source_fd, self.fd)
    }
}

/// Represents a redirection to or from an opened file.
#[derive(Debug)]
pub struct IoFile {
    fd: RawFd,
    // The file which we are writing to or reading from.
    file: File,
}
impl IoFile {
    /// The redirection of `fd` to or from the opened `file`.
    #[must_use]
    pub fn new(fd: RawFd, file: File) -> Self {
        IoFile { fd, file }
        // Invalid file redirections are replaced with a closed fd, so the following
        // assertion isn't guaranteed to pass:
        // assert(file_fd_.valid() && "File is not valid");
    }
}
impl IoData for IoFile {
    fn io_mode(&self) -> IoMode {
        IoMode::File
    }
    fn fd(&self) -> RawFd {
        self.fd
    }
    fn source_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
    fn description(&self) -> WString {
        sprintf!("file %d -> %d", self.file.as_raw_fd(), self.fd)
    }
}

/// Represents (one end) of a pipe.
#[derive(Debug)]
pub struct IoPipe {
    fd: RawFd,
    // The pipe's fd. Conceptually this is dup2'd to io_data_t::fd.
    pipe_fd: OwnedFd,
    /// Whether this is an input pipe. This is used only for informational purposes.
    is_input: bool,
}
impl IoPipe {
    /// The redirection of `fd` to the pipe's end `pipe_fd`, its input end where `is_input`.
    #[must_use]
    pub fn new(fd: RawFd, is_input: bool, pipe_fd: OwnedFd) -> Self {
        IoPipe {
            fd,
            pipe_fd,
            is_input,
        }
    }
}
impl IoData for IoPipe {
    fn io_mode(&self) -> IoMode {
        IoMode::Pipe
    }
    fn fd(&self) -> RawFd {
        self.fd
    }
    fn source_fd(&self) -> RawFd {
        self.pipe_fd.as_raw_fd()
    }
    fn description(&self) -> WString {
        sprintf!(
            "pipe {%d} (input: %s) -> %d",
            self.source_fd(),
            if self.is_input { "yes" } else { "no" },
            self.fd
        )
    }
}

/// Represents filling an `IoBuffer`. Very similar to `IoPipe`.
#[derive(Debug)]
pub struct IoBufferfill {
    target: RawFd,

    /// Write end. The other end is connected to an `IoBuffer`.
    write_fd: OwnedFd,

    /// The receiving buffer.
    buffer: IoBuffer,

    /// The id of the item in the fd monitor, used to stop the background fillthread operation.
    item_id: FdMonitorItemId,
}
impl IoBufferfill {
    /// Create an `IoBufferfill` which, when written from, fills a buffer with the contents.
    ///
    /// # Errors
    ///
    /// As [`IoBufferfill::create_opts`].
    pub fn create() -> Result<Arc<Self>, io::Error> {
        Self::create_opts(0, libc::STDOUT_FILENO)
    }

    /// Create an `IoBufferfill` which, when written from, fills a buffer with the contents,
    /// taking at most `buffer_limit` bytes (any number where it is zero); `target` is the fd
    /// which this will be dup2'd to - typically stdout.
    ///
    /// # Errors
    ///
    /// The system's error where the pipe cannot be made or its read end made nonblocking, e.g.
    /// too many open fds.
    ///
    /// # Panics
    ///
    /// If `target` is negative: a buffer fills from an open descriptor.
    pub fn create_opts(buffer_limit: usize, target: RawFd) -> Result<Arc<Self>, io::Error> {
        assert!(target >= 0, "Invalid target fd");

        // Construct our pipes.
        let pipes = make_autoclose_pipes()?;
        // Our buffer will read from the read end of the pipe. This end must be non-blocking. This is
        // because our fillthread needs to poll to decide if it should shut down, and also accept input
        // from direct buffer transfers.
        make_fd_nonblocking(&pipes.read).map_err(nonblocking_refused)?;
        // Our fillthread gets the read end of the pipe. Our returned Bufferfill gets the write end.
        let buffer = IoBuffer::new(buffer_limit);
        let item_id = begin_filling(buffer.clone(), pipes.read);
        Ok(Arc::new(Self {
            target,
            write_fd: pipes.write,
            buffer,
            item_id,
        }))
    }

    /// The buffer the pipe's read end fills.
    #[must_use]
    pub fn buffer(&self) -> &IoBuffer {
        &self.buffer
    }

    /// Read what the pipe holds now into the buffer, without waiting for more.
    pub fn read_all_available(&self) {
        fd_monitor().with_fd(self.item_id, |fd| self.buffer.read_all_available(fd));
    }

    /// Reset the receiver (possibly closing the write end of the pipe), and complete the fillthread
    /// of the buffer. Return the buffer.
    #[must_use]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the filler is taken whole: finished, it is used no more, and the pipe's write end closes as its last reference drops here"
    )]
    pub fn finish(filler: Arc<Self>) -> SeparatedBuffer {
        // The io filler is passed in. This typically holds the only instance of the write side of the
        // pipe used by the buffer's fillthread (except for that side held by other processes).
        // Then allow the buffer to finish.
        let fd = fd_monitor().remove_item(filler.item_id);
        filler.buffer.complete_and_take_buffer(fd)
    }
}
impl IoData for IoBufferfill {
    fn io_mode(&self) -> IoMode {
        IoMode::BufferFill
    }
    fn fd(&self) -> RawFd {
        self.target
    }
    fn source_fd(&self) -> RawFd {
        self.write_fd.as_raw_fd()
    }
    fn description(&self) -> WString {
        sprintf!("bufferfill %d -> %d", self.write_fd.as_raw_fd(), self.fd())
    }
    fn as_bufferfill(&self) -> Option<&IoBufferfill> {
        Some(self)
    }
}

/// Type wrapping a lock-protected separated buffer.
#[derive(Debug, Clone)]
pub struct IoBuffer(Arc<Mutex<SeparatedBuffer>>);

impl IoBuffer {
    /// Create a new `IoBuffer`.
    fn new(buffer_limit: usize) -> Self {
        IoBuffer(Arc::new(Mutex::new(SeparatedBuffer::new(buffer_limit))))
    }

    /// The buffer, locked; a lock a panic left poisoned is taken on, as the buffer holds no
    /// invariant a half-done append could break.
    fn locked(&self) -> MutexGuard<'_, SeparatedBuffer> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Append a string to the buffer. Returns false where the limit is exceeded, and the
    /// buffer then discards everything.
    #[must_use]
    pub fn append(&self, data: &[u8], separation: SeparationType) -> bool {
        self.locked().append(data, separation)
    }

    /// Return true if output was discarded due to exceeding the read limit.
    #[must_use]
    pub fn discarded(&self) -> bool {
        self.locked().discarded()
    }

    /// Read some, filling the buffer. The buffer is passed in to enforce that the append lock is
    /// held. Return the number of bytes read, 0 if closed.
    ///
    /// # Errors
    ///
    /// The system's error of `read()` but `EINTR`, which is retried; any but `EAGAIN` is
    /// printed.
    pub fn read_once(
        fd: BorrowedFd<'_>,
        buffer: &mut MutexGuard<'_, SeparatedBuffer>,
    ) -> Result<usize, Errno> {
        let mut bytes = [b'\0'; 4096 * 4];

        // We want to swallow EINTR only; in particular EAGAIN needs to be returned back to the caller.
        let amount = atomos_syscall::io::retry_on_intr(|| atomos_syscall::io::read(fd, &mut bytes));
        match amount {
            Ok(amount) => {
                if amount != 0 {
                    buffer.append(&bytes[0..amount], SeparationType::Inferred);
                }
            }
            // `EWOULDBLOCK` is `EAGAIN` on Linux.
            Err(Errno::AGAIN) => {}
            Err(error) => perror("read", error),
        }
        amount
    }

    /// Read what `fd` holds now into the buffer, without waiting for more.
    pub fn read_all_available(&self, fd: BorrowedFd) {
        let mut locked_buffer = self.locked();
        Self::do_read_all_available(fd, &mut locked_buffer);
    }

    fn do_read_all_available(fd: BorrowedFd, locked_buffer: &mut MutexGuard<'_, SeparatedBuffer>) {
        // Read any remaining data from the pipe.
        while IoBuffer::read_once(fd, &mut *locked_buffer).is_ok_and(|amount| amount != 0) {}
    }

    /// End the background fillthread operation, and return the buffer, transferring ownership.
    /// The read end of the pipe is provided.
    #[must_use]
    pub fn complete_and_take_buffer(&self, fd: Option<OwnedFd>) -> SeparatedBuffer {
        // Read any remaining data from the pipe.
        let mut locked_buffer = self.locked();

        if let Some(fd) = fd {
            Self::do_read_all_available(fd.as_fd(), &mut locked_buffer);
        }

        // Return our buffer, transferring ownership.
        let limit = locked_buffer.limit();
        std::mem::replace(&mut locked_buffer, SeparatedBuffer::new(limit))
    }
}

/// Begin the fill operation, reading from the given fd in the background.
/// Return item ID of the newly created item in the fd monitor.
fn begin_filling(iobuffer: IoBuffer, fd: OwnedFd) -> FdMonitorItemId {
    // We want to fill iobuffer by reading from fd. fd is the read end of a pipe; the write end is
    // owned by another process, or something else writing in fish.
    // Pass fd to the FdMonitor. It will add fd to its select() loop, and give us a callback when
    // the fd is readable. The usual path is that we will get called back, read a bit from the fd,
    // and append it to the buffer. Eventually the write end of the pipe will be closed - probably
    // the other process exited - and fd will be widowed; read() will then return 0 and we will stop
    // reading.
    // In exotic circumstances the write end of the pipe will not be closed; this may happen in
    // e.g.:
    //   cmd ( background & ; echo hi )
    // Here the background process will inherit the write end of the pipe and hold onto it forever.
    // In this case, when complete_background_fillthread() is called, we grab the file descriptor
    // and read until we get EAGAIN and then give up.
    // Run our function to read until the receiver is closed.
    let item_callback: Callback =
        Box::new(move |fd: &mut Option<OwnedFd>| fill_once(&iobuffer, fd));

    fd_monitor().add(fd, item_callback)
}

/// The fd monitor's callback of a filling buffer: read once from the pipe's read end `fd` into
/// `iobuffer`, and drop the read end where the pipe is closed or the read fails, which ends the
/// filling.
fn fill_once(iobuffer: &IoBuffer, fd: &mut Option<OwnedFd>) {
    // The monitor calls an item only while it holds its descriptor; a closed one has nothing
    // left to read.
    let Some(read_end) = fd.as_ref() else {
        return;
    };
    let mut buffer = iobuffer.locked();
    let finished = match IoBuffer::read_once(read_end.as_fd(), &mut buffer) {
        Err(Errno::AGAIN) => false,
        Ok(0) | Err(_) => true,
        Ok(_) => false,
    };
    if finished {
        // Either it's finished or some other error - we're done.
        drop(fd.take());
    }
}

/// A redirection shared among the chains and jobs that apply it.
pub type IoDataRef = Arc<dyn IoData>;

/// The redirections that apply to a command or a block, in the order they apply: a later one of
/// a descriptor overrides an earlier.
#[derive(Debug, Clone, Default)]
pub struct IoChain(
    /// The redirections, in the order they apply.
    pub Vec<IoDataRef>,
);

impl IoChain {
    /// An empty chain, which redirects nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Remove `element`, found by identity, from the chain.
    ///
    /// # Panics
    ///
    /// If the chain does not hold `element`: a caller removes only a redirection it pushed.
    pub fn remove(&mut self, element: &dyn IoData) {
        // Discard vtable pointers when comparing.
        let wanted = std::ptr::from_ref(element).cast::<()>();
        let Some(index) = self
            .0
            .iter()
            .position(|held| Arc::as_ptr(held).cast::<()>() == wanted)
        else {
            panic!("Element not found: a chain removes only a redirection it holds");
        };
        self.0.remove(index);
    }

    /// Remove every redirection.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Append `element` as the last redirection.
    pub fn push(&mut self, element: IoDataRef) {
        self.0.push(element);
    }

    /// Append the redirections of `chain` after this chain's own; always true.
    pub fn append(&mut self, chain: &IoChain) -> bool {
        self.0.extend_from_slice(&chain.0);
        true
    }

    /// Return the last io redirection in the chain for the specified file descriptor, or none
    /// if none.
    #[must_use]
    pub fn io_for_fd(&self, fd: RawFd) -> Option<IoDataRef> {
        self.0.iter().rev().find(|data| data.fd() == fd).cloned()
    }

    /// Attempt to resolve a list of redirection specs to IOs, appending to 'this'.
    /// Return true on success, false on error, in which case an error will have been printed.
    ///
    /// # Panics
    ///
    /// If a descriptor redirection's target is no descriptor: the parser refuses such a
    /// redirection before it reaches a chain.
    pub fn append_from_specs(&mut self, specs: &RedirectionSpecList, pwd: &wstr) -> bool {
        let mut have_error = false;

        for spec in specs {
            let Some(oflags) = spec.mode.oflags() else {
                self.push_descriptor_redirection(spec);
                continue;
            };
            // We have a path-based redirection. Resolve it to a file.
            // Mark it as CLOEXEC because we don't want it to be open in any child.
            let path = path_apply_working_directory(&spec.target, pwd);
            let opened = match wopen_cloexec(&path, oflags, OPEN_MASK) {
                Ok(file) => Some(file),
                Err(error) => {
                    if should_flog!(warning)
                        && let Some(refusal) = refusal_of(spec, oflags, error)
                    {
                        say(&refusal);
                    }
                    // If we're told to try via `<?`, we use /dev/null
                    if spec.mode == RedirectionMode::TryInput {
                        let null = wopen_cloexec(L!("/dev/null"), oflags, OPEN_MASK);
                        opened_or_said(null, L!("/dev/null"))
                    } else {
                        None
                    }
                }
            };
            if let Some(file) = opened {
                self.push(Arc::new(IoFile::new(spec.fd, file)));
            } else {
                // If opening a file fails, insert a closed FD instead of the file
                // redirection and return false. This lets execution potentially recover
                // and at least gives the shell a chance to gracefully regain control of
                // the shell (see fish-shell issue 7038).
                self.push(Arc::new(IoClose::new(spec.fd)));
                have_error = true;
            }
        }
        !have_error
    }

    /// Append the descriptor redirection `spec`: a close, or a duplication of its target.
    fn push_descriptor_redirection(&mut self, spec: &RedirectionSpec) {
        if spec.is_close() {
            self.push(Arc::new(IoClose::new(spec.fd)));
            return;
        }
        let Some(target_fd) = spec.get_target_as_fd() else {
            panic!(
                "fd redirection should have been validated already: the parser refuses a target that is no descriptor"
            );
        };
        self.push(Arc::new(IoFd::new(spec.fd, target_fd)));
    }

    /// Output debugging information to stderr.
    pub fn print(&self) {
        eprintf!("%s", self.description());
    }

    /// The chain described for debugging, as [`IoChain::print`] writes it: a heading line, then
    /// a line for each redirection in the order they apply.
    #[must_use]
    pub fn description(&self) -> WString {
        let address = format!("{:p}", &raw const self);
        if self.0.is_empty() {
            return sprintf!("Empty chain %s\n", address);
        }
        let mut text = sprintf!("Chain %s (%d items):\n", address, self.0.len());
        for (i, io) in self.0.iter().enumerate() {
            text.push_utfstr(&sprintf!("\t%u: fd:%d, %s\n", i, io.fd(), io.description()));
        }
        text
    }
}

/// The file `opened` holds, or none where it could not be opened, which is warned of as a
/// redirection to `target` that failed (the null device a `<?` falls back to cannot be opened).
fn opened_or_said(opened: Result<File, Errno>, target: &wstr) -> Option<File> {
    opened
        .inspect_err(|&error| {
            if should_flog!(warning) {
                say(&redirection_refusal(error, target));
            }
        })
        .ok()
}

/// The pipe's error, `error`, where its read end cannot be made one that does not wait, after
/// the warning and the reason are printed.
fn nonblocking_refused(error: Errno) -> io::Error {
    flog!(warning, PIPE_ERROR);
    perror("fcntl", error);
    error.into()
}

/// What a redirection that failed says: its warnings, in order, and the error said after them
/// as `open: <reason>`, where it is said.
#[derive(Debug, PartialEq)]
struct RedirectionRefusal {
    /// The warnings of the log.
    warnings: Vec<WString>,
    /// The error said on standard error after the warnings.
    reason: Option<Errno>,
}

/// Say `refusal`: its warnings in the log, then its reason on standard error.
fn say(refusal: &RedirectionRefusal) {
    for line in &refusal.warnings {
        flog!(warning, line);
    }
    if let Some(reason) = refusal.reason {
        perror("open", reason);
    }
}

/// What the redirection `spec`, opened with `oflags`, says where the open failed with `error`:
/// a `>?` onto a file that exists says that it exists; a `<?` says nothing, as it reads the null
/// device in the file's place; any other says its [`redirection_refusal`].
fn refusal_of(spec: &RedirectionSpec, oflags: OFlags, error: Errno) -> Option<RedirectionRefusal> {
    if oflags.contains(OFlags::EXCL) && error == Errno::EXIST {
        Some(RedirectionRefusal {
            warnings: vec![sprintf!(NOCLOB_ERROR, spec.target)],
            reason: None,
        })
    } else if spec.mode == RedirectionMode::TryInput {
        None
    } else {
        Some(redirection_refusal(error, &spec.target))
    }
}

/// What the redirection to `target` that failed with `error` says. Where the file does not exist
/// or a component is no directory, the first component at fault is named, for a better message.
fn redirection_refusal(error: Errno, target: &wstr) -> RedirectionRefusal {
    let mut warnings = Vec::new();
    let mut reason = None;
    if [Errno::NOENT, Errno::NOTDIR].contains(&error) {
        warnings.push(sprintf!(FILE_ERROR, target));
        let mut directory: &wstr = target;
        while !directory.is_empty() {
            let next: &wstr = wdirname(directory);
            if let Ok(metadata) = wstat(next) {
                warnings.push(if metadata.is_dir() {
                    sprintf!("Path '%s' does not exist", directory)
                } else {
                    sprintf!("Path '%s' is not a directory", next)
                });
                break;
            }
            directory = next;
        }
    } else if error != Errno::INTR {
        // If we get EINTR we had a cancel signal.
        // That's expected (ctrl-c on the commandline),
        // so no warning.
        warnings.push(sprintf!(FILE_ERROR, target));
        reason = Some(error);
    }
    RedirectionRefusal { warnings, reason }
}

/// Base class representing the output that a builtin can generate.
/// This has various subclasses depending on the ultimate output destination.
#[derive(Debug)]
pub enum OutputStream {
    /// A null output stream which ignores all writes.
    Null,
    /// A stream that writes to a descriptor.
    Fd(FdOutputStream),
    /// A stream that keeps what is written as a string.
    String(StringOutputStream),
    /// A stream that writes into a separated buffer.
    Buffered(BufferedOutputStream),
}

impl OutputStream {
    /// Return any internally buffered contents.
    /// This is only implemented for a `string_output_stream`; others flush data to their underlying
    /// receiver (fd, or separated buffer) immediately and so will return an empty string here.
    #[must_use]
    pub fn contents(&self) -> &wstr {
        match self {
            OutputStream::String(stream) => stream.contents(),
            OutputStream::Null | OutputStream::Fd(_) | OutputStream::Buffered(_) => L!(""),
        }
    }

    /// Consume and return any internally buffered contents.
    /// This is only implemented for a `string_output_stream`; others will return an empty string.
    #[must_use]
    pub fn take(self) -> WString {
        match self {
            OutputStream::String(stream) => stream.take(),
            OutputStream::Null | OutputStream::Fd(_) | OutputStream::Buffered(_) => {
                WString::default()
            }
        }
    }

    /// Flush any unwritten data to the underlying device, and return an error code.
    /// A 0 code indicates success. The base implementation returns 0.
    pub fn flush_and_check_error(&mut self) -> libc::c_int {
        match self {
            OutputStream::Fd(stream) => stream.flush_and_check_error(),
            OutputStream::Buffered(stream) => stream.flush_and_check_error(),
            OutputStream::Null | OutputStream::String(_) => STATUS_CMD_OK,
        }
    }

    /// Append the given characters.
    pub fn append(&mut self, s: impl IntoCharIter) -> bool {
        match self {
            OutputStream::Null => true,
            OutputStream::Fd(stream) => stream.append(s),
            OutputStream::String(stream) => stream.append(s),
            OutputStream::Buffered(stream) => stream.append(s),
        }
    }

    /// Append the given characters and a trailing newline.
    pub fn appendln(&mut self, s: impl IntoCharIter) -> bool {
        // Try calling "append" less - it might write() to an fd
        self.append(s.chars().chain(std::iter::once('\n')))
    }

    /// An optional override point. This is for explicit separation.
    /// `want_newline` is true if the output item should be ended with a newline. This
    /// is only relevant if we are printing the output to a stream,
    pub fn append_with_separation(
        &mut self,
        s: impl IntoCharIter,
        separation: SeparationType,
        want_newline: bool,
    ) -> bool {
        match self {
            OutputStream::Buffered(stream) => {
                stream.append_with_separation(s, separation, want_newline)
            }
            OutputStream::Fd(_) | OutputStream::Null | OutputStream::String(_) => {
                if separation == SeparationType::Explicitly && want_newline {
                    self.appendln(s)
                } else {
                    self.append(s)
                }
            }
        }
    }

    /// Append data from a narrow buffer, widening it.
    pub fn append_narrow_buffer(&mut self, buffer: &SeparatedBuffer) -> bool {
        for element in buffer.elements() {
            if !self.append_with_separation(
                &bytes2wcstring(&element.contents),
                element.separation,
                false,
            ) {
                return false;
            }
        }
        true
    }
}

/// An output stream for builtins which outputs to an fd.
/// Note the fd may be something like stdout; there is no ownership implied here.
#[derive(Debug)]
pub struct FdOutputStream {
    /// The file descriptor to write to.
    fd: RawFd,

    /// Whether we have received an error.
    errored: bool,
}
impl FdOutputStream {
    /// Construct from a file descriptor, which must be nonnegative.
    ///
    /// # Panics
    ///
    /// If `fd` is negative: a stream writes to an open descriptor.
    #[must_use]
    pub fn new(fd: RawFd) -> Self {
        assert!(fd >= 0, "Invalid fd");
        FdOutputStream { fd, errored: false }
    }

    fn append(&mut self, s: impl IntoCharIter) -> bool {
        if self.errored {
            return false;
        }
        if unescape_bytes_and_write_to_fd(s, self.fd).is_none() {
            self.errored = true;
        }
        !self.errored
    }

    fn flush_and_check_error(&mut self) -> libc::c_int {
        // Return a generic 1 on any write failure.
        if self.errored {
            STATUS_CMD_ERROR
        } else {
            STATUS_CMD_OK
        }
    }
}

/// A simple output stream which buffers into a wcstring.
#[derive(Debug, Default)]
pub struct StringOutputStream {
    contents: WString,
}
impl StringOutputStream {
    /// An empty stream.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    fn append(&mut self, s: impl IntoCharIter) -> bool {
        if !s.extend_wstring(&mut self.contents) {
            self.contents.extend(s.chars());
        }
        true
    }
    /// Return the wcstring containing the output.
    fn contents(&self) -> &wstr {
        &self.contents
    }

    /// Consume and return the wcstring containing the output.
    fn take(self) -> WString {
        self.contents
    }
}

/// An output stream for builtins which writes into a separated buffer.
#[derive(Debug)]
pub struct BufferedOutputStream {
    /// The buffer we are filling.
    buffer: IoBuffer,
}
impl BufferedOutputStream {
    /// A stream that writes into `buffer`.
    #[must_use]
    pub fn new(buffer: IoBuffer) -> Self {
        Self { buffer }
    }
    fn append(&mut self, s: impl IntoCharIter) -> bool {
        self.buffer.append(&wcs2bytes(s), SeparationType::Inferred)
    }
    fn append_with_separation(
        &mut self,
        s: impl IntoCharIter,
        separation: SeparationType,
        _want_newline: bool,
    ) -> bool {
        self.buffer.append(&wcs2bytes(s), separation)
    }
    fn flush_and_check_error(&mut self) -> libc::c_int {
        if self.buffer.discarded() {
            return STATUS_READ_TOO_MUCH;
        }
        0
    }
}

/// What a builtin reads and writes: its output and error streams, its standard input, and how
/// each is redirected.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent fact of the redirections that the builtins read one by one, as fish has them"
)]
pub struct IoStreams<'a> {
    /// The stream of the builtin's output.
    pub out: &'a mut OutputStream,
    /// The stream of the builtin's errors.
    pub error: &'a mut OutputStream,

    /// File representing stdin.
    /// Note: if stdin is explicitly closed by `<&-` then this is None!
    pub stdin_file: Option<BorrowedFdFile>,

    /// Whether stdin is "directly redirected," meaning it is the recipient of a pipe (`foo | cmd`)
    /// or direct redirection (`cmd < foo.txt`). An "indirect redirection" would be e.g.
    /// `begin ; cmd ; end < foo.txt`.
    /// If stdin is closed (`cmd <&-`) this is false.
    pub stdin_is_directly_redirected: bool,

    /// Whether stdout is specifically piped.
    /// If this is set, then the `is_redirected` flags must also be set.
    pub out_is_piped: bool,
    /// Whether stderr is specifically piped.
    pub error_is_piped: bool,

    /// Whether stdout is at all redirected (e.g. to a file or piped).
    pub out_is_redirected: bool,
    /// Whether stderr is at all redirected (e.g. to a file or piped).
    pub error_is_redirected: bool,

    /// Actual IO redirections. This is only used by the source builtin.
    pub io_chain: &'a IoChain,

    /// The job group of the job, if any. This enables builtins which run more code like `eval` to
    /// share pgid.
    // FIXME: this is awkwardly placed.
    pub job_group: Option<JobGroupRef>,
}

impl<'a> IoStreams<'a> {
    /// The streams of a builtin writing to `out` and `error`, under the redirections of
    /// `io_chain`, with stdin closed and nothing redirected.
    #[must_use]
    pub fn new(
        out: &'a mut OutputStream,
        error: &'a mut OutputStream,
        io_chain: &'a IoChain,
    ) -> Self {
        IoStreams {
            out,
            error,
            stdin_file: None,
            stdin_is_directly_redirected: false,
            out_is_piped: false,
            error_is_piped: false,
            out_is_redirected: false,
            error_is_redirected: false,
            io_chain,
            job_group: None,
        }
    }

    /// Whether the builtin's output goes to a terminal: not redirected, and stdout a terminal.
    #[must_use]
    pub fn out_is_terminal(&self) -> bool {
        !self.out_is_redirected && isatty(libc::STDOUT_FILENO)
    }

    /// Return the fd for stdin, or -1 if stdin is closed.
    #[must_use]
    pub fn stdin_fd(&self) -> RawFd {
        self.stdin_file.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    /// Return stdin's descriptor, borrowed while the streams are, or `None` if stdin is closed.
    #[must_use]
    pub fn stdin_borrowed(&self) -> Option<BorrowedFd<'_>> {
        self.stdin_file.as_deref().map(AsFd::as_fd)
    }

    /// Return whether stdin is closed.
    /// This is "closed in the fish sense" - i.e. `<&-` has been used.
    /// This does not handle the case where a closed stdin was inherited - in that case
    /// we'll have an `stdin_fd` of 0 and we'll just get syscall errors when we try to use it.
    #[must_use]
    pub fn is_stdin_closed(&self) -> bool {
        self.stdin_file.is_none()
    }
}

/// File redirection error message.
const FILE_ERROR: &wstr = L!("An error occurred while redirecting file '%s'");
const NOCLOB_ERROR: &wstr = L!("The file '%s' already exists");

/// Base open mode to pass to calls to open.
const OPEN_MASK: Mode = Mode::from_bits_truncate(0o666);

/// Provide the fd monitor used for background fillthread operations.
static FD_MONITOR: LazyLock<FdMonitor> = LazyLock::new(FdMonitor::new);

/// The fd monitor that fills every command substitution's buffer in the background.
#[must_use]
pub fn fd_monitor() -> &'static FdMonitor {
    &FD_MONITOR
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use atomos_syscall_process::Errno;

    use super::{
        BufferedOutputStream, FILE_ERROR, IoBuffer, IoBufferfill, IoChain, IoClose, IoData as _,
        IoDataRef, IoFd, IoFile, IoMode, IoPipe, IoStreams, OutputStream, RedirectionRefusal,
        SeparatedBuffer, SeparationType, fill_once, redirection_refusal, refusal_of, say,
    };
    use crate::builtins::STATUS_READ_TOO_MUCH;
    use crate::fds::{BorrowedFdFile, make_autoclose_pipes, make_fd_nonblocking};
    use crate::prelude::*;
    use crate::redirection::{RedirectionMode, RedirectionSpec};
    use crate::tests::prelude::{serial, test_init};

    /// The text of `path`, as a redirection's target names it.
    fn target_of(path: &std::path::Path) -> WString {
        WString::from_str(path.to_str().expect("a UTF-8 path"))
    }

    /// Verifies: REQ-SHELL-236. Technique: boundary (a buffer of a limit filled past it, then
    /// appended to again). Oracle: specification (output past the limit is discarded, and
    /// stays discarded).
    #[test]
    fn a_buffer_past_its_limit_discards_everything_and_takes_nothing_more() {
        let mut buffer = SeparatedBuffer::new(4);
        assert!(buffer.is_empty());
        assert!(buffer.append(b"ab", SeparationType::Explicitly));
        assert!(!buffer.is_empty());
        assert_eq!(buffer.newline_serialised(), b"ab\n");
        assert!(!buffer.append(b"cde", SeparationType::Inferred));
        assert!(buffer.discarded());
        assert!(!buffer.append(b"", SeparationType::Inferred));
        assert!(buffer.is_empty());
        assert_eq!(buffer.newline_serialised(), Vec::<u8>::new());
    }

    /// Verifies: REQ-SHELL-236. Technique: boundary (a narrow buffer appended to a stream whose
    /// buffer takes fewer bytes). Oracle: specification (output past `fish_read_limit` is
    /// discarded and the status is 122).
    #[test]
    fn a_narrow_buffer_past_the_stream_limit_is_refused() {
        let mut source = SeparatedBuffer::new(0);
        assert!(source.append(b"more than two", SeparationType::Inferred));
        let mut out = OutputStream::Buffered(BufferedOutputStream::new(IoBuffer::new(2)));
        assert!(!out.append_narrow_buffer(&source));
        assert_eq!(out.flush_and_check_error(), STATUS_READ_TOO_MUCH);
        assert!(out.take().is_empty());
        assert!(OutputStream::Null.take().is_empty());
    }

    /// Verifies: REQ-SHELL-50. Technique: state transition (an empty pipe, bytes written, the
    /// write end closed, the read end dropped). Oracle: fish 4.10.0's behaviour (a command
    /// substitution's buffer takes what the pipe holds and stops filling at its end).
    #[test]
    fn filling_reads_what_the_pipe_holds_and_ends_where_the_pipe_is_closed() {
        let pipes = make_autoclose_pipes().expect("a pipe");
        make_fd_nonblocking(&pipes.read).expect("the read end does not block");
        let buffer = IoBuffer::new(0);
        let mut read_end = Some(pipes.read);
        let mut writer = File::from(pipes.write);

        fill_once(&buffer, &mut read_end);
        assert!(
            read_end.is_some(),
            "an empty pipe still open is filled from later"
        );

        writer.write_all(b"abc").expect("the bytes written");
        fill_once(&buffer, &mut read_end);
        assert!(read_end.is_some());

        drop(writer);
        fill_once(&buffer, &mut read_end);
        assert!(read_end.is_none(), "a closed pipe ends the filling");
        fill_once(&buffer, &mut read_end);
        assert!(read_end.is_none());

        assert_eq!(
            buffer.complete_and_take_buffer(None).newline_serialised(),
            b"abc"
        );
    }

    /// Verifies: REQ-SHELL-50. Technique: error guessing (a directory read as a pipe). Oracle:
    /// POSIX `read` (a directory is refused with `EISDIR`) and fish 4.10.0's behaviour (the
    /// refusal is returned and nothing is buffered).
    #[test]
    fn a_failed_read_is_returned_and_buffers_nothing() {
        let directory = crate::tests::prelude::scratch_directory();
        let opened = File::open(directory.path()).expect("the directory opened");
        let buffer = IoBuffer::new(0);
        let result = IoBuffer::read_once(opened.as_fd(), &mut buffer.locked());
        assert_eq!(result, Err(Errno::ISDIR));
        assert!(buffer.locked().is_empty());
    }

    /// Verifies: REQ-SHELL-491. Technique: partition (a chain appended to another, a held
    /// redirection removed). Oracle: fish 4.10.0's behaviour (a chain's redirections in the
    /// order they apply; only a buffer's filler is one).
    #[test]
    fn a_chain_appends_the_redirections_of_another_and_removes_one_it_holds() {
        let closing: IoDataRef = Arc::new(IoClose::new(5));
        assert!(closing.as_bufferfill().is_none());
        let mut second = IoChain::new();
        second.push(Arc::clone(&closing));
        let mut first = IoChain::new();
        assert!(first.append(&second));
        assert!(
            first
                .io_for_fd(5)
                .is_some_and(|io| io.io_mode() == IoMode::Close)
        );
        first.remove(closing.as_ref());
        assert!(first.0.is_empty());
    }

    /// Verifies: REQ-SHELL-358. Technique: partition (stdin closed, stdin open). Oracle:
    /// specification (a closed stdin has no descriptor; an open one is the descriptor its
    /// number names).
    #[test]
    fn a_builtin_s_stdin_is_borrowed_where_it_is_open_and_absent_where_it_is_closed() {
        let mut out = OutputStream::Null;
        let mut error = OutputStream::Null;
        let chain = IoChain::new();
        let mut streams = IoStreams::new(&mut out, &mut error, &chain);
        assert!(streams.is_stdin_closed());
        assert_eq!(streams.stdin_fd(), -1);
        assert!(streams.stdin_borrowed().is_none());
        streams.stdin_file = Some(BorrowedFdFile::stdin());
        assert!(!streams.is_stdin_closed());
        assert_eq!(streams.stdin_fd(), libc::STDIN_FILENO);
        assert_eq!(
            streams.stdin_borrowed().map(|stdin| stdin.as_raw_fd()),
            Some(libc::STDIN_FILENO)
        );
    }

    /// Verifies: REQ-SHELL-491. Technique: error guessing (a redirection the chain never held).
    /// Oracle: fish 4.10.0's behaviour (a caller removes only what it pushed).
    #[test]
    #[should_panic(expected = "Element not found")]
    fn removing_a_redirection_the_chain_does_not_hold_panics() {
        let never_held = IoClose::new(5);
        IoChain::new().remove(&never_held);
    }

    /// Verifies: REQ-SHELL-491. Technique: error guessing (a descriptor redirection whose
    /// target is no number). Oracle: fish 4.10.0's behaviour (the parser refuses such a
    /// target before a chain is built).
    #[test]
    #[should_panic(expected = "fd redirection should have been validated already")]
    fn a_descriptor_redirection_to_no_descriptor_panics() {
        let specs = vec![RedirectionSpec::new(
            2,
            RedirectionMode::Fd,
            L!("no descriptor").to_owned(),
        )];
        _ = IoChain::new().append_from_specs(&specs, L!("/"));
    }

    /// Verifies: REQ-SHELL-491. Technique: error guessing (`>?` onto a file that exists).
    /// Oracle: fish 4.10.0's behaviour (the file is kept, its existence said, and the
    /// descriptor closed in its place).
    #[test]
    fn a_noclobber_redirection_onto_an_existing_file_is_refused_and_closes_the_descriptor() {
        let _serial = serial();
        test_init();
        let directory = crate::tests::prelude::scratch_directory();
        let existing = directory.path().join("existing");
        std::fs::write(&existing, b"kept").expect("the existing file");
        let specs = vec![RedirectionSpec::new(
            1,
            RedirectionMode::NoClob,
            target_of(&existing),
        )];
        let mut chain = IoChain::new();
        assert!(!chain.append_from_specs(&specs, L!("/")));
        assert!(
            chain
                .io_for_fd(1)
                .is_some_and(|io| io.io_mode() == IoMode::Close)
        );
        assert_eq!(std::fs::read(&existing).expect("the file"), b"kept");
        let oflags = RedirectionMode::NoClob.oflags().expect("a file's flags");
        let refusal = format!("The file '{}' already exists", existing.display());
        assert_eq!(
            refusal_of(&specs[0], oflags, Errno::EXIST),
            Some(RedirectionRefusal {
                warnings: vec![WString::from_str(&refusal)],
                reason: None,
            })
        );
    }

    /// Verifies: REQ-SHELL-491. Technique: error guessing (a redirection through a plain file
    /// as though it were a directory; one into a directory that does not exist). Oracle: fish
    /// 4.10.0's behaviour (the component at fault is named: the one that is no directory, or the
    /// first that does not exist).
    #[test]
    fn a_redirection_through_a_plain_file_names_the_file_that_is_no_directory() {
        let _serial = serial();
        test_init();
        let directory = crate::tests::prelude::scratch_directory();
        let plain = directory.path().join("plain");
        std::fs::write(&plain, b"").expect("the plain file");
        let through_plain = target_of(&plain.join("inner"));
        let specs = vec![RedirectionSpec::new(
            1,
            RedirectionMode::Overwrite,
            through_plain.clone(),
        )];
        assert!(!IoChain::new().append_from_specs(&specs, L!("/")));
        let missing = directory.path().join("missing");
        let into_missing = target_of(&missing.join("inner"));
        for (error, target, fault) in [
            (
                Errno::NOTDIR,
                &through_plain,
                format!("Path '{}' is not a directory", plain.display()),
            ),
            (
                Errno::NOENT,
                &into_missing,
                format!("Path '{}' does not exist", missing.display()),
            ),
        ] {
            assert_eq!(
                redirection_refusal(error, target),
                RedirectionRefusal {
                    warnings: vec![
                        sprintf!(FILE_ERROR, target.as_utfstr()),
                        WString::from_str(&fault),
                    ],
                    reason: None,
                }
            );
        }
    }

    /// Verifies: REQ-SHELL-491. Technique: partition (`<?` from a file that does not exist).
    /// Oracle: fish 4.10.0's behaviour (`/dev/null` is read in its place, silently).
    #[test]
    fn a_try_input_redirection_from_a_missing_file_reads_the_null_device() {
        let _serial = serial();
        test_init();
        let directory = crate::tests::prelude::scratch_directory();
        let missing = directory.path().join("missing");
        let specs = vec![RedirectionSpec::new(
            0,
            RedirectionMode::TryInput,
            target_of(&missing),
        )];
        let mut chain = IoChain::new();
        assert!(chain.append_from_specs(&specs, L!("/")));
        assert!(
            chain
                .io_for_fd(0)
                .is_some_and(|io| io.io_mode() == IoMode::File)
        );
        let oflags = RedirectionMode::TryInput.oflags().expect("a file's flags");
        assert_eq!(refusal_of(&specs[0], oflags, Errno::NOENT), None);
    }

    /// Verifies: REQ-SHELL-491. Technique: partition (an interrupted open, a refused one).
    /// Oracle: fish 4.10.0's behaviour (an open a cancel signal interrupted is not warned of;
    /// another refusal is said with its cause).
    #[test]
    fn an_interrupted_redirection_is_not_warned_of_and_another_refusal_is() {
        let _serial = serial();
        test_init();
        assert_eq!(
            redirection_refusal(Errno::INTR, L!("/interrupted-target")),
            RedirectionRefusal {
                warnings: Vec::new(),
                reason: None,
            }
        );
        let refused = redirection_refusal(Errno::ACCESS, L!("/refused-target"));
        assert_eq!(
            refused,
            RedirectionRefusal {
                warnings: vec![sprintf!(FILE_ERROR, L!("/refused-target"))],
                reason: Some(Errno::ACCESS),
            }
        );
        say(&refused);
    }

    /// Verifies: REQ-SHELL-491. Technique: error guessing (the null device a `<?` falls back to
    /// refused; a pipe whose read end cannot be made one that does not wait). Oracle:
    /// specification (the refusal said with its target, no file; the pipe's error returned).
    #[test]
    fn a_fallback_that_cannot_be_opened_is_said_and_gives_no_file() {
        let _serial = serial();
        test_init();
        let warning = &crate::flog::categories::warning.enabled;
        // With warnings on, and with them off, where nothing is said.
        for warned in [true, false] {
            let was = warning.swap(warned, Ordering::Relaxed);
            let refused = super::opened_or_said(Err(Errno::NODEV), L!("/dev/null"));
            warning.store(was, Ordering::Relaxed);
            assert!(refused.is_none());
        }
        let error = super::nonblocking_refused(Errno::BADF);
        assert_eq!(error.raw_os_error(), Some(Errno::BADF.raw_os_error()));
        let null = std::fs::File::open("/dev/null").expect("the null device");
        assert!(super::opened_or_said(Ok(null), L!("/dev/null")).is_some());
    }

    /// Verifies: REQ-SHELL-468. Technique: partition (an empty chain; a chain of each kind of
    /// redirection, a pipe's input end and output end). Oracle: fish 4.10.0's behaviour (each
    /// redirection written on a line of its own, its descriptors named).
    #[test]
    fn a_chain_prints_each_redirection_for_debugging() {
        let _serial = serial();
        test_init();
        let null = File::open("/dev/null").expect("the null device");
        let null_descriptor = null.as_raw_fd();
        let pipes = make_autoclose_pipes().expect("a pipe");
        let read_descriptor = pipes.read.as_raw_fd();
        let write_descriptor = pipes.write.as_raw_fd();
        let filler = IoBufferfill::create_opts(0, 1).expect("a buffer's filler");
        let mut chain = IoChain::new();
        chain.push(Arc::new(IoClose::new(5)));
        chain.push(Arc::new(IoFd::new(2, 1)));
        chain.push(Arc::new(IoFile::new(3, null)));
        chain.push(Arc::new(IoPipe::new(4, true, pipes.read)));
        chain.push(Arc::new(IoPipe::new(7, false, pipes.write)));
        chain.push(filler.clone());
        assert!(
            IoChain::new()
                .description()
                .to_string()
                .starts_with("Empty chain ")
        );
        let said = chain.description().to_string();
        chain.print();
        for line in [
            "(6 items):\n".to_owned(),
            "\t0: fd:5, close 5\n".to_owned(),
            "\t1: fd:2, FD map 1 -> 2\n".to_owned(),
            format!("\t2: fd:3, file {null_descriptor} -> 3\n"),
            format!("\t3: fd:4, pipe {{{read_descriptor}}} (input: yes) -> 4\n"),
            format!("\t4: fd:7, pipe {{{write_descriptor}}} (input: no) -> 7\n"),
            format!("\t5: fd:1, bufferfill {} -> 1\n", filler.source_fd()),
        ] {
            assert!(said.contains(&line), "{line:?} in {said}");
        }
        chain.clear();
        assert!(IoBufferfill::finish(filler).is_empty());
    }
}
