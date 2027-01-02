// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's way to the scan service and to its pages' pixels: the
//! model's calls, each made on a worker thread, so that a browse of a
//! second and a half, a scanner's slow answer or a page's decoding never
//! holds a frame up (the rulebook, R12.1). A page is decoded by the decode
//! helper, confined in a process of its own (decisions 0246 and 0247),
//! once as it is taken in: its size, and its picture for the screen, come
//! of that one decode.
//!
//! A scan moves to a worker for each page and back with what it brought:
//! the window holds its [`Stopper`] meanwhile, which ends it from the main
//! thread at once. Each call answers three ways (the rulebook, R12.2): its
//! value, its own error, and the worker's panic as [`Panicked`], said to
//! the journal once by [`joined`] and to the person by the window as the
//! failure of what they asked. A panic is never raised again on the main
//! thread: unwound out of GLib's dispatch, it would end the app and lose
//! the pages scanned (archreview-r45 P-4).

use std::any::Any;
use std::fs;
use std::io::{self, BufWriter, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_desktop_kit::texture::{Layout, memory_format};
use atomos_document_scanner_model::export::{self, Codecs, Kind, Saving};
use atomos_document_scanner_model::page::{self, Page};
use atomos_document_scanner_model::pixels::{Colour, Helper, Pixels, Undecodable};
use atomos_document_scanner_model::scanner::{Capabilities, Request, Scanner};
use atomos_journal::Priority;
use atomos_journal::message::document_scanner::DOCUMENT_SCANNER_WORKER_ENDED;
use atomos_scanner_interface::service::{self, Scan, Scanned, Service, Stopper};
use atomos_syscall_process::replacement::{Attributes, Existing, Replacement};

use crate::drafting::{self, Drafts};
use crate::jpeg::Pixbuf;
use crate::page_item::PREVIEW_PIXELS;

/// A scan begun: the scan, and what stops it.
pub type Begun = Result<(Scan, Stopper), service::Error>;

/// A scan's next step: the scan again, and the page it brought.
pub type Stepped = (Scan, Result<Option<Scanned>, service::Error>);

/// A page taken in: the page, and its picture for the screen -- decoded,
/// upright as scanned, reduced to [`PREVIEW_PIXELS`].
pub type Taken = (Page, Pixels);

/// The scan service, asked on worker threads, the decode helper a page is
/// decoded by, and the draft the document is kept in, where it is kept.
#[derive(Debug, Clone)]
pub struct Scanning {
    /// The service.
    service: Service,
    /// The decode helper.
    helper: Helper,
    /// The draft, where the document is kept in one.
    drafts: Option<Drafts>,
    /// The call whose worker is made to panic, where a test injects the
    /// fault ([`Scanning::panicking_in`]).
    panicking: Option<Call>,
}

/// A call the window makes on a worker thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// [`Scanning::scanners`].
    Scanners,
    /// [`Scanning::capabilities`].
    Capabilities,
    /// [`Scanning::confirm_key`].
    ConfirmKey,
    /// [`Scanning::begin`].
    Begin,
    /// [`Scanning::next_page`].
    NextPage,
    /// [`Scanning::taken`].
    Take,
    /// [`Scanning::preview`].
    Preview,
    /// [`Scanning::save`].
    Save,
}

/// What a worker made to panic says ([`Scanning::panicking_in`]).
pub const INJECTED: &str = "a panic injected into the worker";

impl Default for Scanning {
    /// The scan service at its socket
    /// ([`atomos_scanner_interface::service::SOCKET`]), the decode helper
    /// an image installs, the document kept in no draft.
    fn default() -> Self {
        Self::at(Path::new(service::SOCKET))
    }
}

impl Scanning {
    /// The service at `socket`, the decode helper an image installs
    /// ([`Helper::installed`]), the document kept in no draft.
    #[must_use]
    pub fn at(socket: &Path) -> Self {
        Self {
            service: Service::at(socket),
            helper: Helper::installed(),
            drafts: None,
            panicking: None,
        }
    }

    /// The same, its pages decoded by `helper`.
    #[must_use]
    pub fn decoding_by(self, helper: Helper) -> Self {
        Self { helper, ..self }
    }

    /// The same, the worker of every `call` made to panic, saying
    /// [`INJECTED`], before it does its work: a fault injected, by which
    /// the window's tests prove what the window does with a worker's panic
    /// (the rulebook, R12.2) -- no input of a scanner's or of the
    /// service's makes a worker panic. The program never asks it.
    #[must_use]
    pub fn panicking_in(self, call: Call) -> Self {
        Self {
            panicking: Some(call),
            ..self
        }
    }

    /// `work` done on a worker thread as `call`: its answer, or its panic.
    async fn worked<T: Send + 'static>(
        &self,
        call: Call,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Panicked> {
        let injected = self.panicking == Some(call);
        joined(
            gio::spawn_blocking(move || {
                if injected {
                    std::panic::resume_unwind(Box::new(INJECTED));
                }
                work()
            })
            .await,
        )
    }

    /// The same, the document kept in a draft in `store`.
    #[must_use]
    pub fn drafting_in(self, store: atomos_drafts::Store) -> Self {
        Self {
            drafts: Some(Drafts::in_store(store)),
            ..self
        }
    }

    /// The draft, where the document is kept in one.
    #[must_use]
    pub fn drafts(&self) -> Option<&Drafts> {
        self.drafts.as_ref()
    }

    /// The draft's pages read back; none where there is no draft.
    pub async fn restored(&self) -> Option<Result<Vec<Taken>, drafting::Error>> {
        self.drafts
            .as_ref()?
            .restored(Arc::new(self.helper.clone()))
            .await
    }

    /// Waits until the draft is kept as last asked.
    pub fn finish(&self) {
        if let Some(drafts) = &self.drafts {
            drafts.finish();
        }
    }

    /// The scanners found now.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked; within, the
    /// [`service::Error`] the service's answer was.
    pub async fn scanners(&self) -> Result<Result<Vec<Scanner>, service::Error>, Panicked> {
        let service = self.service.clone();
        self.worked(Call::Scanners, move || service.scanners())
            .await
    }

    /// What the scanner `id` can do.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked; within, the
    /// [`service::Error`] the service's answer was.
    pub async fn capabilities(
        &self,
        id: String,
    ) -> Result<Result<Capabilities, service::Error>, Panicked> {
        let service = self.service.clone();
        self.worked(Call::Capabilities, move || service.capabilities(&id))
            .await
    }

    /// That a person confirmed `fingerprint` as the scanner `id`'s key.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked; within, the
    /// [`service::Error`] the service's answer was.
    pub async fn confirm_key(
        &self,
        id: String,
        fingerprint: String,
    ) -> Result<Result<(), service::Error>, Panicked> {
        let service = self.service.clone();
        self.worked(Call::ConfirmKey, move || {
            service.confirm_key(&id, &fingerprint)
        })
        .await
    }

    /// The scan `request` asks, begun.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked; within, the
    /// [`service::Error`] the service refused the scan with.
    pub async fn begin(&self, request: Request) -> Result<Begun, Panicked> {
        let service = self.service.clone();
        self.worked(Call::Begin, move || {
            let scan = service.scan(&request)?;
            let stopper = scan.stopper()?;
            Ok((scan, stopper))
        })
        .await
    }

    /// `scan`'s next page.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked, the scan with it.
    pub async fn next_page(&self, mut scan: Scan) -> Result<Stepped, Panicked> {
        self.worked(Call::NextPage, move || {
            let page = scan.next_page();
            (scan, page)
        })
        .await
    }

    /// The page of `bytes` in the media type `media`, scanned at
    /// `resolution`, taken in: decoded once by the decode helper on a
    /// worker, its picture for the screen of that decode.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked; within, the
    /// [`Undecodable`] the page was refused with.
    pub async fn taken(
        &self,
        media: String,
        bytes: Vec<u8>,
        resolution: u32,
    ) -> Result<Result<Taken, Undecodable>, Panicked> {
        let helper = self.helper.clone();
        self.worked(Call::Take, move || {
            page::Scan::taken(&helper, &media, bytes, resolution)
                .map(|(scan, pixels)| (Page::new(scan), pixels.reduced(PREVIEW_PIXELS)))
        })
        .await
    }

    /// `page`'s picture for the screen, decoded again: upright as scanned,
    /// reduced to [`PREVIEW_PIXELS`] -- for a page whose item was made
    /// anew.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the worker panicked; within, the
    /// [`Undecodable`] the decode helper refused the page with.
    pub async fn preview(&self, page: Page) -> Result<Result<Pixels, Undecodable>, Panicked> {
        let helper = self.helper.clone();
        self.worked(Call::Preview, move || {
            page.scan()
                .decoded(&helper)
                .map(|pixels| pixels.reduced(PREVIEW_PIXELS))
        })
        .await
    }

    /// `pages` saved as `kind` at `path` -- one PDF, or a file a page
    /// named by [`export::indexed`] -- on a worker thread, decoded by the
    /// decode helper: the files saved, or what failed.
    ///
    /// # Errors
    ///
    /// [`Panicked`] where the page writer panicked, the pages kept in the
    /// window; within, the [`export::Error`] saving failed with.
    pub async fn save(
        &self,
        pages: Vec<Page>,
        kind: Kind,
        path: PathBuf,
        saving: Saving,
    ) -> Result<Result<Vec<PathBuf>, export::Error>, Panicked> {
        let helper = self.helper.clone();
        self.worked(Call::Save, move || {
            let codecs = Codecs {
                decoder: &helper,
                encoder: &Pixbuf,
            };
            saved(&pages, kind, &path, &saving, codecs)
        })
        .await
    }
}

atomos_error::error! {
    /// A worker of the window that panicked: what its panic said.
    #[error("a worker of the window panicked: {said}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Panicked {
        /// What the panic said: its message, or that it said none.
        pub said: String,
    }
}

/// What a worker came to, as `gio::spawn_blocking` answers it: its
/// answer, or its panic as [`Panicked`], said to the journal here, once
/// (R12.2).
///
/// # Errors
///
/// [`Panicked`] where the worker panicked.
pub fn joined<T>(worked: Result<T, Box<dyn Any + Send + 'static>>) -> Result<T, Panicked> {
    worked.map_err(|panic| {
        let said = panic
            .downcast_ref::<&str>()
            .map(|said| (*said).to_owned())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic without a message".to_owned());
        let panicked = Panicked { said };
        atomos_journal::say(
            Priority::Error,
            &DOCUMENT_SCANNER_WORKER_ENDED,
            format_args!(
                "a worker of the window ended: {}",
                atomos_desktop_kit::journal::said(&panicked)
            ),
        );
        panicked
    })
}

/// `pixels` as a texture.
#[must_use]
pub fn texture(pixels: &Pixels) -> gtk::gdk::Texture {
    let format = memory_format(Layout {
        grey: pixels.colour == Colour::Grey,
        alpha: false,
        sixteen: false,
    });
    let stride = usize::try_from(pixels.width).unwrap_or(usize::MAX) * pixels.colour.samples();
    gtk::gdk::MemoryTexture::new(
        i32::try_from(pixels.width).unwrap_or(i32::MAX),
        i32::try_from(pixels.height).unwrap_or(i32::MAX),
        format,
        &glib::Bytes::from(&pixels.samples),
        stride,
    )
    .into()
}

/// `pages` saved as `kind` at `path` by `codecs`.
fn saved(
    pages: &[Page],
    kind: Kind,
    path: &Path,
    saving: &Saving,
    codecs: Codecs<'_>,
) -> Result<Vec<PathBuf>, export::Error> {
    let Some(format) = kind.image() else {
        replaced(path, |out| export::pdf(pages, saving, codecs, out))?;
        return Ok(vec![path.to_owned()]);
    };
    if pages.is_empty() {
        return Err(export::Error::Empty);
    }
    pages
        .iter()
        .enumerate()
        .map(|(index, page)| {
            let named = export::indexed(path, index, pages.len());
            replaced(&named, |out| {
                export::image(page, index + 1, format, saving, codecs, out)
            })?;
            Ok(named)
        })
        .collect()
}

/// The file at `path` written by `write`, whole or not at all
/// ([`Replacement`]), with the permission bits of the file it replaces --
/// as GIO's `replace` does for upstream -- or, where it replaces none,
/// those every program gives a new file of the person's: all to read and
/// write, less the umask.
fn replaced(
    path: &Path,
    write: impl FnOnce(&mut dyn io::Write) -> Result<(), export::Error>,
) -> Result<(), export::Error> {
    let attributes = fs::metadata(path)
        .ok()
        .filter(fs::Metadata::is_file)
        .map_or(Attributes::masked(0o666), |replacing| {
            Attributes::mode(replacing.mode() & 0o7777)
        });
    let replacement =
        Replacement::beside(path, attributes, Existing::Replaced).map_err(export::Error::Write)?;
    let mut out = BufWriter::new(replacement.file());
    write(&mut out)?;
    out.flush().map_err(export::Error::Write)?;
    drop(out);
    replacement.commit().map_err(export::Error::Write)
}
