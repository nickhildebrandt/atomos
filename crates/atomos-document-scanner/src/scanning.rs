// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's way to the scan service and to its pages' pixels: the
//! model's calls, each made on a worker thread, so that a browse of a
//! second and a half, a scanner's slow answer or a page's decoding never
//! holds a frame up (the rulebook, R12.1).
//!
//! A scan moves to a worker for each page and back with what it brought:
//! the window holds its [`Stopper`] meanwhile, which ends it from the main
//! thread at once. A worker that panicked panics the main thread with its
//! payload ([`joined`]): a panic is a fault of the program's, not an
//! answer.

use std::any::Any;
use std::fs;
use std::io::{self, BufWriter, Write as _};
use std::path::{Path, PathBuf};

use atomos_document_scanner_model::export::{self, Kind, Saving};
use atomos_document_scanner_model::page::Page;
use atomos_document_scanner_model::pixels::{Colour, Pixels, Undecodable};
use atomos_document_scanner_model::scanner::{Capabilities, Request, Scanner};
use atomos_scanner_interface::service::{self, Scan, Scanned, Service, Stopper};

use crate::drafting::{self, Drafted, Drafts};
use crate::jpeg::Pixbuf;
use crate::page_item::PREVIEW_PIXELS;

/// A scan begun: the scan, and what stops it.
pub type Begun = Result<(Scan, Stopper), service::Error>;

/// A scan's next step: the scan again, and the page it brought.
pub type Stepped = (Scan, Result<Option<Scanned>, service::Error>);

/// The scan service, asked on worker threads, and the draft the document
/// is kept in, where it is kept.
#[derive(Debug, Clone)]
pub struct Scanning {
    /// The service.
    service: Service,
    /// The draft, where the document is kept in one.
    drafts: Option<Drafts>,
}

impl Default for Scanning {
    /// The scan service at its socket
    /// ([`atomos_scanner_interface::service::SOCKET`]), the document
    /// kept in no draft.
    fn default() -> Self {
        Self::at(Path::new(service::SOCKET))
    }
}

impl Scanning {
    /// The service at `socket`, the document kept in no draft.
    #[must_use]
    pub fn at(socket: &Path) -> Self {
        Self {
            service: Service::at(socket),
            drafts: None,
        }
    }

    /// The same, the document kept in a draft in `directory`.
    #[must_use]
    pub fn drafting_in(self, directory: PathBuf) -> Self {
        Self {
            drafts: Some(Drafts::in_directory(directory)),
            ..self
        }
    }

    /// The draft, where the document is kept in one.
    #[must_use]
    pub fn drafts(&self) -> Option<&Drafts> {
        self.drafts.as_ref()
    }

    /// The draft's pages read back; none where there is no draft.
    pub async fn restored(&self) -> Option<Result<Vec<Drafted>, drafting::Error>> {
        self.drafts.as_ref()?.restored().await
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
    /// The [`service::Error`] the service's answer was.
    pub async fn scanners(&self) -> Result<Vec<Scanner>, service::Error> {
        let service = self.service.clone();
        joined(gio::spawn_blocking(move || service.scanners()).await)
    }

    /// What the scanner `id` can do.
    ///
    /// # Errors
    ///
    /// The [`service::Error`] the service's answer was.
    pub async fn capabilities(&self, id: String) -> Result<Capabilities, service::Error> {
        let service = self.service.clone();
        joined(gio::spawn_blocking(move || service.capabilities(&id)).await)
    }

    /// That a person confirmed `fingerprint` as the scanner `id`'s key.
    ///
    /// # Errors
    ///
    /// The [`service::Error`] the service's answer was.
    pub async fn confirm_key(&self, id: String, fingerprint: String) -> Result<(), service::Error> {
        let service = self.service.clone();
        joined(gio::spawn_blocking(move || service.confirm_key(&id, &fingerprint)).await)
    }

    /// The scan `request` asks, begun.
    ///
    /// # Errors
    ///
    /// The [`service::Error`] the service refused the scan with.
    pub async fn begin(&self, request: Request) -> Begun {
        let service = self.service.clone();
        joined(
            gio::spawn_blocking(move || {
                let scan = service.scan(&request)?;
                let stopper = scan.stopper()?;
                Ok((scan, stopper))
            })
            .await,
        )
    }
}

/// `scan`'s next page.
pub async fn next_page(mut scan: Scan) -> Stepped {
    joined(
        gio::spawn_blocking(move || {
            let page = scan.next_page();
            (scan, page)
        })
        .await,
    )
}

/// `page`'s picture for the screen: decoded, upright as scanned, reduced
/// to [`PREVIEW_PIXELS`].
///
/// # Errors
///
/// The [`Undecodable`] its decoder refused it with.
pub async fn preview(page: Page) -> Result<Pixels, Undecodable> {
    joined(
        gio::spawn_blocking(move || {
            page.scan()
                .decoded()
                .map(|pixels| pixels.reduced(PREVIEW_PIXELS))
        })
        .await,
    )
}

/// What a worker came to: its answer, or its panic raised again here.
///
/// # Panics
///
/// With the worker's own payload, where it panicked.
pub fn joined<T>(worked: Result<T, Box<dyn Any + Send + 'static>>) -> T {
    match worked {
        Ok(answer) => answer,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// `pixels` as a texture.
#[must_use]
pub fn texture(pixels: &Pixels) -> gtk::gdk::Texture {
    let format = match pixels.colour {
        Colour::Grey => gtk::gdk::MemoryFormat::G8,
        Colour::Rgb => gtk::gdk::MemoryFormat::R8g8b8,
    };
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

/// `pages` saved as `kind` at `path` -- one PDF, or a file a page named
/// by [`export::indexed`] -- on a worker thread: the files saved, or what
/// failed.
///
/// # Errors
///
/// The [`export::Error`] saving failed with.
pub async fn save(
    pages: Vec<Page>,
    kind: Kind,
    path: PathBuf,
    saving: Saving,
) -> Result<Vec<PathBuf>, export::Error> {
    joined(gio::spawn_blocking(move || saved(&pages, kind, &path, &saving)).await)
}

/// `pages` saved as `kind` at `path`.
fn saved(
    pages: &[Page],
    kind: Kind,
    path: &Path,
    saving: &Saving,
) -> Result<Vec<PathBuf>, export::Error> {
    let Some(format) = kind.image() else {
        replaced(path, |out| export::pdf(pages, saving, &Pixbuf, out))?;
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
                export::image(page, index + 1, format, saving, &Pixbuf, out)
            })?;
            Ok(named)
        })
        .collect()
}

/// The file at `path` written by `write`, whole or not at all: into a
/// file of a name nobody chose beside it, made new and never through a
/// link already there, given the permissions of the file it replaces,
/// synced, then renamed over it -- as GIO's `replace` does for upstream.
fn replaced(
    path: &Path,
    write: impl FnOnce(&mut dyn io::Write) -> Result<(), export::Error>,
) -> Result<(), export::Error> {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let beside = path.with_file_name(format!(".{name}.{:08x}.partial", glib::random_int()));
    let written = (|| {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&beside)
            .map_err(export::Error::Write)?;
        if let Ok(replacing) = fs::metadata(path) {
            file.set_permissions(replacing.permissions())
                .map_err(export::Error::Write)?;
        }
        let mut out = BufWriter::new(file);
        write(&mut out)?;
        out.flush().map_err(export::Error::Write)?;
        out.get_ref().sync_all().map_err(export::Error::Write)?;
        fs::rename(&beside, path).map_err(export::Error::Write)
    })();
    if written.is_err() {
        // What was half written is no file of the person's.
        let _ = fs::remove_file(&beside);
    }
    written
}
