// SPDX-License-Identifier: Apache-2.0

//! The project file as a whole: the ZIP archive, its fixed entries, and
//! every name the layer stack refers to resolved into the bytes it names
//! -- read under the limits, and written in the one order that makes the
//! same project the same bytes.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

use atomos_archive::zip::{Header, Kind, Method, Writer};
use atomos_archive_read::limits::Budget;
use atomos_archive_read::zip::{self, Entry};

use crate::limits::Limits;
use crate::png::{self, Colour};
use crate::stack::{self, Extension, Files, Group, Layer, Node, Stack};
use crate::{Content, Editable, Error, Loaded, Notice, Original, Project, svg};

/// What the first entry says.
const MIMETYPE: &[u8] = b"image/openraster";

/// The composite's name.
const MERGED: &str = "mergedimage.png";

/// The thumbnail's name.
const THUMBNAIL: &str = "Thumbnails/thumbnail.png";

/// The layer stack's name.
const STACK: &str = "stack.xml";

/// The largest a thumbnail's side may be.
const THUMBNAIL_SIDE: u32 = 256;

/// Whether `name`, as the stack refers to it, names a file inside the
/// archive: no empty part, no `.` or `..`, no leading slash, no backslash
/// and no control character -- nothing a reader that makes it a path
/// would take out of the archive's tree.
fn inside(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|character| character == '\\' || character.is_control())
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Whether `extension` may say an original's format: one to eight
/// lower-case letters and digits.
fn is_extension(extension: &str) -> bool {
    (1..=8).contains(&extension.len())
        && extension
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

/// `name` abridged to its first hundred characters, as a refusal names it.
fn abridged(name: &str) -> String {
    name.chars().take(100).collect()
}

/// A reading of a project's archive, as it goes.
struct Reading<'a, 'l> {
    /// The archive's bytes.
    input: &'a [u8],
    /// The bounds.
    limits: &'l Limits,
    /// Its entries by name.
    entries: BTreeMap<String, Entry>,
    /// The names referred to so far: each is read once at the most, so
    /// that what the archive expands to bounds what its reading holds.
    referenced: BTreeSet<String>,
    /// What the reading may still hold: the one figure, less the file,
    /// every entry expanded and every picture decoded so far.
    budget: Budget,
    /// What the documents read so far would still be allowed.
    documents: u64,
    /// What the drawings read so far may still hold.
    figures: svg::Budget,
    /// The names a repainted layer's extension refers to: stale, not
    /// read, and not said as unreferenced.
    stale: BTreeSet<String>,
    /// What was passed over.
    notices: Vec<Notice>,
}

impl<'a> Reading<'a, '_> {
    /// The entry `name`, which the stack refers to, taken: a name of a
    /// file inside the archive, held, a file's, compressed as OpenRaster
    /// allows, and referred to nowhere else.
    fn entry(&mut self, name: &str) -> Result<Entry, Error> {
        if !inside(name) {
            return Err(Error::Name(abridged(name)));
        }
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| Error::Missing(abridged(name)))?;
        if entry.kind != Kind::File {
            return Err(Error::Special(abridged(name)));
        }
        if !matches!(entry.method, Method::Stored | Method::Deflated) {
            return Err(Error::Method(abridged(name)));
        }
        if !self.referenced.insert(name.to_owned()) {
            return Err(Error::Shared(abridged(name)));
        }
        Ok(entry.clone())
    }

    /// The bytes of `entry`, borrowed where it is stored, its expansion
    /// charged to the budget where it is not.
    fn held(&mut self, entry: &Entry) -> Result<Cow<'a, [u8]>, Error> {
        entry
            .bytes(self.input, &mut self.budget)
            .map_err(|error| match error {
                zip::Error::Budget { name, spent } => Error::Memory {
                    name,
                    what: "its data expanded",
                    spent,
                },
                error => Error::Archive(error),
            })
    }

    /// The bytes of the file `name`.
    fn file(&mut self, name: &str) -> Result<Cow<'a, [u8]>, Error> {
        let entry = self.entry(name)?;
        self.held(&entry)
    }

    /// The bytes of the document `name`, held to a document's size and
    /// to what the documents may still be before it is expanded.
    fn document(&mut self, name: &str) -> Result<Cow<'a, [u8]>, Error> {
        let limits = self.limits;
        let entry = self.entry(name)?;
        if entry.size > limits.document_bytes as u64 {
            return Err(Error::Document {
                name: name.to_owned(),
                limit: limits.document_bytes,
            });
        }
        self.documents = self
            .documents
            .checked_sub(entry.size)
            .ok_or(Error::Documents {
                limit: limits.documents_bytes,
            })?;
        self.held(&entry)
    }

    /// The picture `name`, judged by its header before it is expanded: the
    /// header read from its first bytes, its sides held to the limit, what
    /// its place requires of it asked of `fits`, its size held to the most
    /// atomos reads a picture of that header to
    /// ([`png::Header::file_bytes`]: a bound of atomos's, which a PNG valid
    /// by its specification may pass), and what decoding it costs charged
    /// to the budget; then its bytes, its expansion charged too, and its
    /// framing checked whole.
    fn picture(
        &mut self,
        name: &str,
        fits: impl FnOnce(png::Header) -> Result<(), Error>,
    ) -> Result<(Cow<'a, [u8]>, png::Header), Error> {
        let entry = self.entry(name)?;
        let head = entry.head(&mut Cursor::new(self.input), png::HEAD)?;
        let refused = |source| Error::Png {
            name: name.to_owned(),
            source,
        };
        let header = png::head(&head).map_err(refused)?;
        sided(name, header, self.limits.side)?;
        fits(header)?;
        let most = header.file_bytes();
        if entry.size > most {
            return Err(Error::Overlong {
                name: name.to_owned(),
                size: entry.size,
                most,
            });
        }
        self.budget
            .charge(header.decoded_bytes())
            .map_err(|spent| Error::Memory {
                name: name.to_owned(),
                what: "its pixels decoded",
                spent,
            })?;
        let bytes = self.held(&entry)?;
        png::read(&bytes).map_err(refused)?;
        Ok((bytes, header))
    }

    /// The stack's `nodes`, every name resolved.
    fn nodes(&mut self, nodes: Vec<Node<Files>>) -> Result<Vec<Node<Content<'a>>>, Error> {
        nodes
            .into_iter()
            .map(|node| match node {
                Node::Layer(layer) => Ok(Node::Layer(self.layer(layer)?)),
                Node::Group(group) => Ok(Node::Group(Group {
                    properties: group.properties,
                    isolated: group.isolated,
                    nodes: self.nodes(group.nodes)?,
                })),
            })
            .collect()
    }

    /// The layer `layer`, its files resolved: its pixels, and what makes
    /// it editable where its digest says atomos rendered them.
    fn layer(&mut self, layer: Layer<Files>) -> Result<Layer<Content<'a>>, Error> {
        let (pixels, header) = self.picture(&layer.content.source, |_| Ok(()))?;
        let editable = match layer.content.extension {
            Some(extension)
                if extension.rendered == Some(atomos_cryptography::digest::content(&pixels)) =>
            {
                Some(self.editable(extension, header)?)
            }
            Some(extension) => {
                // Its files are stale: not read, and not said as
                // unreferenced too.
                self.stale.extend(
                    [extension.original, extension.mask, extension.drawing]
                        .into_iter()
                        .flatten(),
                );
                self.notices.push(Notice::Repainted {
                    name: abridged(&layer.properties.name),
                });
                None
            }
            None => None,
        };
        Ok(Layer {
            properties: layer.properties,
            x: layer.x,
            y: layer.y,
            content: Content { pixels, editable },
        })
    }

    /// What `extension` names, read: of a layer whose pixels have
    /// `header`.
    fn editable(
        &mut self,
        extension: Extension,
        header: png::Header,
    ) -> Result<Editable<'a>, Error> {
        let original = match &extension.original {
            None => None,
            Some(name) => Some(Original {
                extension: original_extension(name)?,
                bytes: self.file(name)?,
            }),
        };
        let mask = match &extension.mask {
            None => None,
            Some(name) => Some(self.picture(name, |mask| masks(name, mask, header))?.0),
        };
        let drawing = match &extension.drawing {
            None => None,
            Some(name) => {
                let bytes = self.document(name)?;
                let drawing =
                    svg::within(&bytes, self.limits, &mut self.figures).map_err(|source| {
                        Error::Drawing {
                            name: name.clone(),
                            source,
                        }
                    })?;
                drawn(name, &drawing, header)?;
                Some(drawing)
            }
        };
        Ok(Editable {
            original,
            mask,
            drawing,
            parameters: extension.parameters,
        })
    }
}

/// Whether the picture `name`, of `header`, has its sides within `side`.
fn sided(name: &str, header: png::Header, side: u32) -> Result<(), Error> {
    if header.width > side || header.height > side {
        return Err(Error::Side {
            name: name.to_owned(),
            width: header.width,
            height: header.height,
            limit: side,
        });
    }
    Ok(())
}

/// The format an original's name `name` says: the extension after its
/// last dot.
fn original_extension(name: &str) -> Result<String, Error> {
    name.rsplit_once('.')
        .map(|(_, extension)| extension)
        .filter(|extension| is_extension(extension))
        .map(str::to_owned)
        .ok_or_else(|| Error::Picture {
            name: name.to_owned(),
            why: "has no extension of one to eight lower-case letters and digits to say its format",
        })
}

/// Whether the picture `name`, of `mask`, is a mask of a layer of
/// `pixels`: 8-bit grey, the same size.
fn masks(name: &str, mask: png::Header, pixels: png::Header) -> Result<(), Error> {
    if mask.colour != Colour::Grey || mask.depth != 8 {
        return Err(Error::Picture {
            name: name.to_owned(),
            why: "is a mask, and is no 8-bit grey",
        });
    }
    if (mask.width, mask.height) != (pixels.width, pixels.height) {
        return Err(Error::Picture {
            name: name.to_owned(),
            why: "is a mask, and is not the size of its layer",
        });
    }
    Ok(())
}

/// Whether the drawing `name`, `drawing`, is one of a layer of `pixels`:
/// the same size.
fn drawn(name: &str, drawing: &svg::Drawing, pixels: png::Header) -> Result<(), Error> {
    if (drawing.width, drawing.height) != (f64::from(pixels.width), f64::from(pixels.height)) {
        return Err(Error::Size(name.to_owned()));
    }
    Ok(())
}

/// Whether the picture `name`, of `header`, is a thumbnail: 8-bit, not
/// interlaced, at most 256 pixels a side.
fn thumbnail(name: &str, header: png::Header) -> Result<(), Error> {
    if header.depth != 8
        || header.interlaced
        || header.width > THUMBNAIL_SIDE
        || header.height > THUMBNAIL_SIDE
    {
        return Err(Error::Picture {
            name: name.to_owned(),
            why: "is the thumbnail, and is not 8-bit, not interlaced and at most 256 pixels a side",
        });
    }
    Ok(())
}

/// The project `input` holds, read under `limits`, and what its reading
/// passed over. What is stored is borrowed from `input`.
///
/// # Errors
///
/// [`Error`], naming the entry and what is wrong with it.
pub fn read<'a>(input: &'a [u8], limits: &Limits) -> Result<Loaded<'a>, Error> {
    let mut budget = Budget::new(limits.memory_bytes);
    budget.charge(input.len() as u64).map_err(Error::Large)?;
    let archive = zip::read(&mut Cursor::new(input), &limits.archive())?;
    let first = archive.entries.first().ok_or(Error::Mimetype)?;
    if first.name != "mimetype"
        || first.kind != Kind::File
        || first.method != Method::Stored
        || first.encryption.is_some()
    {
        return Err(Error::Mimetype);
    }
    // Stored, it is borrowed, and charges nothing.
    if first.bytes(input, &mut budget)?.as_ref() != MIMETYPE {
        return Err(Error::Mimetype);
    }
    let mut reading = Reading {
        input,
        limits,
        entries: archive
            .entries
            .into_iter()
            .map(|entry| (entry.name.clone(), entry))
            .collect(),
        referenced: BTreeSet::from(["mimetype".to_owned()]),
        budget,
        documents: limits.documents_bytes as u64,
        figures: svg::Budget::new(limits.figures),
        stale: BTreeSet::new(),
        notices: Vec::new(),
    };
    let text = reading.document(STACK)?;
    let (stack, notices) = stack::read(&text, limits)?;
    reading.notices = notices;
    let nodes = reading.nodes(stack.nodes)?;
    let (merged, _) = reading.picture(MERGED, |_| Ok(()))?;
    let (thumbnail_bytes, _) = reading.picture(THUMBNAIL, |header| thumbnail(THUMBNAIL, header))?;
    let unreferenced = reading
        .entries
        .values()
        .filter(|entry| {
            entry.kind != Kind::Directory
                && !reading.referenced.contains(&entry.name)
                && !reading.stale.contains(&entry.name)
        })
        .count();
    if unreferenced > 0 {
        reading.notices.push(Notice::Unreferenced {
            entries: unreferenced,
        });
    }
    Ok(Loaded {
        project: Project {
            stack: Stack {
                width: stack.width,
                height: stack.height,
                resolution: stack.resolution,
                nodes,
            },
            merged,
            thumbnail: thumbnail_bytes,
        },
        notices: reading.notices,
    })
}

/// A file to be written: its name, its bytes and whether it is deflated.
struct Planned<'p> {
    /// Its name.
    name: String,
    /// Its bytes.
    bytes: Cow<'p, [u8]>,
    /// Whether it is deflated rather than stored.
    deflated: bool,
}

/// What a project's layers are written as: the stack's names, and the
/// files they name, in the order of the document.
struct Plan<'p> {
    /// The files.
    files: Vec<Planned<'p>>,
    /// How many layers so far.
    layers: usize,
}

impl<'p> Plan<'p> {
    /// `nodes`, their files planned.
    fn nodes(&mut self, nodes: &'p [Node<Content<'_>>]) -> Result<Vec<Node<Files>>, Error> {
        nodes
            .iter()
            .map(|node| match node {
                Node::Layer(layer) => Ok(Node::Layer(self.layer(layer)?)),
                Node::Group(group) => Ok(Node::Group(Group {
                    properties: group.properties.clone(),
                    isolated: group.isolated,
                    nodes: self.nodes(&group.nodes)?,
                })),
            })
            .collect()
    }

    /// The file `name` of `bytes`, planned.
    fn planned(&mut self, name: &str, bytes: &'p [u8], deflated: bool) -> String {
        self.files.push(Planned {
            name: name.to_owned(),
            bytes: Cow::Borrowed(bytes),
            deflated,
        });
        name.to_owned()
    }

    /// `layer`, its files planned as `data/<n>`.
    fn layer(&mut self, layer: &'p Layer<Content<'_>>) -> Result<Layer<Files>, Error> {
        self.layers += 1;
        let stem = format!("data/{}", self.layers);
        let pixels = &layer.content.pixels;
        let source = self.planned(&format!("{stem}.png"), pixels, false);
        let extension = match &layer.content.editable {
            None => None,
            Some(editable) => {
                let original = editable.original.as_ref().map(|original| {
                    let name = format!("{stem}.original.{}", original.extension);
                    self.planned(&name, &original.bytes, false)
                });
                let mask = editable
                    .mask
                    .as_ref()
                    .map(|bytes| self.planned(&format!("{stem}.mask.png"), bytes, false));
                let drawing = match &editable.drawing {
                    None => None,
                    Some(drawing) => {
                        let name = format!("{stem}.svg");
                        self.files.push(Planned {
                            name: name.clone(),
                            bytes: Cow::Owned(svg::write(drawing)?.into_bytes()),
                            deflated: true,
                        });
                        Some(name)
                    }
                };
                Some(Extension {
                    rendered: Some(atomos_cryptography::digest::content(pixels)),
                    original,
                    mask,
                    drawing,
                    parameters: editable.parameters.clone(),
                })
            }
        };
        Ok(Layer {
            properties: layer.properties.clone(),
            x: layer.x,
            y: layer.y,
            content: Files { source, extension },
        })
    }
}

/// `project` written as an OpenRaster file: the `mimetype` first, stored
/// with no extra field, as shared-mime-info finds it at its offset; the
/// layer stack, deflated; the composite and the thumbnail; then each
/// layer's files, in the order of the document, the pictures stored -- a
/// PNG is compressed already -- and the drawings deflated. No entry
/// carries a time: the same project is the same bytes.
///
/// The file is read back under `limits` before it is handed over: what
/// [`read`] refuses -- a picture that is no PNG or larger than the limits,
/// a mask or a thumbnail that is not what its place requires, a drawing
/// not the size of its layer, more layers or more bytes than the limits
/// allow -- is no file a person could open again, and is not written. A
/// project read from a file near a document's bound may be written larger
/// than it was read -- every default said, every character escaped -- and
/// is then refused so, by name; so may one read near
/// [`Limits::memory_bytes`], its deflated entries written stored. The tree
/// is written as deep as it nests: a tree read is at most
/// [`Limits::depth`] deep.
///
/// # Errors
///
/// [`Error::Unwritable`] for a stack or a drawing that cannot be written,
/// [`Error::Write`] where the archive fails, and [`Error::Unreadable`],
/// holding the reader's refusal, for a file its reader refuses.
pub fn write(project: &Project<'_>, limits: &Limits) -> Result<Vec<u8>, Error> {
    let mut plan = Plan {
        files: Vec::new(),
        layers: 0,
    };
    let nodes = plan.nodes(&project.stack.nodes)?;
    let text = stack::write(&Stack {
        width: project.stack.width,
        height: project.stack.height,
        resolution: project.stack.resolution,
        nodes,
    })?;
    let mut writer = Writer::new(Cursor::new(Vec::new())).map_err(Error::Write)?;
    let mut put = |name: &str, bytes: &[u8], deflated: bool| -> Result<(), Error> {
        let header = Header {
            mtime: None,
            method: if deflated {
                Method::Deflated
            } else {
                Method::Stored
            },
            level: 9,
            ..Header::file(name)
        };
        writer
            .put(&header, &mut &bytes[..], bytes.len() as u64)
            .map_err(Error::Write)?;
        Ok(())
    };
    put("mimetype", MIMETYPE, false)?;
    put(STACK, text.as_bytes(), true)?;
    put(MERGED, &project.merged, false)?;
    put(THUMBNAIL, &project.thumbnail, false)?;
    for file in &plan.files {
        put(&file.name, &file.bytes, file.deflated)?;
    }
    let bytes = writer.finish().map_err(Error::Write)?.into_inner();
    if let Err(error) = read(&bytes, limits) {
        return Err(Error::Unreadable(Box::new(error)));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::{inside, is_extension};

    #[test]
    fn a_name_inside_the_archive_is_told_from_one_that_leads_out() {
        for name in [
            "data/1.png",
            "a",
            "data/b c/d.svg",
            "Thumbnails/thumbnail.png",
        ] {
            assert!(inside(name), "{name}");
        }
        for name in [
            "",
            "/data/1.png",
            "../a",
            "data/../a",
            "a/./b",
            "a//b",
            "a/",
            "a\\b",
            "a\u{0}b",
            "a\nb",
            "a\u{7f}b",
        ] {
            assert!(!inside(name), "{name:?}");
        }
    }

    #[test]
    fn an_original_s_extension_is_a_short_lower_case_word() {
        for extension in ["jpg", "png", "jxl", "heic", "12345678"] {
            assert!(is_extension(extension), "{extension}");
        }
        for extension in ["", "JPG", "j.g", "123456789", "j-g"] {
            assert!(!is_extension(extension), "{extension}");
        }
    }
}
