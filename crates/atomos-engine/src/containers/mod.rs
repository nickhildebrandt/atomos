// SPDX-License-Identifier: Apache-2.0

//! The container images of atomos's own services a build packs (Q-377;
//! Q-401 as D-20261225-0911 amends it; [decision 0371] points 1 and 8;
//! roadmap M15.27).
//!
//! A module declares an image of a program of atomos's own
//! ([`atomos_modulekit::module::Packs`]), and the build packs it from the
//! program it was handed -- the same bytes a release carries beside the
//! command line -- on the release's one base layer: two layers, the base
//! and the service's own, which lays the program where the table of
//! programs puts it and the directories above it the base lacks, and
//! nothing the base holds. No Containerfile is read and no image is built
//! from another: atomos-oci writes the layers, the configuration and the
//! manifest itself ([`atomos_oci::image`]).
//!
//! Every image a machine's modules pack goes into one image layout, the
//! base once among them ([decision 0371] point 1: "atomos's own services
//! with their shared base once"), kept in the step store under a key of
//! what it is packed from -- the base's digest, each image's name, program,
//! arguments and user, each program by its SHA-256 -- and of the code that
//! packs it (its epoch, `CONTAINERS`): an unchanged input packs nothing,
//! and two machines that pack the same images share the one action of a run
//! ([`crate::actions::Said::beside`]). The images need nothing of the
//! system's steps, so they are packed beside them, from the run's start.
//!
//! What a layout kept is read back before it is served, every blob held to
//! its digest ([`atomos_oci::image::Archive::read`]): one that does not read
//! as the images asked is packed again.
//!
//! The base itself is servicebase's (roadmap M15.132): until a build makes
//! it, a build whose modules pack an image is refused, naming that row.
//!
//! [decision 0371]: ../../../../docs/decisions/0371-the-image-store.md

use std::collections::BTreeSet;

use atomos_cryptography::digest::{Framed, content};
use atomos_modulekit::facility::Made;
use atomos_modulekit::module::Packs;
use atomos_oci::image::{Archive, Configuration, Image, Layer, Layout};
use atomos_oci::layer::{Allowance, Entry, Kind, Present, read_tar_headers};

use crate::deliver;
use crate::store::Cache;

atomos_error::error! {
    /// Why a build's container images could not be packed.
    #[derive(Debug)]
    pub enum Error {
        /// An image is asked for, and no base layer is there to pack it on.
        #[error(
            "the module's container image {image:?} is packed on the release's base layer, which \
             no build makes yet (roadmap M15.132)"
        )]
        Unbased {
            /// The image.
            image: &'static str,
        },

        /// The program an image packs was not handed to the build.
        #[error(
            "the container image {image:?} packs the program {program}, which the build was not \
             handed"
        )]
        Unhanded {
            /// The image.
            image: &'static str,
            /// The program.
            program: &'static str,
        },

        /// An image is named as no file of a build and no image of a layout
        /// may be.
        #[error(
            "the container image {image:?} is named otherwise than a module's container image is: \
             lowercase letters and digits in words joined by single hyphens"
        )]
        Misnamed {
            /// The image.
            image: &'static str,
        },

        /// The base layer does not read as a layer.
        #[error("reading the base layer the container images are packed on")]
        Base(#[source] atomos_oci::layer::Error),

        /// A layer or the layout could not be written.
        #[error("packing the container images")]
        Written(#[source] atomos_oci::image::Error),
    }
}

/// What a build is asked to pack: the images its modules pack for its
/// configuration, the programs it was handed, the base, and the key the
/// layout is kept under.
#[derive(Debug)]
pub struct Asked<'a> {
    /// The images, in the modules' order.
    images: Vec<Packs>,
    /// Each image's program, as the build was handed it, in the images'
    /// order.
    programs: Vec<&'a [u8]>,
    /// The base every image is packed on.
    base: &'a Layer,
    /// The key the layout is kept under.
    kept_under: [u8; 32],
}

/// The images a build packed: the layout's archive, the key it is kept
/// under, whether it was packed now or kept by an earlier build, and the
/// images as their modules declared them, in the layout's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    /// The layout, as one tar archive.
    pub archive: Archive,
    /// The key it is kept under in the step store.
    pub kept_under: [u8; 32],
    /// Whether it was packed by this build, or kept by an earlier one.
    pub made: Made,
    /// The images, as their modules declared them.
    pub images: Vec<Packs>,
    /// The base they are packed on, by its digest.
    pub base: atomos_oci::digest::Digest,
    /// Each image's program by the SHA-256 of the bytes packed, in hex, in
    /// the layout's order.
    pub programs: Vec<String>,
}

/// Whether `name` is as a module's container image is named: lowercase
/// letters and digits in words joined by single hyphens -- one name of a
/// layout's index, and one file's beside the image's.
fn well_named(name: &str) -> bool {
    name.split('-').all(|word| {
        !word.is_empty()
            && (word.bytes()).all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

/// What a build of `images` packs: nothing where none is asked; the images
/// on `base`, each of the program `programs` names.
///
/// # Errors
///
/// [`Error::Misnamed`] for an image not named as a module's is,
/// [`Error::Unbased`] where an image is asked and no base is given,
/// [`Error::Unhanded`] for a program the build was not handed.
pub fn asked<'a>(
    images: Vec<Packs>,
    programs: &'a deliver::Programs,
    base: Option<&'a Layer>,
) -> Result<Option<Asked<'a>>, Error> {
    let Some(first) = images.first() else {
        return Ok(None);
    };
    if let Some(image) = images.iter().find(|image| !well_named(image.name)) {
        return Err(Error::Misnamed { image: image.name });
    }
    let base = base.ok_or(Error::Unbased { image: first.name })?;
    let mut key = Framed::new("atomos container images");
    key.field(&crate::epoch::CONTAINERS)
        .field(base.digest().to_string().as_bytes());
    let mut handed_programs = Vec::with_capacity(images.len());
    for image in &images {
        let program = handed(image, programs)?;
        handed_programs.push(program);
        key.field(image.name.as_bytes())
            .field(image.program.name.as_bytes())
            .field(image.program.path.as_bytes())
            .field(&image.program.mode().to_le_bytes())
            .field(&content(program))
            .field(&(image.arguments.len() as u64).to_le_bytes());
        for argument in image.arguments {
            key.field(argument.as_bytes());
        }
        key.field(&image.user.get().to_le_bytes())
            .field(&image.group.to_le_bytes());
    }
    Ok(Some(Asked {
        images,
        programs: handed_programs,
        base,
        kept_under: key.finish(),
    }))
}

/// The bytes of the program `image` packs, as the build was handed them.
fn handed<'p>(image: &Packs, programs: &'p deliver::Programs) -> Result<&'p [u8], Error> {
    programs
        .get(image.program.name)
        .map(Vec::as_slice)
        .ok_or(Error::Unhanded {
            image: image.name,
            program: image.program.name,
        })
}

impl Asked<'_> {
    /// The key the layout is kept under: its key among a run's actions as
    /// well, where the cache serves it.
    #[must_use]
    pub fn key(&self) -> [u8; 32] {
        self.kept_under
    }

    /// The images packed: the layout `cache` kept under the key, where it
    /// reads back as the images asked, or packed now and kept there for the
    /// next build -- a layout that cannot be kept is packed again next time.
    ///
    /// # Errors
    ///
    /// [`Error::Base`] for a base that does not read, [`Error::Unhanded`]
    /// and [`Error::Written`] where an image cannot be packed.
    pub fn packed(&self, cache: &Cache) -> Result<Packed, Error> {
        let names: Vec<&str> = self.images.iter().map(|image| image.name).collect();
        let kept = (cache.containers(&self.kept_under))
            .and_then(|bytes| Archive::read(bytes).ok())
            .filter(|archive| {
                archive
                    .images
                    .iter()
                    .map(|image| image.name.as_str())
                    .eq(names.iter().copied())
            });
        let (archive, made) = if let Some(archive) = kept {
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::CONTAINER_IMAGES_KEPT,
                "container images {names:?}: from the cache"
            );
            (archive, Made::Kept)
        } else {
            let archive = self.layout()?;
            let kept = cache
                .keep_containers(&self.kept_under, &archive.bytes)
                .is_ok();
            let (size, kept) = (archive.bytes.len(), if kept { "kept" } else { "not kept" });
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::CONTAINER_IMAGES_PACKED,
                "container images {names:?}: packed, {size} bytes, {kept}"
            );
            (archive, Made::Built)
        };
        let programs = (self.programs.iter())
            .map(|program| atomos_hexadecimal::encode(content(program)))
            .collect();
        Ok(Packed {
            archive,
            kept_under: self.kept_under,
            made,
            images: self.images.clone(),
            base: self.base.digest().clone(),
            programs,
        })
    }

    /// The layout of every image asked, packed now: each its own layer on
    /// the base, whose paths are read by its tar's headers alone -- its
    /// files' contents never held a second time.
    fn layout(&self) -> Result<Archive, Error> {
        let headers = read_tar_headers(self.base.bytes(), &mut Allowance::whole());
        let base = headers.map_err(Error::Base)?;
        let held: BTreeSet<&str> = (base.iter())
            .filter_map(|entry| match entry {
                Entry::Present(present) => Some(present.path.as_str()),
                Entry::Removed { .. } | Entry::Emptied { .. } => None,
            })
            .collect();
        let own: Result<Vec<Layer>, _> = (self.images.iter().zip(&self.programs))
            .map(|(image, program)| Layer::of(&own_entries(image, program, &held)))
            .collect();
        let own = own.map_err(Error::Written)?;
        let images = (self.images.iter().zip(&own))
            .map(|(image, own)| {
                let configuration = Configuration {
                    entry_point: std::iter::once(image.program.path)
                        .chain(image.arguments.iter().copied())
                        .map(str::to_owned)
                        .collect(),
                    user: image.user,
                    group: image.group,
                };
                let layers = vec![self.base, own];
                (
                    image.name.to_owned(),
                    Image {
                        layers,
                        configuration,
                    },
                )
            })
            .collect();
        Layout::new(images).archive().map_err(Error::Written)
    }
}

/// The entries of `image`'s own layer: each directory above its program
/// that the base does not hold -- every path of which `held` names --
/// root's, as a root filesystem's are, then the `program` where the table
/// puts it, root's, of the mode the table allows.
fn own_entries(image: &Packs, program: &[u8], held: &BTreeSet<&str>) -> Vec<Present> {
    let path = image.program.path.trim_start_matches('/');
    let present = |path: &str, kind: Kind, mode: u32| Present {
        path: path.to_owned(),
        kind,
        mode,
        uid: 0,
        gid: 0,
        xattrs: std::collections::BTreeMap::new(),
    };
    let mut entries: Vec<Present> = (path.match_indices('/'))
        .map(|(slash, _)| &path[..slash])
        .filter(|directory| !held.contains(directory))
        .map(|directory| present(directory, Kind::Directory, 0o755))
        .collect();
    entries.push(present(
        path,
        Kind::File(program.to_vec()),
        image.program.mode(),
    ));
    entries
}

#[cfg(test)]
mod tests;
