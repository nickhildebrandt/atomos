// SPDX-License-Identifier: Apache-2.0

//! The build facility's engine half ([decision 0056]): what a module that
//! builds from source is given, worked out from what the build already has --
//! the indexes it verified, the step store, and the way to its signer.
//!
//! [`crate::run`] hands a step these through
//! [`atomos_modulekit::facility::Facility`]; what each does is here, apart
//! from the run loop, so that each is tested on its own.
//!
//! - **An environment's packages** are named before it is made, from the
//!   verified indexes at the lock list's state of the archive: a root laid
//!   as every image's is -- Debian's essential and required packages, and
//!   what they need -- with the recipe's packages and what they need
//!   installed into it, every one by the resolver ([`crate::resolve`]). No
//!   OCI image is any part of it (Q-400). That list, and not the archive's
//!   whole state, is what a result is keyed by: an update to a package the
//!   environment does not hold rebuilds nothing. And it is held to: an
//!   environment that came out holding a package the list did not name is
//!   refused, since its result would be kept under a key that leaves out
//!   what made it.
//! - **A pinned source** is fetched once and kept in the source store by
//!   its SHA-256 ([`atomos_cache::places::SOURCES`]) -- for good, every build and
//!   project sharing it, no collection taking it -- after its project's
//!   word was checked by the one verifier of a release ([`crate::release`]),
//!   on atomos's own OpenPGP reader ([`crate::openpgp`]): its detached
//!   signature, its clear-signed list of checksums or its signed tag, by the
//!   key the base line carries pinned by its SHA-256, made at the moment its
//!   recipe or finished release says it was released; or, where its project
//!   signs nothing, atomos's own pin alone. The source itself comes the way
//!   every file of a known hash comes (`fetched`): through the fetch
//!   scheduler, streamed, in ranges where it is large, resumed where it
//!   was cut short, and held to its hash on the way. A commit pinned by the
//!   content it holds -- a forge's archive, made anew on each fetch -- is
//!   kept by that content instead, and held to it on every read.
//! - **A result** is kept in the step store under the key its module worked
//!   out, as a layer of every path it holds ([`crate::layer`]).
//! - **A signature** is the module key's, asked of the build's signer
//!   ([`crate::signing::Signing::module`]), which holds the key the build
//!   never holds (roadmap M15.155): the module leaves whole, in a file
//!   sealed against every change, which the signer checks and hashes
//!   itself, and its signature comes back, outside every sandbox.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::time::SystemTime;

use atomos_modulekit::facility::{Made, Package};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Refusal;
use atomos_oci::digest::Digest;
use atomos_oci::fetch::Wanted;
use atomos_recipe::source::{Authentication, Pin, Source};
use atomos_recipe::value::{Moment, Sha256};

use crate::index::Catalogue;
use crate::run::Download;
use crate::signing::Signing;
use crate::store::{Cache, Downloaded, Retention, Undownloaded, Unserved};

/// The largest list of checksums read: a few lines.
const LARGEST_EVIDENCE: u64 = 64 << 10;

/// What a build gives a recipe besides the indexes it verified.
pub struct Recipes<'a> {
    /// Every recipe and every environment one builds in asked of these so
    /// far, in the order it was asked: noted by [`Recipes::noted`], read by
    /// [`Recipes::asked`] -- a step's own,
    /// given it by [`Recipes::noting_in`], so that what a step asked for is
    /// its record's ([`crate::manifest::Step::recipes`]).
    pub asked: std::sync::Mutex<Vec<Asked>>,
    /// The store results and sources are kept in.
    pub cache: &'a Cache,
    /// The way to the build's signer, which holds the module key (Q-405,
    /// roadmap M15.155).
    pub signing: &'a Signing,
    /// What signs this build's modules, as a result's name in the store
    /// takes it -- the module certificate's SHA-256 --, where the build's
    /// plan has a step that signs them; none where it has none, and its
    /// signer is not asked.
    pub signed_by: Option<[u8; 32]>,
    /// Fetching a small file no hash names, of at most so many bytes: a
    /// source's list of checksums.
    pub download: &'a Download<'a>,
    /// What has a file of a known hash in its place: a source.
    pub files: &'a dyn crate::pool::Fetcher,
    /// The files a recipe kept by their hash ([`Recipes::keep_file`]), held
    /// for this build alone -- every step's own ([`Recipes::noting_in`])
    /// sharing them -- where its cache keeps no blob store
    /// ([`Cache::keeps_blobs`]): a test's build of no cache, which takes
    /// them again in the same run.
    pub held: std::sync::Arc<std::sync::Mutex<BTreeMap<[u8; 32], Vec<u8>>>>,
}

impl std::fmt::Debug for Recipes<'_> {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Recipes")
            .field("signing", self.signing)
            .finish_non_exhaustive()
    }
}

impl<'a> Recipes<'a> {
    /// What a build gives its recipes: `cache`, `signing` and what signs
    /// its modules, `download` and `files`, as the fields name them.
    #[must_use]
    pub fn new(
        cache: &'a Cache,
        (signing, signed_by): (&'a Signing, Option<[u8; 32]>),
        (download, files): (&'a Download<'a>, &'a dyn crate::pool::Fetcher),
    ) -> Self {
        Self {
            asked: std::sync::Mutex::default(),
            cache,
            signing,
            signed_by,
            download,
            files,
            held: std::sync::Arc::default(),
        }
    }

    /// The same, keeping in `cache` and noting through it: a step's own,
    /// whose stores note into the step's scope ([`Cache::noting_through`]),
    /// with a list of what it is asked for of its own, which nothing asked
    /// of these joins.
    #[must_use]
    pub fn noting_in<'b>(&self, cache: &'b Cache) -> Recipes<'b>
    where
        'a: 'b,
    {
        Recipes {
            asked: std::sync::Mutex::default(),
            cache,
            signing: self.signing,
            signed_by: self.signed_by,
            download: self.download,
            files: self.files,
            held: std::sync::Arc::clone(&self.held),
        }
    }

    /// The result of the recipe under `key` ([`recipe`]), noted among
    /// those asked for ([`Recipes::asked`]).
    ///
    /// # Errors
    ///
    /// As [`recipe`].
    pub fn made(
        &self,
        (what, key): (&str, &[u8; 32]),
        build: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, Made), atomos_modulekit::module::Error> {
        let (result, found, ()) = recipe(self.cache, (what, key), build, |_| Ok(()))?;
        self.noted(Asked {
            what: what.to_owned(),
            digest: *key,
            found,
        });
        Ok((result, found.made()))
    }

    /// `asked` noted as asked of these, after every one before it: a
    /// recipe's result, or the environment one builds in, both kept in the
    /// one store.
    pub fn noted(&self, asked: Asked) {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(asked);
    }

    /// Every recipe asked of these so far, in the order it was asked: what
    /// each makes, its key, and whether it was served or built, and why.
    #[must_use]
    pub fn asked(&self) -> Vec<Asked> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// [`atomos_modulekit::facility::Facility::source`], as of now: the
    /// release tagged `tag` and `released` at that moment, by the key and
    /// the tag object the base line carries ([`carried`]).
    ///
    /// # Errors
    ///
    /// As [`source`], and a [`Refusal`] for a key or a tag object the line
    /// does not carry.
    pub fn source(
        &self,
        release: &Source,
        (tag, released): (&str, &Moment),
    ) -> Result<Vec<u8>, Refusal> {
        source(
            self.cache,
            (self.download, self.files),
            carried().release(release, (tag, released))?,
            SystemTime::now(),
        )
    }

    /// [`atomos_modulekit::facility::Facility::keep_file`]: `bytes` kept
    /// under `sha256` in the blob store, the downloads' ([`Cache::keep_blob`]),
    /// where every read holds them to that hash again -- or held for this
    /// build alone where it keeps no blob store ([`Recipes::held`]).
    ///
    /// # Errors
    ///
    /// A [`Refusal`] where the recipes are served only
    /// ([`Cache::recipes_served_only`]): an acceptance test's, whose store
    /// the recipes job alone keeps, so that a file a recipe's result names
    /// and the store lost fails the test at once and is never unpacked
    /// there; or where the store cannot keep it -- a full disk, a place of
    /// another account's: unlike every other write to the store this one
    /// fails the recipe, whose result, kept, would name a file the store
    /// never held, for every build after it.
    pub fn keep_file(&self, sha256: &[u8; 32], bytes: &[u8]) -> Result<(), Refusal> {
        let named = atomos_hexadecimal::encode(sha256);
        if self.cache.recipes_served_only() {
            return Err(Refusal(format!(
                "{named}: the store of this build's recipes is served only and kept by the \
                 recipes job alone, which left no such file: a recipe's file is never kept by a \
                 test"
            )));
        }
        if !self.cache.keeps_blobs() {
            self.held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(*sha256, bytes.to_vec());
            return Ok(());
        }
        self.cache
            .keep_blob(&Digest::from(*sha256), bytes)
            .map_err(|error| Refusal(format!("{named}: not kept: {}", atomos_error::said(&error))))
    }

    /// [`atomos_modulekit::facility::Facility::file`]: the file kept under
    /// `sha256`, of `size` bytes, held to its hash -- from the blob store, or
    /// from what this build holds where it keeps none.
    #[must_use]
    pub fn file(&self, sha256: &[u8; 32], size: u64) -> Option<Vec<u8>> {
        if !self.cache.keeps_blobs() {
            return self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(sha256)
                .filter(|bytes| bytes.len() as u64 == size)
                .cloned();
        }
        self.cache.blob(&Digest::from(*sha256), Some(size))
    }

    /// [`atomos_modulekit::facility::Facility::sign_module`]: the module
    /// handed whole to be signed by the module key, and the signature laid
    /// after it as the kernel reads one.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the request where the signer refused it, was
    /// gone, or answered a signature that is not its key's.
    pub fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.signing
            .module(module)
            .map_err(|error| Refusal(atomos_error::said(&error)))
    }

    /// What signs this build's modules, as a result's name in the store
    /// takes it: the module certificate's SHA-256, where the plan signs
    /// any.
    #[must_use]
    pub fn signed_by(&self) -> Option<[u8; 32]> {
        self.signed_by
    }
}

/// Every package of an environment: a root of the facility's variant
/// ([`atomos_modulekit::facility::VARIANT`]) with `names` installed into it,
/// as a Debian environment's are chosen ([`crate::environment::packages`]).
/// In the order of their names.
///
/// # Errors
///
/// A [`Refusal`] naming a package in `names` no index names, or a
/// relationship nothing the indexes name satisfies.
pub fn packages(
    catalogue: &Catalogue,
    universe: &crate::resolve::Universe<'_>,
    names: &[String],
) -> Result<Vec<Package>, Refusal> {
    let variant = atomos_modulekit::facility::VARIANT;
    crate::environment::packages(catalogue, universe, variant, names).map_err(|error| match error {
        crate::resolve::Error::Unknown(name) => Refusal(format!(
            "the recipe asks for {name}, which no index this build verified names"
        )),
        other => Refusal(other.to_string()),
    })
}

/// A release as [`source`] is asked for it: its source, its tag, and what
/// the base line carries to hold it to.
#[derive(Debug, Clone, Copy)]
pub struct Release<'a> {
    /// The source, pinned.
    pub source: &'a Source,
    /// The release's tag, which a signed tag must name.
    pub tag: &'a str,
    /// The moment its recipe or finished release says it was released,
    /// which its project's signature must say
    /// ([`atomos_recipe::Recipe::released`]).
    pub released: &'a Moment,
    /// The signer's public key file, as carried, where its project signs.
    pub signer: Option<&'a [u8]>,
    /// The tag object, as carried, where its project signs a tag.
    pub object: Option<&'a [u8]>,
}

/// `release`, held to its SHA-256 and to its project's word, as of `now`:
/// from the source store, where an earlier build kept it once it held -- a
/// fresh build's too, held to the pin on every read (Q-307) -- or fetched:
/// its evidence first by `download` -- a signed list of checksums is
/// checked before the release, so that a list that does not hold costs no
/// download of it -- then the release by `files` (`fetched`), held by the
/// one verifier, [`crate::release::verify`]. A commit pinned by the content
/// it holds -- a forge's archive of it, made anew on each fetch -- is had by
/// that content instead ([`committed`]), as a branch's commit of the line
/// is ([`releases`]).
///
/// # Errors
///
/// A [`Refusal`]: what could not be fetched, a key that is not the pinned
/// one, a signature that does not hold, a list that does not name the hash,
/// or a file or a content that is not the one pinned.
pub fn source(
    cache: &Cache,
    (download, files): (&Download<'_>, &dyn crate::pool::Fetcher),
    release: Release<'_>,
    now: SystemTime,
) -> Result<Vec<u8>, Refusal> {
    let pinned = release.source;
    if let Pin::Content(content) = &pinned.pin {
        return committed((cache, download), release, content, now);
    }
    let (pinned_sha256, size) = file_pin(pinned)?;
    let (url, sha256) = (pinned.url.to_string(), pinned_sha256.to_string());
    let digest = Digest::from(*pinned_sha256.bytes());
    let named = (url.as_str(), sha256.as_str(), size);
    let had = cache.download(Retention::Retained, &digest, Some(size), || {
        let evidence = match &pinned.authentication {
            Authentication::Signature { url: at, .. }
            | Authentication::Checksums { url: at, .. } => Some(
                download(&at.to_string(), LARGEST_EVIDENCE)
                    .map_err(|error| Refusal(atomos_error::said(&error)))?,
            ),
            Authentication::Tag(_) => release.object.map(<[u8]>::to_vec),
            // A commit's is pinned by its content, which `committed` took.
            Authentication::Commit(_) | Authentication::Unsigned { .. } => None,
        };
        if let (Authentication::Checksums { .. }, Some(list)) = (&pinned.authentication, &evidence)
        {
            signed_for(pinned, release.signer.unwrap_or_default(), list, now)?;
        }
        let bytes = arrived((cache, Retention::Retained), files, named, &digest)?;
        crate::release::verify(
            pinned,
            (release.tag, Some(release.released)),
            &bytes,
            crate::release::Evidence {
                evidence: evidence.as_deref(),
                certificate: release.signer,
            },
            now,
        )
        .map_err(|error| Refusal(atomos_error::said(&error)))?;
        Ok(bytes)
    });
    held_to_pin(named, had)
}

/// `release`, a commit pinned by `content`, the content its archive holds
/// -- a forge's archive, made anew on each fetch, so that no digest of its
/// bytes names it: from the source store, where an earlier build kept it by
/// that content ([`Cache::tree_archive`]), held to it on every read, or
/// fetched by `download` and held by the one verifier,
/// [`crate::release::verify`], before the store keeps it.
///
/// # Errors
///
/// A [`Refusal`]: an archive that could not be fetched, or one whose
/// content does not read or is not the one pinned.
fn committed(
    (cache, download): (&Cache, &Download<'_>),
    release: Release<'_>,
    content: &atomos_recipe::source::Content,
    now: SystemTime,
) -> Result<Vec<u8>, Refusal> {
    let url = release.source.url.to_string();
    let verified = |bytes: &[u8]| {
        crate::release::verify(
            release.source,
            (release.tag, Some(release.released)),
            bytes,
            crate::release::Evidence {
                evidence: release.object,
                certificate: release.signer,
            },
            now,
        )
        .map(drop)
        .map_err(|error| Refusal(atomos_error::said(&error)))
    };
    let pinned = content.sha256.bytes();
    if let Some(bytes) = cache.tree_archive(pinned, |kept| verified(kept).is_ok()) {
        return Ok(bytes);
    }
    let bytes = download(&url, LARGEST_TREE_ARCHIVE)
        .map_err(|error| Refusal(atomos_error::said(&error)))?;
    verified(&bytes)?;
    unkept(&url, cache.keep_tree_archive(pinned, &bytes));
    Ok(bytes)
}

/// What the line carries beside its recipes that verifies a release: each
/// key's file, each signed tag's object and each file of differences to a
/// second holder, by the name a recipe gives it.
#[derive(Debug, Clone, Copy)]
pub struct Carried {
    /// A key's file by its name, `openssl.asc`.
    pub keys: fn(&str) -> Option<&'static [u8]>,
    /// A tag object's file by its name.
    pub tags: fn(&str) -> Option<&'static [u8]>,
    /// A file of differences to a release's second holder by its name,
    /// `giac.tsv` ([`crate::holder`]).
    pub holders: fn(&str) -> Option<&'static str>,
}

/// A recipe's releases as its build unpacks them, and what each release's
/// file and each crate was held to of its tag's tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    /// Each file by its name: its own release first, then each crate its
    /// cargo build compiles.
    pub files: Vec<(String, Vec<u8>)>,
    /// The record of each release's file and each crate held to its tag's
    /// tree, by the file's name, in the same order
    /// ([`crate::tagged::Record`]): the account of every file that is not
    /// the tag's, or why the recipe names no tree. None for a source that
    /// is its tag's own archive.
    pub tagged: Vec<(String, crate::tagged::Record)>,
}

impl Carried {
    /// The key `file` the release at `url` names, or a [`Refusal`] that the
    /// line carries none.
    fn key(&self, url: &str, file: &str) -> Result<&'static [u8], Refusal> {
        (self.keys)(file).ok_or_else(|| Refusal(format!("{url}: the line carries no key {file}")))
    }

    /// The tag object `file` the release at `url` names, or a [`Refusal`]
    /// that the line carries none.
    fn tag(&self, url: &str, file: &str) -> Result<&'static [u8], Refusal> {
        (self.tags)(file).ok_or_else(|| Refusal(format!("{url}: the line carries no tag {file}")))
    }

    /// `pinned`, the release tagged `tag` and `released` at that moment, as
    /// [`source`] is asked for it: with the key and the tag object the line
    /// carries for it -- what every facility's
    /// [`atomos_modulekit::facility::Facility::source`] takes a release by,
    /// an image's build's ([`Recipes::source`]) and one outside any image's
    /// (`crate::standalone`).
    ///
    /// # Errors
    ///
    /// A [`Refusal`] for a key or a tag object the line does not carry.
    pub(crate) fn release<'a>(
        &self,
        pinned: &'a Source,
        (tag, released): (&'a str, &'a Moment),
    ) -> Result<Release<'a>, Refusal> {
        let url = pinned.url.to_string();
        let signer = match pinned.authentication.key() {
            Some(key) => Some(self.key(&url, key.file.as_str())?),
            None => None,
        };
        let object = match &pinned.authentication {
            Authentication::Tag(tagged) => Some(self.tag(&url, tagged.file.as_str())?),
            _ => None,
        };
        Ok(Release {
            source: pinned,
            tag,
            released,
            signer,
            object,
        })
    }
}

/// What the base line carries ([`atomos_base_line::key`],
/// [`atomos_base_line::tag`], [`atomos_base_line::holder`]): the one place a build takes the line's keys
/// and tag objects from; a test hands [`releases`] its own.
#[must_use]
pub fn carried() -> Carried {
    Carried {
        keys: atomos_base_line::key,
        tags: atomos_base_line::tag,
        holders: atomos_base_line::holder,
    }
}

/// The files `recipe`'s build unpacks, each by its file's name: its own
/// release first, then each crate its cargo build compiles. A release comes as [`source`]'s does -- from the source
/// store where it is kept and holds, or fetched by `files` and held to its
/// pin and to its project's word by the one verifier ([`crate::release`])
/// before the store keeps it; a branch's commit, pinned by its content and
/// not by an archive its host makes anew each time, is kept in the source
/// store by that content ([`Cache::tree_archive`]), held to it on every
/// read, or fetched by `download` and verified. Each release's file is then
/// held to its tag's tree, before anything of it is built
/// ([`crate::tagged`]; `tagged`), and one whose recipe names no tree is
/// refused ([`atomos_recipe::named_where_a_file`]). A release compressed by
/// bzip2 -- jemalloc's, libgcrypt's, libva's, PCRE2's -- is read only where
/// the engine is built with the feature `bzip2`, as its own tests are: no
/// program builds the line yet, and the one that will (roadmap M24.4) turns
/// it on, or the four are refused. A crate is held to the SHA-256 the
/// release's `Cargo.lock` records for it -- from the source store where it
/// is kept by it, or fetched by `download` -- and then, as a release's file
/// is, to its repository's tree at its release tag's commit with cargo's
/// rules for the files `cargo package` writes
/// ([`crate::tagged::Packaging::Crate`]), before it is handed to the build:
/// the upload is what its publisher made, and a lock records only that.
/// `carried` has the keys and tag objects the line carries.
///
/// # Errors
///
/// A [`Refusal`] naming the file that could not be had or does not hold.
pub fn releases(
    cache: &Cache,
    (download, files): (&Download<'_>, &dyn crate::pool::Fetcher),
    recipe: &atomos_recipe::Recipe,
    carried: Carried,
    now: SystemTime,
) -> Result<Released, Refusal> {
    let fetching = (download, files);
    let mut released = Released {
        files: Vec::new(),
        tagged: Vec::new(),
    };
    let source = &recipe.source;
    // A release's file without its tag's tree is refused here too, for a
    // recipe made otherwise than read: none passes unheld.
    atomos_recipe::named_where_a_file(source, recipe.tag_tree.as_ref()).map_err(
        |contradiction| {
            Refusal(format!(
                "{}: {}",
                source.url,
                atomos_error::said(&contradiction)
            ))
        },
    )?;
    // The recipe's release is signed at the moment it says.
    let (name, bytes) = release(
        (cache, fetching),
        source,
        (recipe.tag.as_str(), Some(&recipe.released)),
        carried,
        now,
    )?;
    if let Some(tree) = recipe.tag_tree.as_ref() {
        let record = tagged(
            (cache, download),
            (carried, now),
            (&source.url.to_string(), &name, &bytes),
            tree,
        )?;
        released.tagged.push((name.clone(), record));
    }
    released.files.push((name, bytes));
    if let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build {
        for each in cargo.crates() {
            let url = each.url();
            let digest = Digest::from(*each.sha256.bytes());
            let crated = cache.download(Retention::Retained, &digest, None, || {
                download(&url, LARGEST_CRATE).map_err(|error| Refusal(atomos_error::said(&error)))
            });
            let bytes = match crated {
                Ok(Downloaded { bytes, .. }) => bytes,
                Err(Undownloaded::Unfetched(refusal)) => return Err(refusal),
                Err(Undownloaded::Mismatched { sha256, .. }) => {
                    return Err(Refusal(format!(
                        "{url} has the SHA-256 {sha256}, and its release's Cargo.lock records {}",
                        each.sha256
                    )));
                }
            };
            let name =
                atomos_ecosystem::cargo::file_name(each.name.as_str(), each.version.as_str());
            let held = exported(
                (cache, download),
                (&url, &bytes),
                &each.tag_tree,
                crate::tagged::Packaging::Crate,
            )?;
            released
                .tagged
                .push((name.clone(), crate::tagged::Record::Held(held)));
            released.files.push((name, bytes));
        }
    }
    Ok(released)
}

/// The official release `toolchain`'s compiler is fetched as -- the
/// official LLVM's archive ([`atomos_recipe::toolchain::Compiler`]) -- its
/// file's name and bytes, had as a recipe's own release is ([`releases`]):
/// from the source store where it is kept and holds, or fetched by `files`
/// and held to its pin and to its project's word by the one verifier
/// ([`crate::release`]) before the store keeps it. No recipe tags it and no
/// recipe says the moment it was signed at: its own version stands for the
/// tag, and no moment is said.
///
/// # Errors
///
/// A [`Refusal`] naming the file that could not be had or does not hold.
pub fn compiler(
    cache: &Cache,
    fetching: (&Download<'_>, &dyn crate::pool::Fetcher),
    toolchain: &atomos_recipe::toolchain::Toolchain,
    carried: Carried,
    now: SystemTime,
) -> Result<(String, Vec<u8>), Refusal> {
    let compiler = &toolchain.compiler;
    release(
        (cache, fetching),
        &compiler.source,
        (compiler.version.as_str(), None),
        carried,
        now,
    )
}

/// The largest crate fetched: crates.io refuses one past 10 MiB; the bound
/// leaves room for a registry that allows more.
const LARGEST_CRATE: u64 = 256 << 20;

/// The largest archive of a tree fetched -- a branch's commit, a tag's
/// export -- which its host makes anew on each fetch: the kernel's tag's is
/// some 250 MB, glibc's commit's 40 MB.
const LARGEST_TREE_ARCHIVE: u64 = 1 << 30;

/// `source`'s file and its name, held to its pin and verified with what
/// its kind asks for -- `dated` the tag and the moment the recipe says,
/// none for the official compiler's release ([`compiler`]) -- before the
/// store keeps it.
fn release(
    (cache, (download, files)): (&Cache, (&Download<'_>, &dyn crate::pool::Fetcher)),
    source: &atomos_recipe::source::Source,
    dated: (&str, Option<&atomos_recipe::value::Moment>),
    carried: Carried,
    now: SystemTime,
) -> Result<(String, Vec<u8>), Refusal> {
    use atomos_recipe::source::{Authentication, Pin};
    let url = source.url.to_string();
    let name = source.url.file().to_owned();
    let unfetched = |error: crate::upstream::Unfetched| Refusal(atomos_error::said(&error));
    let verified = |file: &[u8]| -> Result<(), Refusal> {
        let certificate = match source.authentication.key() {
            Some(key) => Some(carried.key(&url, key.file.as_str())?),
            None => None,
        };
        let evidence = match &source.authentication {
            Authentication::Signature { url: at, .. }
            | Authentication::Checksums { url: at, .. } => {
                Some(download(&at.to_string(), LARGEST_EVIDENCE).map_err(unfetched)?)
            }
            Authentication::Tag(tag) => Some(carried.tag(&url, tag.file.as_str())?.to_vec()),
            Authentication::Commit(_) | Authentication::Unsigned { .. } => None,
        };
        let evidence = crate::release::Evidence {
            evidence: evidence.as_deref(),
            certificate,
        };
        crate::release::verify(source, dated, file, evidence, now)
            .map(drop)
            .map_err(|error| Refusal(atomos_error::said(&error)))
    };
    let bytes = match &source.pin {
        Pin::File { sha256, size } => {
            let digest = Digest::from(*sha256.bytes());
            let sha256 = sha256.to_string();
            let named = (url.as_str(), sha256.as_str(), *size);
            held_to_pin(
                named,
                cache.download(Retention::Retained, &digest, Some(*size), || {
                    let bytes = arrived((cache, Retention::Retained), files, named, &digest)?;
                    verified(&bytes)?;
                    Ok(bytes)
                }),
            )?
        }
        Pin::Content(content) => {
            let pinned = content.sha256.bytes();
            if let Some(bytes) = cache.tree_archive(pinned, |kept| verified(kept).is_ok()) {
                bytes
            } else {
                let bytes = download(&url, LARGEST_TREE_ARCHIVE).map_err(unfetched)?;
                verified(&bytes)?;
                unkept(&url, cache.keep_tree_archive(pinned, &bytes));
                bytes
            }
        }
    };
    Ok((name, bytes))
}

/// `release`, the file at `url`, already held to its pin and its project's
/// word, held to `tree`, its tag's tree: a pinned tree as [`exported`]
/// holds it. A tree the recipe says is absent is its record, with why. A
/// release whose project keeps no repository is held to its second holder
/// ([`held_by_holder`]).
///
/// # Errors
///
/// A [`Refusal`] naming the release and what does not hold: [`exported`]'s,
/// or [`held_by_holder`]'s.
fn tagged(
    (cache, download): (&Cache, &Download<'_>),
    (carried, now): (Carried, SystemTime),
    (url, name, release): (&str, &str, &[u8]),
    tree: &atomos_recipe::tag_tree::TagTree,
) -> Result<crate::tagged::Record, Refusal> {
    use atomos_recipe::tag_tree::TagTree;
    match tree {
        TagTree::Pinned(pinned) => exported(
            (cache, download),
            (url, release),
            pinned,
            crate::tagged::Packaging::Release,
        )
        .map(crate::tagged::Record::Held),
        TagTree::Absent { reason } => Ok(crate::tagged::Record::Absent(reason.clone())),
        TagTree::Held(holder) => held_by_holder(
            (cache, download),
            (carried, now),
            (url, name, release),
            holder,
        ),
    }
}

/// `release`, the file at `url`, held to `pinned`, its tag's tree, as
/// `packaging` says it was made -- a project's release, or a crate
/// ([`crate::tagged::held`]): the one place a tag's export is had, to the
/// export kept in the source store by its content, where an earlier build
/// kept it once it held ([`Cache::tree_archive`]), or fetched from the
/// tree's address by `download` and kept once it is the one pinned -- or,
/// where that address is the release's own, the release itself.
///
/// # Errors
///
/// A [`Refusal`] naming the release and what does not hold: an export that
/// cannot be had or is not the one pinned, a file the recipe does not
/// account for, a trusted file of other bytes, a crate that is not what
/// `cargo package` makes of the tree.
fn exported(
    (cache, download): (&Cache, &Download<'_>),
    (url, release): (&str, &[u8]),
    pinned: &atomos_recipe::tag_tree::Pinned,
    packaging: crate::tagged::Packaging,
) -> Result<crate::tagged::Held, Refusal> {
    let unheld =
        |error: crate::tagged::Unheld| Refusal(format!("{url}: {}", atomos_error::said(&error)));
    let at = pinned.url.to_string();
    let export = if at == url {
        crate::tagged::read(pinned, release).map_err(unheld)?
    } else {
        let content = pinned.content.bytes();
        let mut read = None;
        let kept = cache
            .tree_archive(content, |bytes| {
                read = crate::tagged::read(pinned, bytes)
                    .ok()
                    .filter(|export| export.is_pinned(pinned));
                read.is_some()
            })
            .and(read);
        if let Some(export) = kept {
            export
        } else {
            let bytes = download(&at, LARGEST_TREE_ARCHIVE).map_err(|error| {
                Refusal(format!(
                    "{url}: its tag's tree: {}",
                    atomos_error::said(&error)
                ))
            })?;
            let export = crate::tagged::read(pinned, &bytes).map_err(unheld)?;
            if export.is_pinned(pinned) {
                unkept(&at, cache.keep_tree_archive(content, &bytes));
            }
            export
        }
    };
    crate::tagged::held(pinned, release, &export, packaging).map_err(unheld)
}

/// The largest archive a second holder keeps of a source: Debian's
/// `.orig.tar.xz` of Giac is 49 MB; a gibibyte is past any.
const LARGEST_HOLDER_ARCHIVE: u64 = 1 << 30;

/// `release`, the file `name` fetched from `url`, held to `holder`, its
/// second holder ([`crate::holder::held`]): the archive the holder's
/// description names, from the source store where it is kept by its
/// SHA-256, or fetched with the description and held to it
/// ([`crate::holder::described`]) before the store keeps it; and the
/// line's file of differences, as `carried` has it.
///
/// # Errors
///
/// A [`Refusal`] naming the release and what does not hold: a key or a
/// file of differences the line does not carry, a description or an
/// archive that cannot be had, or [`crate::holder::Unheld`].
fn held_by_holder(
    (cache, download): (&Cache, &Download<'_>),
    (carried, now): (Carried, SystemTime),
    (url, name, release): (&str, &str, &[u8]),
    holder: &atomos_recipe::tag_tree::Holder,
) -> Result<crate::tagged::Record, Refusal> {
    let key = (carried.keys)(holder.key.file.as_str()).ok_or_else(|| {
        Refusal(format!(
            "{url}: the line carries no key {}",
            holder.key.file
        ))
    })?;
    let listed = (carried.holders)(holder.differences.as_str()).ok_or_else(|| {
        Refusal(format!(
            "{url}: the line carries no file of differences {}",
            holder.differences
        ))
    })?;
    let fetched = |at: &str, largest: u64| {
        download(at, largest).map_err(|error| {
            Refusal(format!(
                "{url}: its second holder's {at}: {}",
                atomos_error::said(&error)
            ))
        })
    };
    let at = holder.archive.to_string();
    let digest = Digest::from(*holder.sha256.bytes());
    // The description is read where the archive is fetched, before the
    // store keeps it, as a release's signature is; the store's copy is
    // held to the recipe's SHA-256 at every read.
    let archive = match cache.download(Retention::Retained, &digest, None, || {
        let description = fetched(&holder.description.to_string(), LARGEST_EVIDENCE)?;
        let archive = fetched(&at, LARGEST_HOLDER_ARCHIVE)?;
        crate::holder::described(holder, (&description, key), &archive, now)
            .map_err(|error| Refusal(format!("{url}: {}", atomos_error::said(&error))))?;
        Ok(archive)
    }) {
        Ok(Downloaded { bytes, .. }) => bytes,
        Err(Undownloaded::Unfetched(refusal)) => return Err(refusal),
        Err(Undownloaded::Mismatched { sha256, .. }) => {
            return Err(Refusal(format!(
                "{url}: its second holder's {at} has the SHA-256 {sha256}, and the holder's \
                 description names {}",
                holder.sha256
            )));
        }
    };
    crate::holder::held(holder, (name, release), &archive, listed)
        .map(crate::tagged::Record::Holder)
        .map_err(|error| Refusal(format!("{url}: {}", atomos_error::said(&error))))
}

/// Said where `kept`, the keeping of what was fetched from `url`, failed:
/// the next build fetches it again. Never fatal.
fn unkept(url: &str, kept: Result<(), crate::store::Error>) {
    if let Err(error) = kept {
        crate::store::fetched_not_kept(url, atomos_error::said(&error));
    }
}

/// The file at `url`, pinned as `sha256` and `size` -- `digest` in the blob
/// store -- as [`Cache::download`] has every download: from the store where
/// it is kept and holds, or [`arrived`] and kept in the store.
///
/// # Errors
///
/// A [`Refusal`]: a build that keeps no cache, a file that could not be
/// had, or one that cannot be read or is not the file pinned.
pub(crate) fn fetched(
    cache: &Cache,
    files: &dyn crate::pool::Fetcher,
    named: (&str, &str, u64),
    digest: &Digest,
) -> Result<Vec<u8>, Refusal> {
    held_to_pin(
        named,
        cache.download(Retention::Collected, digest, Some(named.2), || {
            arrived((cache, Retention::Collected), files, named, digest)
        }),
    )
}

/// The file at `url`, pinned as `sha256` and `size`, had by `files` into
/// the place for what arrives under `digest` of the store `kept_as` names
/// -- streamed
/// there, in ranges where it is large, resumed where an earlier build was
/// cut short, and held to its hash on the way (the fetch scheduler,
/// [`atomos_oci::fetch`]) -- and read whole, since what a step is given is
/// bytes, its arriving file taken away.
///
/// # Errors
///
/// A [`Refusal`]: a build that keeps no cache, a file that could not be
/// had, or one that cannot be read.
fn arrived(
    (cache, kept_as): (&Cache, Retention),
    files: &dyn crate::pool::Fetcher,
    (url, sha256, size): (&str, &str, u64),
    digest: &Digest,
) -> Result<Vec<u8>, Refusal> {
    let into = cache.arriving(kept_as, digest).ok_or_else(|| {
        Refusal(format!(
            "{url}: a build that keeps no cache has no place to fetch it into"
        ))
    })?;
    let wanted = Wanted {
        sources: vec![url.to_owned()],
        sha256: sha256.to_owned(),
        size,
        into,
        need: 0,
    };
    let mut file = files.have(&wanted).map_err(|error| {
        let said = atomos_error::said(&error);
        if matches!(&error, crate::upstream::Unfetched::Archive(fetch) if fetch.absent()) {
            Refusal(format!("{url}, pinned and kept no more: {said}"))
        } else {
            Refusal(said)
        }
    })?;
    let mut bytes = Vec::new();
    let read = file.read_to_end(&mut bytes);
    let _ = std::fs::remove_file(&wanted.into);
    read.map_err(|error| {
        Refusal(format!(
            "{}: {}",
            wanted.into.display(),
            atomos_error::said(&error)
        ))
    })?;
    Ok(bytes)
}

/// `bytes`, given for the file pinned at `url` -- its size and its SHA-256,
/// `digest` -- once they are that file: what a test's sandbox gives a
/// pinned download ([`crate::download`]), which keeps no cache.
pub(crate) fn given(
    named: (&str, &str, u64),
    digest: &Digest,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, Refusal> {
    held_to_pin(
        named,
        Cache::none().download(Retention::Collected, digest, Some(named.2), || Ok(bytes)),
    )
}

/// What [`Cache::download`] `had` of the file pinned at `url` as `sha256`
/// and `size`: its bytes -- said where they were not kept -- or why not.
fn held_to_pin(
    (url, sha256, size): (&str, &str, u64),
    had: Result<Downloaded, Undownloaded<Refusal>>,
) -> Result<Vec<u8>, Refusal> {
    match had {
        Ok(downloaded) => Ok(downloaded.said(url)),
        Err(Undownloaded::Unfetched(refusal)) => Err(refusal),
        Err(Undownloaded::Mismatched {
            length,
            sha256: found,
        }) => Err(Refusal(format!(
            "{url} is {length} bytes with the SHA-256 {found}, and atomos pins {size} bytes with \
             {sha256}"
        ))),
    }
}

/// The file `pinned` names, by its SHA-256 and size: what the facility
/// fetches and keeps as a file. A source pinned by its content -- a
/// commit's, whose tree is proven when pinned -- is no such file: [`source`]
/// has it by that content ([`committed`]).
///
/// # Errors
///
/// A [`Refusal`] naming the source, for one pinned by its content.
fn file_pin(pinned: &Source) -> Result<(&Sha256, u64), Refusal> {
    match &pinned.pin {
        Pin::File { sha256, size } => Ok((sha256, *size)),
        Pin::Content(_) => Err(Refusal(format!(
            "{}: pinned by its content, a commit's, which is no file the build facility fetches \
             by its SHA-256 and size",
            pinned.url
        ))),
    }
}

/// Whether `checksums`, a clear-signed list, is signed by the key `pinned`
/// names -- `key`, its file as carried, holding that key alone
/// ([`crate::openpgp::Keyring::pinned`]) -- and names `pinned`'s hash for
/// the file its address names: the recipe's one verifier of a list
/// ([`crate::release::listed`]), asked before the release is fetched.
///
/// # Errors
///
/// A [`Refusal`] saying which of the three it is not, or a source that is
/// not of a list of checksums.
pub fn signed_for(
    pinned: &Source,
    key: &[u8],
    checksums: &[u8],
    now: SystemTime,
) -> Result<(), Refusal> {
    let Authentication::Checksums {
        url: list,
        key: pin,
    } = &pinned.authentication
    else {
        return Err(Refusal(format!(
            "{}: its project vouches for it by a {}, not a list of checksums",
            pinned.url,
            pinned.authentication.kind()
        )));
    };
    crate::release::listed(
        &list.to_string(),
        (
            "the release key atomos carries",
            key,
            &pin.sha256.to_string(),
        ),
        checksums,
        (&file_pin(pinned)?.0.to_string(), pinned.url.file()),
        now,
    )
    .map(drop)
    .map_err(|error| Refusal(atomos_error::said(&error)))
}

/// A recipe a step asked for, or the environment one builds in
/// ([`Recipes::asked`]), as the record of its build keeps it
/// ([`crate::manifest::Step::recipes`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    /// What it makes, in a person's words: `OpenZFS 2.4.5, its modules for
    /// <kernel>`, or `the Debian environment (required, 140 packages)`.
    pub what: String,
    /// Its key: the hash of everything its result depends on, in
    /// hexadecimal as the record writes it.
    #[serde(rename = "key", with = "crate::manifest::sha256")]
    pub digest: [u8; 32],
    /// Whether its result was served from the store or built, and why.
    #[serde(rename = "made")]
    pub found: Found,
}

/// Where a recipe's result came from ([`recipe`]): served from the store,
/// or built, for the reason the store did not serve it -- what the record
/// writes as `"served"`, or `{"built": "<why>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    /// Served from the store: kept there by an earlier build under the same
    /// key.
    Served,
    /// Built by this build, and kept for the next, because the store did not
    /// serve it.
    Built(Unserved),
}

impl Found {
    /// What a module is told of it ([`Made`]): kept, or built.
    #[must_use]
    pub const fn made(self) -> Made {
        match self {
            Self::Served => Made::Kept,
            Self::Built(_) => Made::Built,
        }
    }
}

impl std::fmt::Display for Found {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Served => f.write_str("served from the store"),
            Self::Built(why) => write!(f, "built: {why}"),
        }
    }
}

/// What an earlier build kept under `key`, where the store holds a whole
/// one; else why it does not serve one.
///
/// # Errors
///
/// [`Unserved`], as [`Cache::recipe_result`] says it, or
/// [`Unserved::Unreadable`] for a result kept whole that is no layer.
pub fn built(cache: &Cache, key: &[u8; 32]) -> Result<Rootfs, Unserved> {
    let bytes = cache.recipe_result(key)?;
    let mut result = Rootfs::new();
    match crate::layer::apply(&mut result, &bytes) {
        Ok(_) => {
            // What the layer put there is the recipe's result, no step's
            // change: the tree taken into a custody of its own, its record
            // of the layer forgotten.
            result.recorded();
            Ok(result)
        }
        Err(error) => {
            let key = atomos_hexadecimal::encode(key);
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::CACHED_RESULT_UNREAD,
                "a result kept under {key}: unread, built again: {}",
                atomos_error::said(&error)
            );
            Err(Unserved::Unreadable)
        }
    }
}

/// The result of the recipe under `key` ([`Facility::recipe`]): what an
/// earlier build kept, or what `build` makes, kept for the next -- the key
/// held from the look until it is kept ([`Cache::recipe_making`]), and the
/// result held to `held` either way, and before it is kept, so that the
/// store holds nothing under the key that `held` refuses; where the cache's
/// recipes are served only, what was kept or a refusal naming the key,
/// never a build ([`Cache::recipes_served_only`]). What `held` says of it
/// is handed back beside it. The one place every recipe passes, and every
/// Debian environment ([`crate::environment`]), whatever asks: the look,
/// the build, the check and the keeping are the `recipe` span of a
/// command's timeline (`ATOMOS_TIMINGS`, roadmap M15.49), entered once the
/// key is held, so that a wait for another build's result is no part of it;
/// the line it says names whether the result was in the cache or built.
/// Answers, beside the result, where it came from ([`Found`]): served, or
/// built for the reason the store did not serve it -- what the record of
/// the build keeps of it.
///
/// # Errors
///
/// What `build` said, or `held`; [`atomos_modulekit::module::Error::Unserved`],
/// as `E`, for a recipe a store that is served only does not hold.
///
/// [`Facility::recipe`]: atomos_modulekit::facility::Facility::recipe
pub fn recipe<Held, E: From<atomos_modulekit::module::Error>>(
    cache: &Cache,
    (what, key): (&str, &[u8; 32]),
    build: impl FnOnce() -> Result<Rootfs, E>,
    held: impl Fn(&Rootfs) -> Result<Held, E>,
) -> Result<(Rootfs, Found, Held), E> {
    let making = cache.recipe_making(key);
    let _recipe = atomos_journal::span!(Info, "recipe");
    let named = atomos_hexadecimal::encode(key);
    let unserved = match built(cache, key) {
        Ok(result) => {
            let said = held(&result)?;
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::RECIPE_FROM_THE_CACHE,
                "the recipe {what} ({named}): in the cache"
            );
            return Ok((result, Found::Served, said));
        }
        Err(unserved) => unserved,
    };
    if cache.recipes_served_only() {
        return Err(atomos_modulekit::module::Error::Unserved {
            what: what.to_owned(),
            key: named,
        }
        .into());
    }
    let started = std::time::Instant::now();
    // What the recipe uses and keeps while it is built is what its result
    // is made of: kept beside it, so that it stays as long as the result
    // does ([`Cache::keep_recipe_result`]). Read as what the build's usage
    // gained while `build` ran, through whichever handle of the cache it
    // used: a recipe built beside another may name the other's entries
    // too, which keeps more for as long as it stands, never less.
    let before = cache.used();
    let result = build()?;
    let references: BTreeSet<atomos_cache::usage::Reference> =
        cache.used().difference(&before).cloned().collect();
    let said = held(&result)?;
    keep(cache, key, (&result, &references));
    drop(making);
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::RECIPE_BUILT,
        "the recipe {what} ({named}): built in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    Ok((result, Found::Built(unserved), said))
}

/// Keep `result` under `key`, every path it holds, with `references`, what
/// it was made of ([`Cache::keep_recipe_result`]); never fatal.
pub fn keep(
    cache: &Cache,
    key: &[u8; 32],
    (result, references): (&Rootfs, &BTreeSet<atomos_cache::usage::Reference>),
) {
    let every: BTreeSet<String> = result.entries().keys().cloned().collect();
    let bytes = crate::layer::encode(result, &every, &BTreeSet::new());
    if let Err(error) = cache.keep_recipe_result(key, &bytes, references) {
        let key = atomos_hexadecimal::encode(key);
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::BUILT_RESULT_NOT_KEPT,
            "a result built under {key}: not kept, built again next time: {}",
            atomos_error::said(&error)
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_cache::places::{BLOBS, RECIPES};
    use atomos_hexadecimal::encode;
    use atomos_journal::message::build::{
        BUILT_RESULT_NOT_KEPT, CACHED_RESULT_UNREAD, FETCHED_NOT_KEPT, RECIPE_BUILT,
        RECIPE_FROM_THE_CACHE,
    };
    use atomos_modulekit::sandbox::Refusal;
    use atomos_oci::digest::Digest;
    use atomos_testkit::read_only::{ReadOnly, directories};

    use super::{fetched, given};
    use crate::index::Catalogue;
    use crate::resolve::Universe;
    use crate::store::{Cache, Retention};

    /// Requirement: the facility fetches a pinned source as a file, by its
    /// SHA-256 and size, and refuses one pinned by its content as a file,
    /// naming it (roadmap M24.15). Technique: equivalence partitioning, each kind of
    /// pin of the line's own sources. Oracle: the pins as the line writes
    /// them, and the refusal's words.
    #[test]
    fn a_source_is_fetched_by_its_file_s_pin_and_one_pinned_by_content_is_refused() {
        let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
        recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's"));
        let sources: Vec<_> = recipes.iter().map(|recipe| &recipe.source).collect();
        let by_file = sources
            .iter()
            .find(|source| matches!(source.pin, atomos_recipe::source::Pin::File { .. }))
            .expect("a source pinned by its file");
        let (sha256, size) = super::file_pin(by_file).expect("a file's pin");
        assert_eq!(
            by_file.pin,
            atomos_recipe::source::Pin::File {
                sha256: *sha256,
                size
            }
        );
        let by_content = sources
            .iter()
            .find(|source| matches!(source.pin, atomos_recipe::source::Pin::Content(_)))
            .expect("a source pinned by its content");
        let Err(Refusal(why)) = super::file_pin(by_content) else {
            panic!("a commit's content fetched as a file");
        };
        assert!(
            why.starts_with(&format!("{}: pinned by its content", by_content.url)),
            "{why}"
        );
    }

    #[test]
    fn an_environment_the_indexes_cannot_make_says_why_and_one_they_do_not_name_says_which() {
        let refused = |catalogue: &Catalogue, names: &[&str]| {
            let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            let Err(Refusal(why)) = super::packages(catalogue, &Universe::of(catalogue), &names)
            else {
                panic!("an environment of {names:?}");
            };
            why
        };
        let none = Catalogue::default();
        assert_eq!(
            refused(&none, &["gcc"]),
            crate::resolve::Error::NoRoot.to_string()
        );
        let index = format!(
            "Package: dash\nEssential: yes\nVersion: 1\nArchitecture: amd64\n\
             Filename: pool/dash.deb\nSize: 1\nSHA256: {:064x}\n\n",
            0
        );
        let table = crate::index::derived(index.as_bytes()).expect("an index");
        let root = Catalogue::of(
            std::str::from_utf8(&table).expect("text"),
            "http://archive",
            Some(crate::index::Component::Main),
        )
        .expect("a catalogue");
        assert_eq!(
            refused(&root, &["emacs"]),
            "the recipe asks for emacs, which no index this build verified names"
        );
    }

    #[test]
    fn a_fetched_file_is_kept_only_when_it_is_the_one_pinned() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let hash = atomos_cryptography::digest::content(b"release");
        let (digest, sha256) = (Digest::from(hash), encode(hash));
        let pinned = ("https://example.org/release.tar.gz", sha256.as_str(), 7);
        let answering = |body: &'static [u8]| {
            move |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
                Ok(body.to_vec())
            }
        };
        let refused =
            fetched(&cache, &answering(b"another"), pinned, &digest).expect_err("another file");
        assert!(
            refused.0.contains("is not the file asked for"),
            "{}",
            refused.0
        );
        assert_eq!(cache.blob(&digest, None), None, "nothing kept of it");
        assert_eq!(
            fetched(&cache, &answering(b"release"), pinned, &digest).expect("the file"),
            b"release"
        );
        assert_eq!(
            cache.blob(&digest, None).as_deref(),
            Some(&b"release"[..]),
            "kept"
        );
        // Given by a test's sandbox, which keeps nothing: held to the pin
        // all the same.
        let refused = given(pinned, &digest, b"another".to_vec()).expect_err("another file");
        assert!(
            refused.0.contains("and atomos pins 7 bytes with"),
            "{}",
            refused.0
        );
        assert_eq!(
            given(pinned, &digest, b"release".to_vec()).expect("the file"),
            b"release"
        );
    }

    /// Requirement: a pinned source is retained, where a pinned download is
    /// collected (debianexit's addendum, item 3: "a build never needs the
    /// upstream server once a source is pinned"), served to every build,
    /// a fresh one's too, held to its digest on every read (Q-307), and goes
    /// only when the cache is emptied deliberately. Technique: state
    /// transition -- kept, the build gone, collected under a cap of nothing,
    /// then emptied. Oracle: the collection's own policies.
    #[test]
    fn a_source_outlasts_every_collection_but_the_cache_emptied() {
        use atomos_cache::collection::Policy;
        let directory = tempfile::TempDir::new().expect("a directory");
        let file = |text: &[u8]| {
            let hash = atomos_cryptography::digest::content(text);
            let (digest, sha256) = (Digest::from(hash), encode(hash));
            (sha256, digest)
        };
        let (source, source_digest) = file(b"a release");
        let (download, download_digest) = file(b"a download");
        {
            let cache = Cache::at(directory.path()).expect("a store");
            cache
                .keep_file(Retention::Retained, &source_digest, b"a release")
                .expect("the source");
            cache
                .keep_file(Retention::Collected, &download_digest, b"a download")
                .expect("the download");
            assert_eq!(
                cache.blob(&source_digest, None),
                None,
                "in the source store alone"
            );
        }
        // Long unused, so that nothing but where each is kept decides.
        let age = |place: &str, sha256: &str| {
            std::fs::File::options()
                .write(true)
                .open(
                    directory
                        .path()
                        .join(place)
                        .join(&sha256[..2])
                        .join(&sha256[2..]),
                )
                .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
                .expect("aged");
        };
        age("blobs", &download);
        age("sources", &source);
        let domain = atomos_cache::places::domain(directory.path());
        assert!(
            domain.collect(&Policy::reached(Some(0))).is_some(),
            "collected"
        );
        let cache = Cache::at(directory.path()).expect("the store again");
        assert_eq!(
            cache.blob(&download_digest, None),
            None,
            "the download collected"
        );
        let source_kept =
            |cache: &Cache| cache.kept_file(Retention::Retained, &source_digest, None);
        assert_eq!(
            source_kept(&cache).as_deref(),
            Some(&b"a release"[..]),
            "the source retained"
        );
        assert_eq!(
            source_kept(&cache.clone().fresh()).as_deref(),
            Some(&b"a release"[..]),
            "a fresh build takes it, held to its digest"
        );
        drop(cache);
        age("sources", &source);
        assert!(domain.collect(&Policy::emptied()).is_some(), "emptied");
        let cache = Cache::at(directory.path()).expect("the store again");
        assert_eq!(
            source_kept(&cache),
            None,
            "the source emptied with the rest"
        );
    }

    /// A fetcher that hands over the directory it was made with, whatever
    /// is asked: a file that opens and does not read.
    struct Unreadable(std::path::PathBuf);

    impl crate::pool::Fetcher for Unreadable {
        fn ahead(&self, _: Vec<atomos_oci::fetch::Wanted>) {}

        fn have(
            &self,
            _: &atomos_oci::fetch::Wanted,
        ) -> Result<std::fs::File, crate::upstream::Unfetched> {
            Ok(std::fs::File::open(&self.0).expect("the directory"))
        }
    }

    #[test]
    fn a_file_fetched_for_a_pin_needs_a_cache_to_arrive_in_and_bytes_that_read() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let hash = atomos_cryptography::digest::content(b"release");
        let (digest, sha256) = (Digest::from(hash), encode(hash));
        let url = "https://example.org/release.tar.gz";
        let unreadable = Unreadable(directory.path().to_owned());
        let refused = super::fetched(&Cache::none(), &unreadable, (url, &sha256, 7), &digest)
            .expect_err("no cache");
        assert_eq!(
            refused.0,
            format!("{url}: a build that keeps no cache has no place to fetch it into")
        );
        let cache = Cache::at(directory.path().join("cache")).expect("a store");
        let refused = super::fetched(&cache, &unreadable, (url, &sha256, 7), &digest)
            .expect_err("a directory, no file");
        let arriving = cache
            .arriving(Retention::Collected, &digest)
            .expect("a place to arrive in");
        assert!(
            refused.0.starts_with(&format!("{}: ", arriving.display())),
            "{}",
            refused.0
        );
        assert_eq!(cache.blob(&digest, None), None, "nothing kept of it");
    }

    /// Requirement: a cache whose recipes are served only -- an acceptance
    /// test's -- serves what the recipes job kept and refuses a recipe it
    /// does not hold at once, by its key, never building or keeping one
    /// (effectpool's sketch; the coordinator's ruling of 2026-12-25 on
    /// 02-recipekeys). Technique: state transition -- a result kept, then
    /// the flag laid; a key kept, one missed, one kept after. Oracle: the
    /// flag's meaning, `store::RECIPES_SERVED_ONLY`.
    #[test]
    fn a_store_served_only_serves_what_was_kept_and_refuses_a_miss_by_its_key() {
        use super::{Found, Unserved};
        let directory = tempfile::TempDir::new().expect("a directory");
        let keeping = Cache::at(directory.path()).expect("a store");
        assert!(
            !keeping.recipes_served_only(),
            "no flag, a store that keeps"
        );
        let mut result = atomos_modulekit::rootfs::Rootfs::new();
        result.write("/out", b"built", 0o644).expect("written");
        super::keep(
            &keeping,
            &[7; 32],
            (&result, &std::collections::BTreeSet::new()),
        );
        std::fs::write(
            directory.path().join(crate::store::RECIPES_SERVED_ONLY),
            b"",
        )
        .expect("the flag");
        let served = Cache::at(directory.path()).expect("the store again");
        assert!(served.recipes_served_only());
        assert!(served.recipe_making(&[8; 32]).is_none(), "no key held");
        let never = || -> Result<_, atomos_modulekit::module::Error> {
            panic!("built where the recipes are served only")
        };
        let taken = |_: &atomos_modulekit::rootfs::Rootfs| Ok(());
        let (kept, made, ()) =
            super::recipe(&served, ("OpenZFS", &[7; 32]), never, taken).expect("served");
        assert_eq!((kept.entries(), made), (result.entries(), Found::Served));
        let refused =
            super::recipe(&served, ("OpenZFS", &[8; 32]), never, taken).expect_err("missed");
        assert!(
            matches!(
                &refused,
                atomos_modulekit::module::Error::Unserved { what, key }
                    if what == "OpenZFS" && *key == encode([8; 32])
            ),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "the recipe OpenZFS ({}) is not in the store of recipes",
                encode([8; 32])
            )),
            "{}",
            atomos_error::said(&refused)
        );
        served
            .keep_recipe_result(&[9; 32], b"no layer", &std::collections::BTreeSet::new())
            .expect("nothing to keep");
        assert_eq!(
            keeping.recipe_result(&[9; 32]),
            Err(Unserved::Absent),
            "nothing kept"
        );
    }

    /// The folder of the store a result kept under `key` lies in: the
    /// first two characters of its key.
    fn shard(key: &[u8; 32]) -> String {
        crate::store::recipe_key(key)[..2].to_owned()
    }

    #[test]
    fn a_store_that_cannot_keep_costs_a_fetch_or_a_build_and_fails_nothing() {
        let log = atomos_testkit::heard::listen();
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        // A result kept whole that is no layer: read, and built again.
        let first = [4; 32];
        cache
            .keep_recipe_result(&first, b"no layer", &std::collections::BTreeSet::new())
            .expect("kept");
        assert!(super::built(&cache, &first).is_err(), "nothing read");
        // The result built later under a key of the first's folder -- the
        // folder of its key's first two characters, which the first made --
        // which a store that left that folder writable would keep.
        let second = (1..=u16::MAX)
            .map(|counted| {
                let mut key = [3; 32];
                key[..2].copy_from_slice(&counted.to_le_bytes());
                key
            })
            .find(|key| shard(key) == shard(&first))
            .expect("a key in the first's folder");
        let hash = atomos_cryptography::digest::content(b"release");
        let (digest, sha256) = (Digest::from(hash), encode(hash));
        // Every folder of either store read-only but the one each writes a
        // result in before it is kept, which it must write to build or to
        // fetch at all -- and in which nothing is kept, as it holds no
        // folder of a key's: the first's folder among the read-only ones,
        // so that it, and no folder of staging's, refuses the second.
        let recipes = directory.path().join(RECIPES);
        let staging = recipes.join("staging");
        let first_folder = recipes.join(shard(&first));
        let mut found = directories(&recipes).expect("its folders");
        found.sort();
        assert_eq!(
            found,
            [recipes.clone(), first_folder.clone(), staging],
            "the store, the first's folder, and staging"
        );
        let blobs = directory.path().join(BLOBS);
        let arrival = cache
            .arriving(Retention::Collected, &digest)
            .expect("a place to arrive in");
        let arrival = arrival.parent().expect("its folder").to_owned();
        assert_eq!(
            directories(&blobs).expect("its folders"),
            [blobs.clone(), arrival],
            "nothing kept in it yet"
        );
        let read_only = ReadOnly::of([recipes, first_folder, blobs]).expect("read-only");
        let answering = |_: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            Ok(b"release".to_vec())
        };
        assert_eq!(
            fetched(
                &cache,
                &answering,
                ("https://example.org/release.tar.gz", &sha256, 7),
                &digest,
            )
            .expect("not kept, not refused"),
            b"release"
        );
        assert_eq!(cache.blob(&digest, None), None, "nothing kept");
        let mut result = atomos_modulekit::rootfs::Rootfs::new();
        result.write("/out", b"built", 0o644).expect("written");
        super::keep(
            &cache,
            &second,
            (&result, &std::collections::BTreeSet::new()),
        );
        assert!(super::built(&cache, &second).is_err(), "nothing kept");
        // Each said with why, every cause under it (§5d rule 39), each by
        // its message.
        let heard = log.heard();
        let said = |message: &atomos_catalogue::Entry, start: &str| {
            log.of(message)
                .into_iter()
                .find(|line| line.starts_with(start))
                .unwrap_or_else(|| panic!("nothing said {start}: {heard:?}"))
        };
        assert!(
            said(
                &FETCHED_NOT_KEPT,
                "https://example.org/release.tar.gz: not kept, so fetched again next time: "
            )
            .contains("Permission denied"),
            "{heard:?}"
        );
        assert!(
            said(
                &BUILT_RESULT_NOT_KEPT,
                &format!("a result built under {}: not kept", encode(second))
            )
            .contains("Permission denied"),
            "{heard:?}"
        );
        let unread = crate::layer::apply(&mut atomos_modulekit::rootfs::Rootfs::new(), b"no layer")
            .expect_err("no layer");
        assert_eq!(
            said(
                &CACHED_RESULT_UNREAD,
                &format!("a result kept under {}: unread", encode(first))
            ),
            format!(
                "a result kept under {}: unread, built again: {}",
                encode(first),
                atomos_error::said(&unread)
            )
        );
        drop(read_only);
    }

    #[test]
    fn a_recipe_is_said_built_in_its_time_then_in_the_cache_and_a_failed_one_holds_nobody() {
        // Technique: state transitions of one key -- absent, built, kept --
        // and a build that fails. Oracle: `recipe`'s documentation and the
        // lines docs/build/cache.md shows a build saying of its recipes.
        use super::{Found, Unserved};
        let log = atomos_testkit::heard::listen();
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let result = || {
            let mut result = atomos_modulekit::rootfs::Rootfs::new();
            result.write("/out", b"built", 0o644).expect("written");
            result
        };
        let what = "the test's recipe";
        let taken =
            |_: &atomos_modulekit::rootfs::Rootfs| -> Result<(), atomos_modulekit::module::Error> {
                Ok(())
            };
        let (built, made, ()) =
            super::recipe(&cache, (what, &[5; 32]), || Ok(result()), taken).expect("built");
        assert_eq!(
            (built.entries(), made),
            (result().entries(), Found::Built(Unserved::Absent))
        );
        let (found, made, ()) = super::recipe(
            &cache,
            (what, &[5; 32]),
            || panic!("built again under a kept key"),
            taken,
        )
        .expect("found");
        assert_eq!((found.entries(), made), (result().entries(), Found::Served));
        // A build that fails keeps nothing and lets go of its key: the next
        // build of it, in this process, takes it and builds.
        let failed = super::recipe(
            &cache,
            (what, &[6; 32]),
            || {
                Err(atomos_modulekit::module::Error::sandboxed(
                    atomos_modulekit::module::ModuleId::new("zfs"),
                    "building OpenZFS",
                    Refusal("make: *** [all] Error 2".to_owned()),
                ))
            },
            taken,
        )
        .expect_err("failed");
        assert!(
            atomos_error::said(&failed).contains("make: *** [all] Error 2"),
            "{}",
            atomos_error::said(&failed)
        );
        let (_, made, ()) =
            super::recipe(&cache, (what, &[6; 32]), || Ok(result()), taken).expect("built");
        assert_eq!(made, Found::Built(Unserved::Absent));
        let (said_built, said_found) = (log.of(&RECIPE_BUILT), log.of(&RECIPE_FROM_THE_CACHE));
        let named = |key: u8| format!("the recipe {what} ({}): ", encode([key; 32]));
        let built_in = |line: &String, key| {
            line.strip_prefix(&named(key))
                .and_then(|rest| rest.strip_prefix("built in "))
                .and_then(|rest| rest.strip_suffix(" s"))
                .is_some_and(|seconds| seconds.parse::<f64>().is_ok())
        };
        for key in [5, 6] {
            assert_eq!(
                said_built.iter().filter(|line| built_in(line, key)).count(),
                1,
                "built once, said with its time: {said_built:?}"
            );
        }
        let kept = format!("{}in the cache", named(5));
        assert_eq!(
            said_found.iter().filter(|line| **line == kept).count(),
            1,
            "{said_found:?}"
        );
    }

    /// Decision table of the check a result is held to: a built result it
    /// refuses is said and never kept, so the next build builds again; one it
    /// takes is kept and what it says handed back; a kept result is held to
    /// it all the same, and refused where it no longer holds.
    #[test]
    fn a_result_its_check_refuses_is_said_and_never_kept_and_a_kept_one_is_held_too() {
        use super::{Found, Unserved};
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let result = || {
            let mut result = atomos_modulekit::rootfs::Rootfs::new();
            result.write("/out", b"built", 0o644).expect("written");
            result
        };
        let what = "the test's recipe";
        let said = |words: &str| atomos_modulekit::module::Error::Unsupported {
            module: atomos_modulekit::module::ModuleId::new("test"),
            problem: words.to_owned(),
        };
        let words = |error: atomos_modulekit::module::Error| atomos_error::said(&error);
        let refused = |_: &atomos_modulekit::rootfs::Rootfs| -> Result<(), _> {
            Err(said("not what its key names"))
        };
        let first = super::recipe(&cache, (what, &[8; 32]), || Ok(result()), refused);
        assert_eq!(
            first.map(|(_, made, ())| made).map_err(words),
            Err("test: not what its key names".to_owned())
        );
        assert_eq!(
            super::built(&cache, &[8; 32]).err(),
            Some(Unserved::Absent),
            "nothing kept"
        );
        let taken = |root: &atomos_modulekit::rootfs::Rootfs| -> Result<usize, _> {
            Ok(root.entries().len())
        };
        let (_, made, held) =
            super::recipe(&cache, (what, &[8; 32]), || Ok(result()), taken).expect("built");
        assert_eq!(
            (made, held),
            (Found::Built(Unserved::Absent), result().entries().len())
        );
        let (_, made, held) = super::recipe(
            &cache,
            (what, &[8; 32]),
            || Err(said("built again under a kept key")),
            taken,
        )
        .expect("found");
        assert_eq!((made, held), (Found::Served, result().entries().len()));
        let again = super::recipe(
            &cache,
            (what, &[8; 32]),
            || Err(said("built again under a kept key")),
            refused,
        );
        assert_eq!(
            again.map(|(_, made, ())| made).map_err(words),
            Err("test: not what its key names".to_owned())
        );
    }

    /// Verifies: REQ-ENGINE-13. Technique: partition -- a build that keeps
    /// no results, a fresh one, a key with nothing under it, a key whose
    /// entry is no layer, and a key with its result kept. Oracle:
    /// specification (`store::Unserved`: a result built says why the store
    /// did not serve it; a served one says it was served).
    #[test]
    fn a_result_says_whether_it_was_served_or_why_it_was_built() {
        use super::{Found, Unserved};
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let made = |cache: &Cache, key: u8| {
            let built = || -> Result<_, atomos_modulekit::module::Error> {
                let mut result = atomos_modulekit::rootfs::Rootfs::new();
                result.write("/out", b"built", 0o644).expect("written");
                Ok(result)
            };
            let (_, found, ()) = super::recipe(cache, ("a recipe", &[key; 32]), built, |_| Ok(()))
                .expect("served or built");
            found
        };
        cache
            .keep_recipe_result(&[2; 32], b"no layer", &std::collections::BTreeSet::new())
            .expect("kept whole");
        assert_eq!(
            [
                made(&Cache::none(), 1),
                made(&cache.clone().fresh(), 3),
                made(&cache, 1),
                made(&cache, 2),
                made(&cache, 1),
            ],
            [
                Found::Built(Unserved::Unkept),
                Found::Built(Unserved::Unasked),
                Found::Built(Unserved::Absent),
                Found::Built(Unserved::Unreadable),
                Found::Served,
            ]
        );
        let said: Vec<String> = [
            Found::Served,
            Found::Built(Unserved::Unkept),
            Found::Built(Unserved::Unasked),
            Found::Built(Unserved::Absent),
            Found::Built(Unserved::Unreadable),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "served from the store",
                "built: the build keeps no results",
                "built: --fresh: the store was not asked",
                "built: the store held nothing under its key",
                "built: what the store held under its key did not read",
            ]
        );
        assert_eq!(
            [Found::Served.made(), Found::Built(Unserved::Absent).made()],
            [
                atomos_modulekit::facility::Made::Kept,
                atomos_modulekit::facility::Made::Built
            ],
            "a module is told kept or built"
        );
    }
}
