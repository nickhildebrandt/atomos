// SPDX-License-Identifier: Apache-2.0

//! `containers` — images from a registry, run by Podman (Q-142, Q-175).
//!
//! What is built so far is where a container's image is: Podman's image
//! store, written by the build (Q-177, Q-259) -- in the machine's image, as
//! files Podman reads as a store of its own: read-only, named in
//! `storage.conf` under `additionalimagestores`, beside the store Podman
//! writes its containers into. Laid out as Podman's overlay driver lays out a
//! store it pulls into, measured against Podman 5.4
//! ([the plan](../../../docs/planning/containers.md)):
//!
//! - `overlay/<layer>/diff/`: the image's files; `overlay/<layer>/link`, a
//!   short name, and `overlay/l/<short name>`, a link to the `diff` -- what
//!   an overlay mount's options name, which have a length limit.
//! - `overlay-layers/layers.json`: one record per layer.
//! - `overlay-images/images.json`: one record per image, and beside it a
//!   directory per image holding its configuration and its manifests --
//!   Podman's "big data", each a file named for its key.
//! - `layers.lock` and `images.lock`, empty: Podman opens them to read the
//!   store, and could not make them where it may not write.
//!
//! **One layer per image** (Q-177). The image's layers are folded into one
//! tree by the build, as the base image's are, so no layer takes away what
//! another put there: there is no whiteout in the store, which the image's
//! squashfs could not carry as overlayfs marks one, a device. Podman reads
//! the list of the layers the image was made of from its configuration and
//! does not hold the store to it.
//!
//! **One copy of it per range of ids** (Q-259). Each container runs in a user
//! namespace of its own, its ids a fixed range of the machine's; the image's
//! files are written into the store already in that range, and the layer is
//! recorded as mapped so. Podman starts a container whose map is the layer's
//! from the layer as it is -- nothing copied, and no id-mapped mount, which
//! the overlay the machine's root is cannot take. An image two containers
//! run from is in the store twice, the second copy what Podman lists as the
//! image's mapped layer.
//!
//! **A layer is named after what it was folded from.** Podman names a layer
//! it pulls after the digest of its tar; a folded layer has no tar. It is
//! named after the image's configuration instead, which names each layer by
//! the digest of what it holds -- so one name is one tree -- with the last
//! eight digits the first id of its range; and the digest Podman records for
//! it is that name: Podman takes a layer's size only from a record that has
//! a digest, and checks neither.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_modulekit::images::Pulled;
use atomos_modulekit::rootfs::{Content, Entry, Owner, PathError};
use atomos_modulekit::{Error, Rootfs};

/// The name its errors carry: the module's, which is registered when the
/// block it builds from is there (W10, step 3 of
/// [the plan](../../../docs/planning/containers.md)).
const ID: &str = "containers";

/// Where the store is in the image: where `containers-storage.conf(5)` puts
/// its example of a store Podman reads beside its own.
pub const STORE: &str = "/usr/lib/containers/storage";

/// How long Podman's short names for a layer are.
const SHORT: usize = 26;

/// A range of the machine's ids a container's own are: its first, and how
/// many. A container's id `n` is the machine's `first + n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    /// The machine's id a container's root is.
    pub first: u32,
    /// How many ids it has.
    pub size: u32,
}

/// The store, as its images are added to it.
#[derive(Debug, Default)]
pub struct Store {
    /// Each layer's record, by its name.
    layers: BTreeMap<String, Layer>,
    /// Each image's record, by its id.
    images: BTreeMap<String, Image>,
}

/// What `layers.json` says of a layer.
#[derive(Debug, Clone)]
struct Layer {
    /// When its image was made, as the image says.
    created: Option<String>,
    /// What its files hold, in bytes: what Podman shows as the image's size.
    size: u64,
    /// The users that own something in it, as the image names them.
    uids: BTreeSet<u32>,
    /// And the groups.
    gids: BTreeSet<u32>,
    /// The range its files are in; none for the image's own ids.
    range: Option<Range>,
}

/// What `images.json` says of an image, and its big data.
#[derive(Debug)]
struct Image {
    /// What the first reference that named it resolved to.
    digest: String,
    /// Every reference that names it, made whole.
    names: Vec<String>,
    /// Its layers: the first is the image's top layer, the others the copies
    /// Podman lists as mapped.
    layers: Vec<String>,
    /// When it was made.
    created: Option<String>,
    /// Its configuration, by digest.
    config: (String, Vec<u8>),
    /// Each document served for it, by digest.
    documents: Vec<(String, Vec<u8>)>,
    /// The image's own manifest's digest.
    manifest: String,
}

impl Store {
    /// A store with no image in it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Put an image's files into the store, once for each range of ids a
    /// container runs it in -- once as the image has them, for none -- and
    /// remember what to say of it.
    ///
    /// An image a reference already named -- two tags of one image -- gets
    /// the name, and only a range not yet written is.
    ///
    /// # Errors
    ///
    /// [`Error`]: a path the image cannot hold, or a file owned by an id past
    /// a range.
    pub fn add(
        &mut self,
        image: &mut Rootfs,
        pulled: Pulled,
        ranges: &[Range],
    ) -> Result<(), Error> {
        let Pulled {
            name,
            documents,
            config,
            created,
            folded,
            files,
        } = pulled;
        let id = hex_of(&config.0).to_owned();
        let wanted: Vec<Option<Range>> = if ranges.is_empty() {
            vec![None]
        } else {
            ranges.iter().copied().map(Some).collect()
        };
        let mut layers = Vec::with_capacity(wanted.len());
        for range in wanted {
            let layer = layer_id(&folded, range);
            if !self.layers.contains_key(&layer) {
                let mut record = written(image, (&name, &layer), &files, range)?;
                record.created.clone_from(&created);
                self.layers.insert(layer.clone(), record);
            }
            layers.push(layer);
        }
        let known = self.images.entry(id).or_insert_with(|| Image {
            digest: documents
                .first()
                .map(|(digest, _)| digest.clone())
                .unwrap_or_default(),
            names: Vec::new(),
            layers: Vec::new(),
            created,
            config,
            documents: Vec::new(),
            manifest: documents
                .last()
                .map(|(digest, _)| digest.clone())
                .unwrap_or_default(),
        });
        if !known.names.contains(&name) {
            known.names.push(name);
        }
        for layer in layers {
            if !known.layers.contains(&layer) {
                known.layers.push(layer);
            }
        }
        for document in documents {
            if !known
                .documents
                .iter()
                .any(|(digest, _)| *digest == document.0)
            {
                known.documents.push(document);
            }
        }
        Ok(())
    }

    /// Write what Podman reads of the store: the records of its layers and
    /// images, each image's big data, and the locks.
    ///
    /// # Errors
    ///
    /// [`Error::Tree`] for a path the image cannot hold.
    pub fn finish(self, image: &mut Rootfs) -> Result<(), Error> {
        self.records(image)
            .map_err(|error| Error::tree(ID, "writing the store's records", error))
    }

    /// [`Store::finish`], with the tree's own error.
    fn records(self, image: &mut Rootfs) -> Result<(), PathError> {
        for directory in ["", "/overlay", "/overlay-layers", "/overlay-images"] {
            image.directory(&format!("{STORE}{directory}"), 0o700, Owner::ROOT)?;
        }
        image.directory(&format!("{STORE}/overlay/l"), 0o755, Owner::ROOT)?;
        image.put(
            &format!("{STORE}/overlay-layers/layers.json"),
            Entry::file(self.layers_json(), 0o600),
        )?;
        image.put(
            &format!("{STORE}/overlay-images/images.json"),
            Entry::file(self.images_json(), 0o600),
        )?;
        for lock in ["overlay-layers/layers.lock", "overlay-images/images.lock"] {
            image.put(&format!("{STORE}/{lock}"), Entry::file(Vec::new(), 0o644))?;
        }
        for (id, record) in self.images {
            let directory = format!("{STORE}/overlay-images/{id}");
            image.directory(&directory, 0o700, Owner::ROOT)?;
            for (key, bytes) in record.big_data() {
                image.put(
                    &format!("{directory}/{}", big_data_file(&key)),
                    Entry::file(bytes.to_vec(), 0o600),
                )?;
            }
        }
        Ok(())
    }

    /// `layers.json`.
    fn layers_json(&self) -> Vec<u8> {
        let records: Vec<String> = self
            .layers
            .iter()
            .map(|(id, layer)| {
                let mut out = format!("{{\"id\":{}", quoted(id));
                if let Some(created) = &layer.created {
                    let _ = write!(out, ",\"created\":{}", quoted(created));
                }
                let _ = write!(
                    out,
                    ",\"diff-digest\":{},\"diff-size\":{},\"uidset\":{},\"gidset\":{}",
                    quoted(&format!("sha256:{id}")),
                    layer.size,
                    numbers(&layer.uids),
                    numbers(&layer.gids)
                );
                if let Some(range) = layer.range {
                    let map = format!(
                        "[{{\"container_id\":0,\"host_id\":{},\"size\":{}}}]",
                        range.first, range.size
                    );
                    let _ = write!(out, ",\"uidmap\":{map},\"gidmap\":{map}");
                }
                out.push('}');
                out
            })
            .collect();
        format!("[{}]\n", records.join(",")).into_bytes()
    }

    /// `images.json`.
    fn images_json(&self) -> Vec<u8> {
        let records: Vec<String> = self
            .images
            .iter()
            .map(|(id, image)| {
                let big = image.big_data();
                let listed = |each: &dyn Fn(&str, &[u8]) -> String| -> String {
                    big.iter()
                        .map(|(key, bytes)| each(key, bytes))
                        .collect::<Vec<String>>()
                        .join(",")
                };
                let names: Vec<String> = image.names.iter().map(|name| quoted(name)).collect();
                let (top, mapped) = image.layers.split_first().map_or(("", &[][..]), |(top, rest)| (top.as_str(), rest));
                let mut out = format!(
                    "{{\"id\":{},\"digest\":{},\"names\":[{}],\"layer\":{}",
                    quoted(id),
                    quoted(&image.digest),
                    names.join(","),
                    quoted(top)
                );
                if !mapped.is_empty() {
                    let mapped: Vec<String> = mapped.iter().map(|layer| quoted(layer)).collect();
                    let _ = write!(out, ",\"mapped-layers\":[{}]", mapped.join(","));
                }
                let _ = write!(
                    out,
                    ",\"big-data-names\":[{}],\"big-data-sizes\":{{{}}},\"big-data-digests\":{{{}}}",
                    listed(&|key, _| quoted(key)),
                    listed(&|key, bytes| format!("{}:{}", quoted(key), bytes.len())),
                    listed(&|key, _| format!("{}:{}", quoted(key), quoted(&image.digest_of(key))))
                );
                if let Some(created) = &image.created {
                    let _ = write!(out, ",\"created\":{}", quoted(created));
                }
                out.push('}');
                out
            })
            .collect();
        format!("[{}]\n", records.join(",")).into_bytes()
    }
}

impl Image {
    /// Its big data, by key, in the order Podman lists it: the configuration,
    /// each document served for the image, and the image's own manifest under
    /// the name Podman reads it by.
    fn big_data(&self) -> Vec<(String, &[u8])> {
        let mut out = vec![(self.config.0.clone(), self.config.1.as_slice())];
        for (digest, bytes) in &self.documents {
            out.push((format!("manifest-{digest}"), bytes.as_slice()));
        }
        if let Some((_, bytes)) = self
            .documents
            .iter()
            .find(|(digest, _)| *digest == self.manifest)
        {
            out.push(("manifest".to_owned(), bytes.as_slice()));
        }
        out
    }

    /// The digest of what a big data key holds.
    fn digest_of(&self, key: &str) -> String {
        if key == "manifest" {
            return self.manifest.clone();
        }
        key.strip_prefix("manifest-").unwrap_or(key).to_owned()
    }
}

/// A layer's name: the folded tree's, its last eight digits the first id of
/// the range its files are in.
fn layer_id(folded: &str, range: Option<Range>) -> String {
    match range {
        None => folded.to_owned(),
        Some(range) => format!("{}{:08x}", folded.get(..56).unwrap_or(folded), range.first),
    }
}

/// One copy of the image's files, below a layer's `diff`, in a range of ids,
/// with its short name: what its record says of it but when it was made.
fn written(
    image: &mut Rootfs,
    (name, id): (&str, &str),
    files: &[(String, Entry)],
    range: Option<Range>,
) -> Result<Layer, Error> {
    let layer = format!("{STORE}/overlay/{id}");
    let diff = format!("{layer}/diff");
    // A hard link names its file as the image keys it, with no slash first.
    let linked = diff.trim_start_matches('/');
    let mut record = Layer {
        created: None,
        size: 0,
        uids: BTreeSet::new(),
        gids: BTreeSet::new(),
        range,
    };
    // Where the range puts an id of the image's, or why it cannot.
    let shifted = |path: &str, id: u32| -> Result<u32, Error> {
        let Some(range) = range else {
            return Ok(id);
        };
        if id >= range.size {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the image {name} gives /{path} to the id {id}, past the {} ids a container \
                     is given: an image whose ids are that large cannot run in a user namespace \
                     of its own",
                    range.size
                ),
            });
        }
        Ok(range.first + id)
    };
    let tree = |error| Error::tree(ID, format!("writing the image {name}"), error);
    image.directory(&layer, 0o700, Owner::ROOT).map_err(tree)?;
    // The image's own top directory, where its layers say what it is; a
    // directory root owns, readable by all, where they do not.
    let root = files
        .iter()
        .find(|(path, _)| path.is_empty())
        .map_or_else(|| Entry::directory(0o755), |(_, entry)| entry.clone());
    // Every other name of a file after the file: a hard link names what is
    // already there, and its name may sort before its file's.
    let named = |(path, entry): &&(String, Entry)| {
        !path.is_empty() && !matches!(entry.content, Content::HardLink(_))
    };
    let linking = |(_, entry): &&(String, Entry)| matches!(entry.content, Content::HardLink(_));
    let ordered = files
        .iter()
        .filter(named)
        .chain(files.iter().filter(linking))
        .map(|(path, entry)| (path.clone(), entry.clone()));
    // A directory a layer did not write out is still the image's, its
    // root's: made here, in the range, rather than by the tree, which would
    // give it to the machine's root -- whom a container in a range of its own
    // sees as nobody.
    let listed: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    let mut made: BTreeSet<String> = BTreeSet::new();
    for (path, entry) in std::iter::once((String::new(), root)).chain(ordered) {
        for (at, _) in path.match_indices('/') {
            let above = &path[..at];
            if !listed.contains(above) && made.insert(above.to_owned()) {
                let owner = shifted(above, 0)?;
                image
                    .put(
                        &format!("{diff}/{above}"),
                        Entry::directory(0o755).owned_by(Owner::user(owner, owner)),
                    )
                    .map_err(tree)?;
            }
        }
        let mut entry = entry;
        record.uids.insert(entry.owner.uid);
        record.gids.insert(entry.owner.gid);
        entry.owner = Owner::user(
            shifted(&path, entry.owner.uid)?,
            shifted(&path, entry.owner.gid)?,
        );
        match &mut entry.content {
            Content::File(bytes) => record.size += bytes.len() as u64,
            Content::HardLink(target) => *target = format!("{linked}/{target}"),
            Content::Directory | Content::Symlink(_) => {}
        }
        let at = if path.is_empty() {
            diff.clone()
        } else {
            format!("{diff}/{path}")
        };
        image.put(&at, entry).map_err(tree)?;
    }
    let short = short_name(id);
    image
        .put(&format!("{layer}/link"), Entry::file(short.clone(), 0o644))
        .map_err(tree)?;
    image
        .link(
            &format!("{STORE}/overlay/l/{short}"),
            &format!("../{id}/diff"),
        )
        .map_err(tree)?;
    Ok(record)
}

/// The short name of a layer: as Podman makes one, 26 characters of base 32
/// -- of the layer's name rather than of chance, so that two builds write
/// the same store. Of the name's last sixteen bytes, which hold the range:
/// two copies of one image differ there and nowhere else.
fn short_name(id: &str) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bytes: Vec<u8> = (0..id.len() / 2)
        .filter_map(|at| u8::from_str_radix(id.get(at * 2..at * 2 + 2)?, 16).ok())
        .collect();
    let mut out = String::with_capacity(SHORT);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in &bytes[bytes.len().saturating_sub(16)..] {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    // The last three bits, as base 32 ends: in a character of their own.
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The file a big data key is kept in: the key itself where it is made of
/// lower-case letters, digits and dots, and otherwise `=` and the key in
/// base 64 -- as Podman names them.
fn big_data_file(key: &str) -> String {
    let plain = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte == b'.' || byte.is_ascii_digit() || byte.is_ascii_lowercase());
    if plain {
        return key.to_owned();
    }
    format!("={}", base64(key.as_bytes()))
}

/// Standard base 64, padded.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let joined = chunk.iter().enumerate().fold(0u32, |all, (at, byte)| {
            all | (u32::from(*byte) << (16 - 8 * at))
        });
        for at in 0..4 {
            if at <= chunk.len() {
                out.push(char::from(
                    ALPHABET[((joined >> (18 - 6 * at)) & 63) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A digest's hexadecimal part.
fn hex_of(digest: &str) -> &str {
    digest.split_once(':').map_or(digest, |(_, hex)| hex)
}

/// A JSON string.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(control));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// A JSON list of numbers.
fn numbers(set: &BTreeSet<u32>) -> String {
    let all: Vec<String> = set.iter().map(ToString::to_string).collect();
    format!("[{}]", all.join(","))
}

#[cfg(test)]
mod tests {
    //! The store as Podman reads it: what each file says, and where. That
    //! Podman reads it is the oracle's (`tests/containers.rs`).

    use std::collections::BTreeMap;

    use atomos_modulekit::Rootfs;
    use atomos_modulekit::images::Pulled;
    use atomos_modulekit::rootfs::{Content, Entry, Owner};

    use super::{Range, STORE, Store, base64, big_data_file, short_name};

    /// What an image's configuration folds to, its last eight digits other
    /// than a range's.
    const FOLDED: &str = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a5e5e5e5e";

    /// A small image: a program with another name, sorting before it, and a
    /// file another account's group owns.
    fn pulled(name: &str) -> Pulled {
        let linked = Entry {
            content: Content::HardLink("bin/sh".to_owned()),
            mode: 0o755,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        };
        Pulled {
            name: name.to_owned(),
            documents: vec![
                ("sha256:aa".to_owned(), b"an index".to_vec()),
                ("sha256:bb".to_owned(), b"a manifest".to_vec()),
            ],
            config: ("sha256:cc".to_owned(), b"{}".to_vec()),
            created: Some("2026-10-21T00:00:00Z".to_owned()),
            folded: FOLDED.to_owned(),
            files: vec![
                ("bin".to_owned(), Entry::directory(0o755)),
                ("bin/also".to_owned(), linked),
                ("bin/sh".to_owned(), Entry::file(b"#!".to_vec(), 0o755)),
                ("etc".to_owned(), Entry::directory(0o755)),
                (
                    "etc/shadow".to_owned(),
                    Entry::file(b"root:*:".to_vec(), 0o640).owned_by(Owner::user(0, 42)),
                ),
            ],
        }
    }

    /// A store of the image, in the ranges given, with each reference.
    fn stored(names: &[(&str, &[Range])]) -> Rootfs {
        let mut image = Rootfs::new();
        let mut store = Store::new();
        for (name, ranges) in names {
            store.add(&mut image, pulled(name), ranges).expect("added");
        }
        store.finish(&mut image).expect("finished");
        image
    }

    fn text(image: &Rootfs, path: &str) -> String {
        String::from_utf8(image.read(path).expect("written").to_vec()).expect("text")
    }

    const RANGE: Range = Range {
        first: 0x0010_0000,
        size: 65_536,
    };

    #[test]
    fn the_layer_is_recorded_with_its_size_its_ids_and_its_range() {
        let image = stored(&[("docker.io/library/a:1", &[RANGE])]);
        let layer = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a00100000";
        assert_eq!(
            text(&image, &format!("{STORE}/overlay-layers/layers.json")),
            format!(
                "[{{\"id\":\"{layer}\",\"created\":\"2026-10-21T00:00:00Z\",\
                 \"diff-digest\":\"sha256:{layer}\",\"diff-size\":9,\"uidset\":[0],\
                 \"gidset\":[0,42],\"uidmap\":[{{\"container_id\":0,\"host_id\":1048576,\
                 \"size\":65536}}],\"gidmap\":[{{\"container_id\":0,\"host_id\":1048576,\
                 \"size\":65536}}]}}]\n"
            )
        );
    }

    #[test]
    fn the_image_is_recorded_with_its_big_data_and_every_name() {
        // Two references to one image: one record, two names.
        let image = stored(&[
            ("docker.io/library/a:1", &[RANGE]),
            ("docker.io/library/a:one", &[RANGE]),
        ]);
        let layer = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a00100000";
        assert_eq!(
            text(&image, &format!("{STORE}/overlay-images/images.json")),
            format!(
                "[{{\"id\":\"cc\",\"digest\":\"sha256:aa\",\
                 \"names\":[\"docker.io/library/a:1\",\"docker.io/library/a:one\"],\
                 \"layer\":\"{layer}\",\"big-data-names\":[\"sha256:cc\",\
                 \"manifest-sha256:aa\",\"manifest-sha256:bb\",\"manifest\"],\
                 \"big-data-sizes\":{{\"sha256:cc\":2,\"manifest-sha256:aa\":8,\
                 \"manifest-sha256:bb\":10,\"manifest\":10}},\"big-data-digests\":{{\
                 \"sha256:cc\":\"sha256:cc\",\"manifest-sha256:aa\":\"sha256:aa\",\
                 \"manifest-sha256:bb\":\"sha256:bb\",\"manifest\":\"sha256:bb\"}},\
                 \"created\":\"2026-10-21T00:00:00Z\"}}]\n"
            )
        );
        // Each piece of big data, in the file Podman looks for it in.
        for (file, contents) in [
            ("manifest", "a manifest"),
            (&format!("={}", base64(b"sha256:cc"))[..], "{}"),
            (
                &format!("={}", base64(b"manifest-sha256:aa"))[..],
                "an index",
            ),
        ] {
            assert_eq!(
                text(&image, &format!("{STORE}/overlay-images/cc/{file}")),
                contents
            );
        }
    }

    #[test]
    fn the_files_are_in_the_range_and_a_link_names_its_own_copy() {
        let other = Range {
            first: 0x0011_0000,
            size: 65_536,
        };
        let image = stored(&[("docker.io/library/a:1", &[RANGE, other])]);
        let images = text(&image, &format!("{STORE}/overlay-images/images.json"));
        let second = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a00110000";
        assert!(
            images.contains(&format!("\"mapped-layers\":[\"{second}\"]")),
            "{images}"
        );
        let diff = format!("{STORE}/overlay/{second}/diff");
        let shadow = image.entry(&format!("{diff}/etc/shadow")).expect("there");
        assert_eq!(shadow.owner, Owner::user(0x0011_0000, 0x0011_0000 + 42));
        // A hard link names its file as the tree keys it, with no slash first.
        assert_eq!(
            image
                .entry(&format!("{diff}/bin/also"))
                .map(|entry| &entry.content),
            Some(&Content::HardLink(format!(
                "{}/bin/sh",
                diff.trim_start_matches('/')
            )))
        );
        let root = image.entry(&diff).expect("the image's top");
        assert_eq!(root.owner, Owner::user(0x0011_0000, 0x0011_0000));
    }

    #[test]
    fn each_copy_has_a_short_name_of_its_own() {
        // The two names differ in their last eight digits alone, and the
        // short name is what an overlay mount is given: one name for two
        // copies ran the second container from the first's files.
        let image = stored(&[(
            "docker.io/library/a:1",
            &[
                RANGE,
                Range {
                    first: RANGE.first + 0x1_0000,
                    size: 65_536,
                },
            ],
        )]);
        let mut shorts = Vec::new();
        for range in ["00100000", "00110000"] {
            let layer = format!("{}{range}", &FOLDED[..56]);
            let short = text(&image, &format!("{STORE}/overlay/{layer}/link"));
            assert_eq!(short.len(), 26);
            assert!(
                short
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
            );
            assert_eq!(
                image
                    .entry(&format!("{STORE}/overlay/l/{short}"))
                    .map(|entry| &entry.content),
                Some(&Content::Symlink(format!("../{layer}/diff")))
            );
            shorts.push(short);
        }
        assert_ne!(shorts[0], shorts[1]);
        assert_eq!(short_name(&format!("{}00100000", &FOLDED[..56])), shorts[0]);
    }

    #[test]
    fn a_directory_no_layer_wrote_out_is_the_ranges_root_s() {
        // A layer may name a file and not the directory it is in; the tree
        // would make that directory the machine's root's.
        let mut pulled = pulled("docker.io/library/a:1");
        pulled.files.push((
            "opt/tool/run".to_owned(),
            Entry::file(b"#!".to_vec(), 0o755),
        ));
        let mut image = Rootfs::new();
        let mut store = Store::new();
        store.add(&mut image, pulled, &[RANGE]).expect("added");
        let diff = format!("{STORE}/overlay/{}{:08x}/diff", &FOLDED[..56], RANGE.first);
        for directory in ["opt", "opt/tool"] {
            let made = image.entry(&format!("{diff}/{directory}")).expect("made");
            assert_eq!(made.content, Content::Directory, "{directory}");
            assert_eq!(
                made.owner,
                Owner::user(RANGE.first, RANGE.first),
                "{directory}"
            );
        }
    }

    #[test]
    fn an_id_past_the_range_is_refused_with_its_path() {
        let mut image = Rootfs::new();
        let mut pulled = pulled("docker.io/library/a:1");
        pulled.files.push((
            "etc/far".to_owned(),
            Entry::file(Vec::new(), 0o644).owned_by(Owner::user(70_000, 0)),
        ));
        let Err(error) = Store::new().add(&mut image, pulled, &[RANGE]) else {
            panic!("an id past the range was taken");
        };
        let said = error.to_string();
        assert!(
            said.contains("/etc/far") && said.contains("70000"),
            "{said}"
        );
    }

    #[test]
    fn without_a_range_the_files_are_as_the_image_owns_them() {
        let image = stored(&[("docker.io/library/a:1", &[])]);
        let diff = format!("{STORE}/overlay/{FOLDED}/diff");
        let shadow = image.entry(&format!("{diff}/etc/shadow")).expect("there");
        assert_eq!(shadow.owner, Owner::user(0, 42));
        let layers = text(&image, &format!("{STORE}/overlay-layers/layers.json"));
        assert!(!layers.contains("uidmap"), "{layers}");
    }

    #[test]
    fn a_key_of_plain_characters_is_its_own_file_name_and_any_other_is_encoded() {
        assert_eq!(big_data_file("manifest"), "manifest");
        assert_eq!(big_data_file("v1.2"), "v1.2");
        assert_eq!(
            big_data_file("sha256:ab"),
            format!("={}", base64(b"sha256:ab"))
        );
        assert_eq!(
            big_data_file("Manifest"),
            format!("={}", base64(b"Manifest"))
        );
    }

    #[test]
    fn base_64_is_rfc_4648_s() {
        // RFC 4648's own test vectors.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain:?}");
        }
    }
}
