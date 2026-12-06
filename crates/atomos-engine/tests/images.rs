// SPDX-License-Identifier: Apache-2.0

//! The container images a build's steps write (Q-142, Q-260).
//!
//! What has to hold: an image named by digest whose parts the cache holds is
//! had without asking anybody; it reaches the step folded, as the base image
//! is; a step that writes it is kept under what it names and served the
//! second time; and a step that writes an image nobody asked about is
//! neither kept nor served, and says why.

use std::fmt::Write as _;
use std::io::Write as _;

use atomos_engine::images::Fetching;
use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::{Build, Module, Registry, Rootfs, Sources, Step};
use atomos_oci::Digest;

/// A cache directory of its own per test.
struct Workspace(std::path::PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("atomos-images-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn cache(&self) -> Cache {
        Cache::at(&self.0)
            .expect("a usable cache")
            .on("sha256:the-stand-in-base")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A digest, as a registry writes one.
fn digest(bytes: &[u8]) -> String {
    let mut out = "sha256:".to_owned();
    for byte in atomos_engine::keys::digest(bytes) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A layer: these files, and these names taken away.
fn layer(files: &[(&str, &[u8])], gone: &[&str]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut add = |path: &str, contents: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(contents.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, path, contents).expect("added");
    };
    for (path, contents) in files {
        add(path, contents);
    }
    for path in gone {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        let marker = if directory.is_empty() {
            format!(".wh.{name}")
        } else {
            format!("{directory}/.wh.{name}")
        };
        add(&marker, b"");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar.into_inner().expect("a tar"))
        .expect("compressed");
    gzip.finish().expect("compressed")
}

/// An image whose parts are kept in a cache, named by the digest of its
/// manifest: two layers, the second taking a file of the first away. `says`
/// is what its one file says, so two images can differ.
fn kept_image(cache: &Cache, says: &str) -> String {
    let layers = [
        layer(&[("etc/says", says.as_bytes()), ("etc/gone", b"x")], &[]),
        layer(&[], &["etc/gone"]),
    ];
    let config = br#"{"architecture":"amd64","os":"linux","created":"2026-10-21T00:00:00Z","config":{},"rootfs":{"type":"layers","diff_ids":[]}}"#.to_vec();
    let descriptors: Vec<String> = layers
        .iter()
        .map(|bytes| {
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":{}}}"#,
                digest(bytes),
                bytes.len()
            )
        })
        .collect();
    let manifest = format!(
        r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{}]}}"#,
        digest(&config),
        config.len(),
        descriptors.join(",")
    )
    .into_bytes();
    for bytes in layers.iter().chain([&config, &manifest]) {
        let wanted = Digest::parse(&digest(bytes)).expect("a digest");
        cache.keep_blob(&wanted, bytes).expect("kept");
    }
    format!("atomos.invalid/kept@{}", digest(&manifest))
}

#[test]
fn an_image_named_by_digest_and_kept_is_had_without_asking_and_comes_folded() {
    let workspace = Workspace::new("kept");
    let cache = workspace.cache();
    let reference = kept_image(&cache, "hello");
    let fetching = Fetching::asked([reference.clone()], &cache).expect("nobody asked");
    let manifest = reference.split_once('@').expect("by digest").1.to_owned();
    assert_eq!(
        fetching.named(),
        [(reference.clone(), manifest.clone(), manifest)]
    );
    let pulled = atomos_modulekit::images::Images::pulled(&fetching, &reference).expect("had");
    assert_eq!(pulled.name, reference);
    assert_eq!(pulled.created.as_deref(), Some("2026-10-21T00:00:00Z"));
    let files: Vec<&str> = pulled.files.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        files,
        ["etc/says"],
        "the file the second layer took away is gone"
    );
    assert_eq!(pulled.folded.len(), 64);
    assert_eq!(fetching.unkept(), Vec::new(), "everything kept");
}

#[test]
fn what_a_step_is_kept_under_is_what_its_images_name() {
    let workspace = Workspace::new("state");
    let cache = workspace.cache();
    let one = kept_image(&cache, "one");
    let other = kept_image(&cache, "other");
    let fetching = Fetching::asked([one.clone(), other.clone()], &cache).expect("asked");
    let first = fetching
        .state(std::slice::from_ref(&one))
        .expect("asked about");
    assert_ne!(Some(first), fetching.state(std::slice::from_ref(&other)));
    assert_ne!(Some(first), fetching.state(&[one.clone(), other]));
    assert_eq!(fetching.state(&["atomos.invalid/never".to_owned()]), None);
}

/// A module whose one step writes an image's file into the tree, or -- for
/// `reads` false -- only says it writes the image.
struct Pulls {
    reference: String,
    reads: bool,
}

impl Module for Pulls {
    fn id(&self) -> &'static str {
        "pulls"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(vec![
            Step::new(
                "pulls",
                "write the image",
                atomos_modulekit::Limit::minutes(1),
            )
            .with("image", &self.reference)
            .pulling(&self.reference)
            .reads_nothing()
            .writes(atomos_modulekit::Place::path("/etc/says")),
        ])
    }
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        if !self.reads {
            return Ok(());
        }
        let pulled = build.images.pulled(&step.pulls[0]).map_err(|problem| {
            atomos_modulekit::Error::Unsupported {
                module: "pulls",
                problem,
            }
        })?;
        let says = pulled
            .files
            .into_iter()
            .find_map(|(path, entry)| match (path.as_str(), entry.content) {
                ("etc/says", Content::File(bytes)) => Some(bytes),
                _ => None,
            })
            .expect("the image's file");
        build
            .image
            .write("/etc/says", &says, 0o644)
            .map_err(|source| atomos_modulekit::Error::tree("pulls", "writing", source))
    }
}

/// Build the one step, with the images asked about or not.
fn built(module: Pulls, cache: &Cache, images: Option<&Fetching<'_>>) -> (run::Report, Rootfs) {
    let mut registry = Registry::new();
    registry.add(Box::new(module)).expect("registers");
    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    assert_eq!(plan.pulls().len(), 1);
    let catalogue = atomos_engine::index::Catalogue::default();
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Err("no archive".to_owned()) };
    let supplies = run::Supplies {
        catalogue: &catalogue,
        fetch: &fetch,
        images,
        builds: None,
    };
    let mut image = Rootfs::new();
    let report = run::watched(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        (&atomos_modulekit::sandbox::Refusing, Some(&supplies)),
        cache,
        &atomos_engine::progress::Silent,
    )
    .expect("it builds");
    (report, image)
}

#[test]
fn a_step_that_writes_an_image_is_kept_and_served_under_what_it_names() {
    let workspace = Workspace::new("served");
    let cache = workspace.cache();
    let reference = kept_image(&cache, "hello");
    let fetching = Fetching::asked([reference.clone()], &cache).expect("asked");
    let module = || Pulls {
        reference: reference.clone(),
        reads: true,
    };
    let (first, image) = built(module(), &cache, Some(&fetching));
    assert_eq!(first.ran.len(), 1);
    assert!(first.unstored.is_empty(), "{:?}", first.unstored);
    assert_eq!(image.read("/etc/says"), Some(&b"hello"[..]));
    let (second, image) = built(module(), &cache, Some(&fetching));
    assert_eq!(second.reused.len(), 1, "served the second time");
    assert_eq!(image.read("/etc/says"), Some(&b"hello"[..]));
}

#[test]
fn a_step_that_writes_an_image_nobody_asked_about_is_neither_kept_nor_served() {
    let workspace = Workspace::new("unasked");
    let cache = workspace.cache();
    let reference = kept_image(&cache, "hello");
    for _ in 0..2 {
        let (report, _) = built(
            Pulls {
                reference: reference.clone(),
                reads: false,
            },
            &cache,
            None,
        );
        assert_eq!(report.ran.len(), 1, "never served");
        let why = &report.unstored.first().expect("not kept").why;
        assert!(why.contains("did not ask"), "{why}");
    }
}
