// SPDX-License-Identifier: Apache-2.0

//! The local images a build of a cluster's member takes (Q-709,
//! D-20261226-2106; CONTRIBUTING §15.22).
//!
//! A workload whose image is a local one names it by the name and tag the
//! container tool of the computer that builds knows it by (`local_image`).
//! A build of a machine of the cluster that runs the workload takes each
//! such image from Podman, else Docker ([`atomos_engine::local_image`]),
//! keeps its blobs in the build's cache by their digests, and says what it
//! took: the image's digest, its ID as the tool shows it, when it was made
//! and which tool gave it. A missing tool or image stops the build there,
//! before anything takes minutes, naming the command that makes the image.
//! A build of a machine that runs no such workload looks for neither tool.
//! An image several members run is taken once per invocation: each member
//! after the first is given what the first took, its blobs marked used in
//! the cache they share, and the tool is not asked again ([`Taking`]).

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use anyhow::{Context as _, Error};
use atomos_config::schema::Config;
use atomos_engine::local_image::{self, Taken, Tools};
use atomos_engine::store::{Cache, Unstored};
use atomos_oci::local::Name;
use atomos_output::{Route, Summary};

/// An image taken, for the workload that runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Took {
    /// The workload's name.
    pub(crate) workload: String,
    /// What was taken.
    pub(crate) taken: Taken,
}

/// The local images an invocation took, by the name each was asked for by,
/// with what the cache could not keep of each, and the tools it took them
/// from.
///
/// Every member of a cluster that runs a workload of a local image builds
/// with the same cache: the first build takes the image, and each after it
/// is given what the first took. Two takes could give two images -- the
/// tool's name may be moved to another image between them -- and a cluster
/// whose members ran two images under one name would be two clusters.
#[derive(Debug)]
pub(crate) struct Taking {
    /// The tools the images are taken from.
    tools: Tools,
    /// What was taken, by name, with what the cache did not keep of it.
    taken: Mutex<BTreeMap<String, (Taken, Vec<Unstored>)>>,
}

/// The invocation's one [`Taking`], from the tools where Debian installs
/// them, which every build of it shares.
pub(crate) fn shared() -> &'static Taking {
    static SHARED: OnceLock<Taking> = OnceLock::new();
    SHARED.get_or_init(|| Taking::with(Tools::installed()))
}

impl Taking {
    /// Nothing taken yet, from `tools`.
    pub(crate) fn with(tools: Tools) -> Self {
        Self {
            tools,
            taken: Mutex::default(),
        }
    }

    /// Every local image the cluster `config`'s machine is a member of
    /// runs, taken into `cache` -- or given as the invocation took it
    /// before, each of its blobs marked used in `cache` -- each a step of
    /// `route`; and what the cache could not keep of them, which the build
    /// says among what it did not keep of its own.
    ///
    /// # Errors
    ///
    /// The first image that could not be taken, naming its workload.
    pub(crate) fn taken(
        &self,
        config: &Config,
        cache: &Cache,
        route: &Route,
    ) -> Result<(Vec<Took>, Vec<Unstored>), Error> {
        let mut took = Vec::new();
        let mut unkept = Vec::new();
        let images = config
            .cluster
            .iter()
            .flat_map(|cluster| &cluster.local_images);
        // Held while each image is taken: a second build asking for the
        // same name waits for the first one's take, and asks no tool.
        let mut memo = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        for image in images {
            let name = Name::read(&image.name)
                .with_context(|| format!("the workload {}'s local image", image.workload))?;
            let (taken, lost) = if let Some((taken, lost)) = memo.get(name.as_str()) {
                for digest in &taken.blobs {
                    cache.marks_used(digest);
                }
                (taken.clone(), lost.clone())
            } else {
                let mut lost = Vec::new();
                let taken = route.step(
                    format!(
                        "Take the local image {name} of the workload {}",
                        image.workload
                    ),
                    || {
                        local_image::take(&name, &self.tools, cache, &mut lost).with_context(|| {
                            format!("the workload {}'s local image", image.workload)
                        })
                    },
                )?;
                memo.insert(name.as_str().to_owned(), (taken.clone(), lost.clone()));
                (taken, lost)
            };
            unkept.extend(lost);
            took.push(Took {
                workload: image.workload.clone(),
                taken,
            });
        }
        Ok((took, unkept))
    }
}

/// What a build says of the local images it took, in its summary: each by
/// its workload, with its name, the tool that gave it, its digest, its ID as
/// the tool shows it, and when it was made.
pub(crate) fn told(took: &[Took], summary: &mut Summary) {
    if took.is_empty() {
        return;
    }
    summary.section("Local images taken");
    for Took { workload, taken } in took {
        let id = taken.saved.configuration.encoded();
        summary.row([
            workload.clone(),
            format!(
                "{} from {}: {}, its ID {}, {}",
                taken.name,
                taken.tool,
                taken.saved.manifest,
                &id[..id.len().min(12)],
                taken.saved.created.as_deref().map_or_else(
                    || "with no date of its making".to_owned(),
                    |created| { format!("made {created}") }
                )
            ),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_engine::local_image::{Taken, Tool, Tools};
    use atomos_engine::store::Cache;
    use atomos_oci::digest::Digest;
    use atomos_oci::local::{Name, Saved};
    use atomos_output::{Output, Summary};
    use atomos_testkit::timeout::Timeout;

    use super::{Taking, Took, told};

    /// The member `member` of the fixture cluster of three servers
    /// (`data/machines/cluster`), its project running `workloads` besides.
    fn a_member_running(member: &str, workloads: &str) -> atomos_config::schema::Config {
        let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/cluster");
        let text = |file: &str| {
            std::fs::read_to_string(at.join(file))
                .expect("the fixture")
                .replace("updates:\n  reachable_from: [lab]\n", "")
        };
        let mut project = atomos_config::project::read(
            "atomos.project.yaml",
            &format!("{}{workloads}", text("atomos.project.yaml")),
        )
        .expect("reads");
        let mut files = Vec::new();
        for (index, entry) in project.machines.iter().enumerate() {
            let file = entry.file();
            let machine = atomos_config::project::image(&file, &text(&file)).expect("the machine");
            files.push((index, file, machine));
        }
        atomos_config::recommended::fill(&mut project, "atomos.project.yaml", &mut files)
            .expect("filled");
        let read = files
            .into_iter()
            .map(|(index, path, file)| (&project.machines[index], path, file))
            .collect();
        atomos_config::project::assemble_every(&project, "atomos.project.yaml", read)
            .expect("assembles")
            .into_iter()
            .find_map(|(entry, _, config)| (entry.name.value == member).then_some(config))
            .expect("there")
    }

    /// The digest of `bytes`, as an image names it.
    fn named(bytes: &[u8]) -> String {
        format!(
            "sha256:{}",
            hex::encode(atomos_cryptography::digest::content(bytes))
        )
    }

    /// A ustar archive of `members`, each a file with its bytes.
    fn tar(members: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, bytes) in members {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(b"0000644\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[156] = b'0';
            header[257..265].copy_from_slice(b"ustar\x0000");
            header[148..156].fill(b' ');
            let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(bytes);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    /// An image of one layer for the machine, as Podman saves it, and its
    /// manifest's digest.
    fn archive() -> (Vec<u8>, String) {
        let layer = b"a layer".to_vec();
        let configuration =
            br#"{"architecture":"amd64","os":"linux","created":"2026-12-27T21:11:00Z"}"#.to_vec();
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}]}}"#,
            named(&configuration),
            configuration.len(),
            named(&layer),
            layer.len()
        )
        .into_bytes();
        let index = format!(
            r#"{{"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{}}}]}}"#,
            named(&manifest),
            manifest.len()
        )
        .into_bytes();
        let blob = |bytes: &[u8]| {
            (
                format!("blobs/sha256/{}", &named(bytes)[7..]),
                bytes.to_vec(),
            )
        };
        let digest = named(&manifest);
        (
            tar(&[
                blob(&configuration),
                blob(&layer),
                blob(&manifest),
                ("index.json".to_owned(), index),
                (
                    "oci-layout".to_owned(),
                    br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
                ),
            ]),
            digest,
        )
    }

    /// A stand-in Podman in `directory` answering by `body`, which writes
    /// down what it was asked, and no Docker.
    fn podman(directory: &Path, body: &str) -> Tools {
        let path = directory.join("podman");
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n{body}\n",
                directory.join("asked").display()
            ),
            0o755,
        );
        Tools {
            podman: path,
            docker: directory.join("docker"),
            asking: Timeout::Start.duration(),
            saving: Timeout::Start.duration(),
        }
    }

    /// What the stand-in was asked.
    fn asked(directory: &Path) -> String {
        std::fs::read_to_string(directory.join("asked")).unwrap_or_default()
    }

    const SHOP: &str = "domain: bench.example.org\nworkloads:\n  - name: shop\n    local_image: localhost/shop:1.4\n    \
                        minimum_replicas: 2\n    maximum_replicas: 2\n    memory: 512MiB\n";

    /// Requirement: Q-709, a build of a member of the cluster that runs a
    /// workload of a local image takes the image, for that workload, from
    /// the tool; one of a machine whose cluster runs none asks no tool.
    /// Technique: partition of what the cluster runs, with a stand-in
    /// Podman. Oracle: the image's digest, and what the stand-in was asked.
    #[test]
    fn a_member_takes_each_local_image_its_cluster_runs_and_none_else() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let (bytes, digest) = archive();
        let file: PathBuf = directory.path().join("image.tar");
        std::fs::write(&file, bytes).expect("the archive");
        let tools = podman(
            directory.path(),
            &format!(
                "case \"$1 $2\" in\n  'image exists') exit 0 ;;\nesac\nexec cat '{}'",
                file.display()
            ),
        );
        let route = Output::new(false).route("Build");

        let none = a_member_running("node1", "");
        let taking = Taking::with(tools);
        let (took, unkept) = taking.taken(&none, &Cache::none(), &route).expect("taken");
        assert_eq!((took, unkept.len()), (Vec::new(), 0));
        assert_eq!(asked(directory.path()), "");

        let config = a_member_running("node1", SHOP);
        let (took, unkept) = taking
            .taken(&config, &Cache::none(), &route)
            .expect("taken");
        assert_eq!(unkept.len(), 0, "{unkept:?}");
        assert_eq!(took.len(), 1);
        assert_eq!(took[0].workload, "shop");
        assert_eq!(took[0].taken.tool, Tool::Podman);
        assert_eq!(took[0].taken.saved.manifest.to_string(), digest);
        assert_eq!(
            asked(directory.path()),
            "image exists -- localhost/shop:1.4\nsave --format oci-archive -- localhost/shop:1.4\n"
        );
    }

    /// Requirement: an image the tool does not hold stops the build, naming
    /// the workload whose image it is. Technique: fault injection, a
    /// stand-in Podman that holds nothing. Oracle: the error's words.
    #[test]
    fn an_image_not_there_stops_the_build_naming_its_workload() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let tools = podman(directory.path(), "exit 1");
        let config = a_member_running("node1", SHOP);
        let refused = Taking::with(tools)
            .taken(&config, &Cache::none(), &Output::new(false).route("Build"))
            .expect_err("not there");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.starts_with("the workload shop's local image: Podman does not hold the image"),
            "{said}"
        );
    }

    /// Requirement: the review's finding 4 (2026-12-28), an image several
    /// members of a cluster run is taken once per invocation: each member
    /// after the first is given what the first took, with what the cache
    /// could not keep of it, and the tool is not asked again; another
    /// invocation asks it anew. Technique: example-based, two members of
    /// one invocation and a member of a second, the cache's blobs made
    /// read-only so that what it did not keep is said. Oracle: what the
    /// stand-in was asked, and what each member was given.
    #[test]
    fn an_image_two_members_run_is_taken_once_per_invocation() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::TempDir::new().expect("a directory");
        let (bytes, _) = archive();
        let file: PathBuf = directory.path().join("image.tar");
        std::fs::write(&file, bytes).expect("the archive");
        let tools = podman(
            directory.path(),
            &format!(
                "case \"$1 $2\" in\n  'image exists') exit 0 ;;\nesac\nexec cat '{}'",
                file.display()
            ),
        );
        let cache = Cache::at(directory.path().join("cache")).expect("a cache");
        let blobs = directory.path().join("cache/blobs");
        std::fs::create_dir_all(&blobs).expect("its place");
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let route = Output::new(false).route("Build");
        let taking = Taking::with(tools.clone());
        let first = taking.taken(&a_member_running("node1", SHOP), &cache, &route);
        let second = taking.taken(&a_member_running("node2", SHOP), &cache, &route);
        let once = "image exists -- localhost/shop:1.4\nsave --format oci-archive -- \
                    localhost/shop:1.4\n";
        let asked_once = asked(directory.path());
        let anew = Taking::with(tools).taken(&a_member_running("node3", SHOP), &cache, &route);
        let asked_anew = asked(directory.path());
        std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700))
            .expect("its own again, to be removed");
        let (first, second, anew) = (
            first.expect("taken"),
            second.expect("given"),
            anew.expect("taken"),
        );
        assert_eq!(asked_once, once);
        assert_eq!(asked_anew, once.repeat(2));
        assert_eq!(first.0.len(), 1);
        assert_eq!(first.0[0].taken.blobs.len(), 3, "{:?}", first.0);
        assert_eq!(first.1.len(), 3, "the three blobs not kept: {:?}", first.1);
        assert_eq!(second, first);
        assert_eq!(anew, first);
    }

    /// A digest of `byte` repeated.
    fn digest(byte: char) -> Digest {
        Digest::read(&format!("sha256:{}", byte.to_string().repeat(64))).expect("a digest")
    }

    /// Requirement: Q-709 and the brief's "the build says which image it
    /// took, by digest and by the date it was made". Technique: example-
    /// based, an image with its date and one without. Oracle: the rows as
    /// the summary is to hold them.
    #[test]
    fn a_taken_image_is_said_by_its_digest_its_id_and_when_it_was_made() {
        let took = |created: Option<&str>| Took {
            workload: "shop".to_owned(),
            taken: Taken {
                tool: Tool::Podman,
                name: Name::read("localhost/shop:1.4").expect("a name"),
                saved: Saved {
                    manifest: digest('a'),
                    index: None,
                    configuration: digest('b'),
                    created: created.map(str::to_owned),
                    layers: 1,
                    size: 10,
                },
                blobs: Vec::new(),
            },
        };
        let mut summary = Summary::new("Build complete");
        told(
            &[took(Some("2026-12-27T21:11:00Z")), took(None)],
            &mut summary,
        );
        let mut nothing = Summary::new("Build complete");
        told(&[], &mut nothing);
        assert_eq!(nothing, Summary::new("Build complete"));
        let mut wanted = Summary::new("Build complete");
        wanted.section("Local images taken");
        wanted.row([
            "shop".to_owned(),
            format!(
                "localhost/shop:1.4 from Podman: {}, its ID bbbbbbbbbbbb, made \
                 2026-12-27T21:11:00Z",
                digest('a')
            ),
        ]);
        wanted.row([
            "shop".to_owned(),
            format!(
                "localhost/shop:1.4 from Podman: {}, its ID bbbbbbbbbbbb, with no date of its \
                 making",
                digest('a')
            ),
        ]);
        assert_eq!(summary, wanted);
    }
}
