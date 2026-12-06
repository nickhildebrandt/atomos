// SPDX-License-Identifier: Apache-2.0

//! The store of container images the build writes (Q-142, Q-177), read by
//! Podman itself.
//!
//! An image is made here, two layers of which the second takes away what the
//! first put there, read and folded as a build folds one, and written into a
//! store as the containers module writes it. Then the store is laid out in a
//! directory of the test's own and given to Podman as a store it reads beside
//! its own -- rootless, with a root, a configuration and a runtime directory
//! of the test's, so that the Podman of whoever runs the test is not touched.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

mod base;

use atomos_modulekit::Rootfs;
use atomos_modulekit::images::Pulled;
use atomos_modulekit::rootfs::{Content, Entry, Owner};
use atomos_modules::containers::{Range, STORE, Store};
use atomos_oci::layer::{self, Allowance, Kind};

/// A layer under construction: a tar, compressed at the end.
struct Layer(tar::Builder<Vec<u8>>);

impl Layer {
    fn new() -> Self {
        Self(tar::Builder::new(Vec::new()))
    }

    fn member(
        mut self,
        path: &str,
        kind: tar::EntryType,
        (mode, uid, gid): (u32, u64, u64),
        (contents, link): (&[u8], &str),
    ) -> Self {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_size(contents.len() as u64);
        if !link.is_empty() {
            header.set_link_name(link).expect("a link");
        }
        header.set_cksum();
        self.0
            .append_data(&mut header, path, contents)
            .expect("added");
        self
    }

    fn directory(self, path: &str) -> Self {
        self.member(path, tar::EntryType::Directory, (0o755, 0, 0), (b"", ""))
    }

    fn file(self, path: &str, contents: &[u8], (mode, uid, gid): (u32, u64, u64)) -> Self {
        self.member(
            path,
            tar::EntryType::Regular,
            (mode, uid, gid),
            (contents, ""),
        )
    }

    fn compressed(self) -> Vec<u8> {
        let tar = self.0.into_inner().expect("a tar");
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&tar).expect("compressed");
        gzip.finish().expect("compressed")
    }
}

/// The program every command in the image is: Debian's `BusyBox`, which is
/// linked statically and so needs nothing else of an image.
const BUSYBOX: &str = "/bin/busybox";

/// The two layers: the first puts a program and some files there, the second
/// takes one away, empties a directory, and changes a file.
fn layers() -> Vec<Vec<u8>> {
    let busybox = std::fs::read(BUSYBOX).expect("BusyBox, linked statically");
    let root = (0o644, 0, 0);
    let first = Layer::new()
        .directory("bin")
        .directory("etc")
        .directory("sbin")
        .directory("var")
        .directory("var/emptied")
        .file("bin/busybox", &busybox, (0o755, 0, 0))
        .member(
            "bin/sh",
            tar::EntryType::Symlink,
            (0o777, 0, 0),
            (b"", "busybox"),
        )
        .member(
            "bin/linked",
            tar::EntryType::Link,
            (0o755, 0, 0),
            (b"", "bin/busybox"),
        )
        .file("etc/gone", b"taken away\n", root)
        .file("etc/kept", b"first\n", root)
        .file("etc/owned", b"another's\n", (0o640, 42, 42))
        .file("sbin/raised", b"#!/bin/sh\n", (0o4755, 0, 0))
        .file("var/emptied/old", b"before\n", root)
        .compressed();
    let second = Layer::new()
        .directory("etc")
        .directory("var/emptied")
        .file("etc/.wh.gone", b"", root)
        .file("etc/kept", b"second\n", root)
        .file("var/emptied/.wh..wh..opq", b"", root)
        .file("var/emptied/new", b"after\n", root)
        .compressed();
    vec![first, second]
}

/// The layers folded as a build folds them, as entries of a tree.
fn folded(layers: &[Vec<u8>]) -> Vec<(String, Entry)> {
    let mut allowance = Allowance::whole();
    let read = layers
        .iter()
        .map(|bytes| layer::read(bytes, &mut allowance).expect("a layer"))
        .collect();
    layer::flatten(read)
        .into_iter()
        .map(|(path, present)| {
            let content = match present.kind {
                Kind::Directory => Content::Directory,
                Kind::File(bytes) => Content::File(bytes),
                Kind::Symlink(target) => Content::Symlink(target),
                Kind::HardLink(target) => Content::HardLink(target),
            };
            let entry = Entry {
                content,
                mode: present.mode,
                owner: Owner::user(present.uid, present.gid),
                xattrs: BTreeMap::new(),
            };
            (path, entry)
        })
        .collect()
}

/// A digest, as a registry writes one.
fn digest(bytes: &[u8]) -> String {
    let mut out = "sha256:".to_owned();
    for byte in atomos_engine::keys::digest(bytes) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The image, as a build hands it to the module.
fn pulled(name: &str) -> Pulled {
    let layers = layers();
    let config = b"{\"architecture\":\"amd64\",\"os\":\"linux\",\"created\":\"2026-10-21T00:00:00Z\",\
                   \"config\":{\"Cmd\":[\"/bin/sh\"]},\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[]}}"
        .to_vec();
    let config_digest = digest(&config);
    let descriptors: Vec<String> = layers
        .iter()
        .map(|bytes| {
            format!(
                "{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\
                 \"digest\":\"{}\",\"size\":{}}}",
                digest(bytes),
                bytes.len()
            )
        })
        .collect();
    let manifest = format!(
        "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\
         \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
         \"digest\":\"{config_digest}\",\"size\":{}}},\"layers\":[{}]}}",
        config.len(),
        descriptors.join(",")
    )
    .into_bytes();
    let folded_name = digest(format!("folded {config_digest}").as_bytes());
    Pulled {
        name: name.to_owned(),
        documents: vec![(digest(&manifest), manifest)],
        config: (config_digest, config),
        created: Some("2026-10-21T00:00:00Z".to_owned()),
        user: String::new(),
        folded: folded_name.trim_start_matches("sha256:").to_owned(),
        files: folded(&layers),
    }
}

/// The store's entries, laid out below a directory as the image would hold
/// them; what the test cannot do as itself -- give a file to another owner,
/// or set its set-user-id bit, which a change of owner clears -- is listed
/// to be done in Podman's user namespace.
fn laid_out(image: &Rootfs, at: &Path) -> Vec<Vec<String>> {
    let prefix = STORE.trim_start_matches('/');
    let mut later = Vec::new();
    for (path, entry) in image.entries() {
        let Some(rest) = path.strip_prefix(prefix) else {
            continue;
        };
        let target = at.join(rest.trim_start_matches('/'));
        match &entry.content {
            Content::Directory => std::fs::create_dir_all(&target).expect("a directory"),
            Content::File(bytes) => std::fs::write(&target, bytes).expect("a file"),
            Content::Symlink(to) => std::os::unix::fs::symlink(to, &target).expect("a link"),
            Content::HardLink(to) => {
                let to = at.join(
                    to.strip_prefix(prefix)
                        .expect("in the store")
                        .trim_start_matches('/'),
                );
                std::fs::hard_link(to, &target).expect("a hard link");
            }
        }
        if matches!(entry.content, Content::Symlink(_) | Content::HardLink(_)) {
            continue;
        }
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(entry.mode))
            .expect("a mode");
        if entry.owner != Owner::ROOT {
            let place = target.display().to_string();
            let owner = format!("{}:{}", entry.owner.uid, entry.owner.gid);
            later.push(vec!["chown".to_owned(), owner, place.clone()]);
            later.push(vec!["chmod".to_owned(), format!("{:o}", entry.mode), place]);
        }
    }
    later
}

/// Podman, with everything it keeps or reads below `at`.
struct Podman {
    at: PathBuf,
}

impl Podman {
    fn new(at: &Path) -> Self {
        for directory in ["home", "config", "data", "run", "tmp", "root", "runroot"] {
            std::fs::create_dir_all(at.join(directory)).expect("a directory");
        }
        std::fs::set_permissions(at.join("run"), std::fs::Permissions::from_mode(0o700))
            .expect("a mode");
        std::fs::write(at.join("storage.conf"), "[storage]\ndriver = \"overlay\"\n")
            .expect("written");
        std::fs::write(
            at.join("containers.conf"),
            "[engine]\nevents_logger = \"none\"\ncgroup_manager = \"cgroupfs\"\n",
        )
        .expect("written");
        Self { at: at.to_owned() }
    }

    /// Podman asked something, with the store as one it reads beside its own:
    /// whether it worked, and what it said.
    fn asked(&self, arguments: &[&str]) -> (bool, String) {
        let at = |name: &str| self.at.join(name).display().to_string();
        let out = Command::new("podman")
            .arg(format!("--root={}", at("root")))
            .arg(format!("--runroot={}", at("runroot")))
            .arg(format!("--tmpdir={}", at("tmp")))
            .arg(format!(
                "--storage-opt=additionalimagestore={}",
                at("store")
            ))
            .args(arguments)
            .env("HOME", at("home"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("XDG_DATA_HOME", at("data"))
            .env("XDG_RUNTIME_DIR", at("run"))
            .env("CONTAINERS_CONF", at("containers.conf"))
            .env("CONTAINERS_STORAGE_CONF", at("storage.conf"))
            .stdin(std::process::Stdio::null())
            .output()
            .expect("podman runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr),
        )
    }
}

impl Drop for Podman {
    /// Everything it made taken away. The process that holds its user
    /// namespace is stopped first -- by the number it wrote down -- so that
    /// the namespace its files are removed in holds none of its mounts; then
    /// the files its user namespace owns, from inside a new one, whose
    /// process is stopped in turn; then the rest, as the test's own.
    fn drop(&mut self) {
        let stop = |at: &Path| {
            if let Ok(pid) = std::fs::read_to_string(at.join("run/libpod/tmp/pause.pid")) {
                let _ = Command::new("kill").arg(pid.trim()).status();
            }
        };
        stop(&self.at);
        let store = self.at.join("store").display().to_string();
        let root = self.at.join("root").display().to_string();
        let _ = self.asked(&["unshare", "rm", "-rf", "--", &store, &root]);
        stop(&self.at);
        let _ = std::fs::remove_dir_all(&self.at);
    }
}

#[test]
#[ignore = "an oracle: needs Podman, BusyBox and a range of subordinate ids, and the mechanism stage runs it"]
fn podman_runs_an_image_from_the_store_the_build_writes() {
    // The host's Podman is the oracle, and rootless Podman maps its ranges
    // with the set-user-ID newuidmap -- which runs without its privilege
    // under no_new_privs. A test of Podman, not of the build, which needs
    // neither (decision 0045): skipped, by name, where it cannot run.
    if std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .any(|line| line.split_whitespace().eq(["NoNewPrivs:", "1"]))
    }) {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stdout(),
            "\nskipped: podman_runs_an_image_from_the_store_the_build_writes: no_new_privs is set, \
             so rootless Podman cannot map its ranges"
        );
        return;
    }
    let at = std::env::temp_dir().join(format!("atomos-podman-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    let podman = Podman::new(&at);

    // Two references to one image, each run in a range of ids of its own --
    // ranges within the 65,536 ids Podman's user namespace has, as the test's
    // account is given them: one image, two names, a copy of its files for
    // each range.
    let ranges = [
        Range {
            first: 10_000,
            size: 1000,
        },
        Range {
            first: 20_000,
            size: 1000,
        },
    ];
    let mut image = Rootfs::new();
    let mut store = Store::new();
    store
        .add(
            &mut image,
            pulled("atomos.invalid/oracle:folded"),
            &ranges[..1],
        )
        .expect("added");
    store
        .add(
            &mut image,
            pulled("atomos.invalid/oracle:again"),
            &ranges[1..],
        )
        .expect("added again");
    store.finish(&mut image).expect("finished");
    let later = laid_out(&image, &at.join("store"));
    for command in &later {
        let mut arguments = vec!["unshare"];
        arguments.extend(command.iter().map(String::as_str));
        let (done, said) = podman.asked(&arguments);
        assert!(done, "{command:?}: {said}");
    }

    let (listed, images) = podman.asked(&[
        "images",
        "--format",
        "{{.Repository}}:{{.Tag}} {{.ReadOnly}} {{.Size}}",
    ]);
    assert!(listed, "podman images: {images}");
    for name in [
        "atomos.invalid/oracle:folded",
        "atomos.invalid/oracle:again",
    ] {
        assert!(
            images.contains(&format!("{name} true")),
            "{name} read-only in:\n{images}"
        );
    }

    // What the image holds, asked inside a container started from the store
    // in each range, as root's Podman runs every container atomos writes: its
    // files as the image owns them, from the copy written in that range.
    let script = "test -e /etc/gone || echo gone; cat /etc/kept; ls /var/emptied; \
                  stat -c '%u:%g %a' /etc/owned; stat -c %h /bin/busybox; \
                  stat -c %a /sbin/raised";
    for range in ranges {
        let map = format!("0:{}:{}", range.first, range.size);
        let (ran, said) = podman.asked(&[
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            &format!("--uidmap={map}"),
            &format!("--gidmap={map}"),
            "atomos.invalid/oracle:folded",
            "/bin/sh",
            "-c",
            script,
        ]);
        assert!(ran, "{map}: {said}");
        assert_eq!(said, "gone\nsecond\nnew\n42:42 640\n2\n4755\n", "{map}");
    }
    // Nothing copied: a copy of an image's files Podman made for a map no
    // layer has would be a layer of the store it writes, and stay there once
    // the container is gone. That store holds the directory of short names
    // and nothing else, but for the files it remembers itself by, whose
    // names begin with a dot.
    let overlay = at.join("root/overlay").display().to_string();
    let (_, kept) = podman.asked(&["unshare", "ls", &overlay]);
    assert_eq!(kept, "l\n", "the store Podman writes holds no layer");
}

/// A machine with a container on a network of containers and a pod with one
/// in it, their images `whoami` and `wiki`.
fn boxes(whoami: &str, wiki: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
         provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: pods\n    role: \
         provider\n    address: 10.88.0.1/24\n  - name: wan\n    role: consumer\n    \
         address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: passphrase\ncontainers:\n  - name: whoami\n    \
         image: {whoami}\n    network: pods\n    port: 80\n    reachable_from: [lan]\n  - \
         name: wikiweb\n    image: {wiki}\n    pod: wiki\npods:\n  - name: wiki\n    \
         network: pods\n    port: 80\n    reachable_from: [lan]\n"
    )
}

/// A cache of the test's own, where its images are kept.
struct Kept(PathBuf);

impl Kept {
    fn new(name: &str) -> Self {
        let at =
            std::env::temp_dir().join(format!("atomos-containers-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        Self(at)
    }

    fn cache(&self) -> atomos_engine::store::Cache {
        atomos_engine::store::Cache::at(&self.0).expect("a usable cache")
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn golden() {
    let kept = Kept::new("golden");
    let cache = kept.cache();
    let source = boxes(
        &base::kept_image(&cache, "whoami"),
        &base::kept_image(&cache, "wiki"),
    );
    base::built_with_images(&source, &cache).golden("containers", "containers/boxes");
}

#[test]
fn a_container_that_uses_a_database_has_an_account_at_the_id_it_runs_as() {
    // Its image runs as `serve`, whom the image's /etc/passwd gives 1001:
    // the machine's account of the container's name has the first id of its
    // range and 1001 more, which PostgreSQL's peer names the role it is
    // given. Its unit is handed the socket and told where its database is.
    let kept = Kept::new("accounts");
    let cache = kept.cache();
    let image = base::kept_image_as(
        &cache,
        "notes",
        "serve:serve",
        Some("root:x:0:0:root:/root:/bin/sh\nserve:x:1001:1001::/srv:/sbin/nologin\n"),
    );
    let source = format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n  - name: pods\n    role: provider\n    address: \
         10.88.0.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\npostgres:\n  \
         databases:\n    - name: notes\ncontainers:\n  - name: jotter\n    image: \
         {image}\n    network: pods\n    databases:\n      - name: notes\n"
    );
    let built = base::built_with_images(&source, &cache);
    let first = atomos_config::schema::containers::first_id("jotter");
    let passwd =
        String::from_utf8_lossy(built.image.read("/etc/passwd").expect("accounts")).into_owned();
    let wanted = format!("jotter:x:{}:{}:", first + 1001, first + 1001);
    assert!(
        passwd.lines().any(|line| line.starts_with(&wanted)),
        "{wanted} in:\n{passwd}"
    );
    let unit = String::from_utf8_lossy(
        built
            .image
            .read("/etc/containers/systemd/jotter.container")
            .expect("its Quadlet file"),
    )
    .into_owned();
    for line in [
        "Wants=atomos-postgresql-databases.service",
        "After=atomos-postgresql-databases.service",
        "Volume=/run/postgresql:/run/postgresql:ro",
        "Environment=DATABASE_URL=postgresql://jotter@localhost/notes?host=/run/postgresql",
        "Environment=PGUSER=jotter",
    ] {
        assert!(unit.lines().any(|held| held == line), "{line} in:\n{unit}");
    }
}

#[test]
#[should_panic(expected = "run as one id")]
fn two_containers_of_one_pod_that_run_as_one_id_are_not_given_one_account() {
    // One range, one id: PostgreSQL would take the two for one role.
    let kept = Kept::new("one-id");
    let cache = kept.cache();
    let image = base::kept_image(&cache, "notes");
    let source = format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n  - name: pods\n    role: provider\n    address: \
         10.88.0.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\npostgres:\n  \
         databases:\n    - name: notes\ncontainers:\n  - name: jotter\n    image: \
         {image}\n    pod: desk\n    databases:\n      - name: notes\n  - name: scribe\n    \
         image: {image}\n    pod: desk\n    databases:\n      - name: notes\npods:\n  - \
         name: desk\n    network: pods\n"
    );
    base::built_with_images(&source, &cache);
}

#[test]
fn an_image_is_named_as_the_build_fetches_it() {
    // The configuration names an image as a unit asks Podman for it; the
    // build names it so in the store. One rule, held equal.
    let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for written in [
        "redis".to_owned(),
        "redis:7-alpine".to_owned(),
        "library/redis:7".to_owned(),
        "docker.io/redis".to_owned(),
        "index.docker.io/traefik/whoami:v1.10".to_owned(),
        "ghcr.io/owner/name:1.2".to_owned(),
        "localhost:5000/base".to_owned(),
        format!("redis@{digest}"),
        format!("ghcr.io/owner/name@{digest}"),
    ] {
        assert_eq!(
            atomos_config::schema::containers::podman_name(&written),
            atomos_oci::Reference::parse(&written)
                .expect("a reference")
                .named(),
            "for {written}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs Podman's Quadlet generator and systemd-analyze, and the mechanism stage runs it"]
fn quadlet_makes_units_systemd_scores_under_their_ceiling() {
    // The Quadlet files the build writes, given to Podman's own generator,
    // which makes the units of them as it does at boot; and each unit, with
    // the drop-in the build writes for it, scored offline: under the ceiling
    // the running machine is held to (`hardening:confined/<unit>`).
    use atomos_config::expectations::CONTAINER_EXPOSURE;
    let kept = Kept::new("quadlet");
    let cache = kept.cache();
    let source = boxes(
        &base::kept_image(&cache, "whoami"),
        &base::kept_image(&cache, "wiki"),
    );
    let built = base::built_with_images(&source, &cache);
    let at = kept.0.join("quadlet");
    let (given, made, root) = (at.join("given"), at.join("made"), at.join("root"));
    for directory in [&given, &made] {
        std::fs::create_dir_all(directory).expect("a directory");
    }
    for (path, entry) in built.image.entries() {
        let (Some(name), atomos_modulekit::rootfs::Content::File(bytes)) =
            (path.strip_prefix("etc/containers/systemd/"), &entry.content)
        else {
            continue;
        };
        std::fs::write(given.join(name), bytes).expect("a Quadlet file");
    }
    let out = Command::new("/usr/libexec/podman/quadlet")
        .arg("-no-kmsg-log")
        .arg(&made)
        .env("QUADLET_UNIT_DIRS", &given)
        .output()
        .expect("the generator runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("a directory");
    let program = root.join("usr/bin/podman");
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("a directory");
    std::fs::write(&program, b"").expect("the program the units name");
    for unit in ["whoami.service", "wikiweb.service", "wiki-pod.service"] {
        std::fs::copy(made.join(unit), units.join(unit))
            .unwrap_or_else(|error| panic!("the generator made {unit}: {error}"));
        let dropped = format!("etc/systemd/system/{unit}.d/90-atomos-hardening.conf");
        let drop_in = built
            .image
            .read(&format!("/{dropped}"))
            .expect("the drop-in");
        std::fs::create_dir_all(units.join(format!("{unit}.d"))).expect("a directory");
        std::fs::write(root.join(&dropped), drop_in).expect("the drop-in");
        let out = Command::new("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={CONTAINER_EXPOSURE}"))
            .arg(unit)
            .env("LANG", "C")
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level for {unit} in:\n{said}"));
        assert!(
            out.status.success(),
            "{unit} over {CONTAINER_EXPOSURE}: {score}"
        );
    }
}
