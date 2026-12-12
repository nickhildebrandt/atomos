// SPDX-License-Identifier: Apache-2.0

//! A whole build that reaches no network.
//!
//! Three things stand in for the world a build reaches: the base image, kept
//! in a cache as a build keeps one it pulled -- its manifest and its one
//! layer, by their digests -- so that a build naming it by its digest asks no
//! registry; Debian's archive, as the test archive in `tests/fixtures/archive/`
//! (made by its `make-fixtures.sh`, signed by a key of its own) served over
//! HTTP on the loopback; and the package module, as a module that fetches what
//! it installs through the build and installs it with dpkg in the build
//! sandbox.
//!
//! The base image is small and real: busybox, static -- this machine's own,
//! the sandbox tests' shell -- whose `dpkg` installs the archive's packages and
//! whose shell runs their maintainer scripts; a package database naming what
//! it holds; and the kernel, the stub, the microcode and the `os-release` a
//! build makes a bootable file of.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use atomos_config::schema::Config;
use atomos_engine::store::Cache;
use atomos_modulekit::build::Build;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Refusal, Wanted};
use atomos_modulekit::step::Step;
use atomos_modulekit::upstream::{Archive, Release, Upstream};
use atomos_oci::digest::Digest;
use atomos_testkit::timeout::Timeout;

/// The static busybox the base image is made around: this machine's, as the
/// sandbox's own tests run it.
pub(crate) const BUSYBOX: &str = "/usr/bin/busybox";

/// The kernel the base image holds, as `uname -r` would say it.
pub(crate) const KERNEL: &str = "6.12.0-atomos-amd64";

/// The suite the test archive publishes.
const SUITE: &str = "dists/trixie";

/// Where the test archive is in the source tree.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/archive")
}

/// The key the test archive is signed with, its public half.
pub(crate) fn signer() -> Vec<u8> {
    std::fs::read(fixtures().join("signer.pgp")).expect("the test archive's key")
}

/// A package of the test archive: its name, the version the archive has, and
/// its file under the archive's root.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Package {
    pub(crate) name: &'static str,
    pub(crate) version: &'static str,
    pub(crate) file: &'static str,
}

impl Package {
    /// How large its file is.
    pub(crate) fn size(&self) -> u64 {
        std::fs::metadata(fixtures().join(self.file))
            .expect("a package of the test archive")
            .len()
    }
}

/// What a step installs: a file, and a maintainer script that writes another.
pub(crate) const GREETING: Package = Package {
    name: "greeting",
    version: "2.0-1",
    file: "pool/main/g/greeting/greeting_2.0-1_amd64.deb",
};

/// Where the initramfs takes its rescue shell from.
pub(crate) const RESCUE: Package = Package {
    name: "busybox-static",
    version: "1:1.37.0-1",
    file: "pool/rescue/b/busybox-static/busybox-static_1.37.0-1_amd64.deb",
};

/// The version of [`GREETING`] the base image holds, which a step upgrades.
pub(crate) const GREETING_IN_THE_BASE: &str = "1.0-1";

/// A package the base image holds and the archive does not: recorded
/// without a checksum.
pub(crate) const ONLY_IN_THE_BASE: &str = "base-passwd";

/// The test archive, served over HTTP on the loopback until this is dropped.
///
/// Not a web server: a `GET` of a file under the archive's directory, one
/// request per connection, and anything else answered 404 -- which is all
/// a build asks of an archive.
#[derive(Debug)]
pub(crate) struct Served {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    /// Every file served whole, by its path under the root.
    fetched: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

impl Served {
    /// The test archive, served from a port of its own.
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let stop = Arc::new(AtomicBool::new(false));
        let fetched = Arc::new(Mutex::new(Vec::new()));
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            let fetched = Arc::clone(&fetched);
            move || {
                for connection in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    // A connection that went wrong is the client's to retry,
                    // and what the build made of that is what it says.
                    if let Ok(connection) = connection
                        && let Ok(Some(path)) = answer(connection, &fixtures())
                    {
                        fetched.lock().expect("held by nobody else").push(path);
                    }
                }
            }
        });
        Self {
            address,
            stop,
            fetched,
            thread: Some(thread),
        }
    }

    /// The archive's root, as a release file's address starts.
    pub(crate) fn root(&self) -> String {
        format!("http://{}", self.address)
    }

    /// How many times the file at `path` under the root was served whole.
    pub(crate) fn fetched(&self, path: &str) -> usize {
        self.fetched
            .lock()
            .expect("held by nobody else")
            .iter()
            .filter(|fetched| *fetched == path)
            .count()
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The listener is waiting for a connection; this is the one it gets.
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Answer one request: the file it names under `root`, or 404. The path of
/// a file served whole.
fn answer(mut connection: TcpStream, root: &Path) -> std::io::Result<Option<String>> {
    connection.set_read_timeout(Some(Timeout::Answer.duration()))?;
    let mut reader = BufReader::new(connection.try_clone()?);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
    }
    let mut words = request.split_whitespace();
    let named = match (words.next(), words.next()) {
        (Some("GET"), Some(target)) => target
            .strip_prefix('/')
            .filter(|path| {
                path.split('/')
                    .all(|part| !part.is_empty() && part != "." && part != "..")
            })
            .map(|path| (path.to_owned(), root.join(path)))
            .filter(|(_, file)| file.is_file()),
        _ => None,
    };
    let Some((path, file)) = named else {
        write!(
            connection,
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )?;
        return Ok(None);
    };
    let bytes = std::fs::read(file)?;
    write!(
        connection,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    )?;
    connection.write_all(&bytes)?;
    Ok(Some(path))
}

/// The base image kept in `cache` as a build keeps one it pulled -- its one
/// layer and its manifest, each under its digest -- and its digest, by which
/// a build has it from there and asks no registry.
pub(crate) fn keep_the_base_image(cache: &Cache) -> String {
    let layer = base_layer();
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":{}}}]}}"#,
        digest_of(config),
        config.len(),
        digest_of(&layer),
        layer.len()
    );
    for bytes in [&layer[..], manifest.as_bytes()] {
        cache
            .keep_blob(&Digest::read(&digest_of(bytes)).expect("a digest"), bytes)
            .expect("kept");
    }
    digest_of(manifest.as_bytes())
}

/// A digest, as a registry writes one.
fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(atomos_engine::keys::digest(bytes)))
}

/// What the base image is, as one layer compressed as a registry serves one.
fn base_layer() -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for directory in BASE_DIRECTORIES {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_mode(if *directory == "tmp" { 0o1777 } else { 0o755 });
        header.set_size(0);
        header.set_cksum();
        tar.append_data(&mut header, directory, std::io::empty())
            .expect("added");
    }
    for (path, link) in [("bin", "usr/bin"), ("usr/bin/sh", "busybox")] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_mode(0o777);
        header.set_size(0);
        tar.append_link(&mut header, path, link).expect("added");
    }
    for (path, contents, mode) in base_files() {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(mode);
        header.set_size(contents.len() as u64);
        header.set_cksum();
        tar.append_data(&mut header, path, contents.as_slice())
            .expect("added");
    }
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar.into_inner().expect("a tar"))
        .expect("compressed");
    gzip.finish().expect("compressed")
}

/// Every directory of the base image, each before what is in it.
const BASE_DIRECTORIES: &[&str] = &[
    "boot",
    "etc",
    "tmp",
    "usr",
    "usr/bin",
    "usr/lib",
    "usr/lib/firmware",
    "usr/lib/firmware/amd-ucode",
    "usr/lib/firmware/intel-ucode",
    "usr/lib/systemd",
    "usr/lib/systemd/boot",
    "usr/lib/systemd/boot/efi",
    "usr/share",
    "usr/share/greeting",
    "var",
    "var/cache",
    "var/cache/apt",
    "var/cache/apt/archives",
    "var/lib",
    "var/lib/apt",
    "var/lib/apt/lists",
    "var/lib/dpkg",
    "var/lib/dpkg/info",
];

/// Every file of the base image: its path, what it holds, and its mode.
fn base_files() -> Vec<(String, Vec<u8>, u32)> {
    let busybox = std::fs::read(BUSYBOX).expect("this machine's busybox");
    let status = format!(
        "Package: {ONLY_IN_THE_BASE}\nStatus: install ok installed\nVersion: 3.6.7\n\
         Architecture: amd64\nMaintainer: atomos\nDescription: the base image's own\n\n\
         Package: greeting\nStatus: install ok installed\nVersion: {GREETING_IN_THE_BASE}\n\
         Architecture: amd64\nMaintainer: atomos\nDescription: what a step upgrades\n\n"
    );
    let kernel_settings = "CONFIG_BLK_DEV_LOOP=y\nCONFIG_SQUASHFS=y\nCONFIG_OVERLAY_FS=y\n\
                           CONFIG_SQUASHFS_ZSTD=y\n";
    vec![
        ("usr/bin/busybox".to_owned(), busybox, 0o755),
        ("var/lib/dpkg/status".to_owned(), status.into_bytes(), 0o644),
        (
            "usr/share/greeting/hello".to_owned(),
            b"hello\n".to_vec(),
            0o644,
        ),
        (
            "usr/lib/os-release".to_owned(),
            b"PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_CODENAME=trixie\n"
                .to_vec(),
            0o644,
        ),
        (
            "etc/passwd".to_owned(),
            b"root:x:0:0:root:/root:/bin/sh\n".to_vec(),
            0o644,
        ),
        // A container's convenience, and no description of a machine:
        // emptied on the way into the tree.
        (
            "etc/resolv.conf".to_owned(),
            b"nameserver 1.1.1.1\n".to_vec(),
            0o644,
        ),
        (
            format!("boot/vmlinuz-{KERNEL}"),
            b"a kernel".to_vec(),
            0o644,
        ),
        (
            format!("boot/config-{KERNEL}"),
            kernel_settings.as_bytes().to_vec(),
            0o644,
        ),
        (
            "usr/lib/systemd/boot/efi/linuxx64.efi.stub".to_owned(),
            super::stub(),
            0o644,
        ),
        // What the unit a vault opened by a passphrase brings starts, which
        // asks for it on the serial line.
        (
            "usr/bin/systemd-tty-ask-password-agent".to_owned(),
            b"an agent".to_vec(),
            0o755,
        ),
        // Each vendor's microcode, which the early loader is handed.
        (
            "usr/lib/firmware/intel-ucode/06-8e-0a".to_owned(),
            b"intel".to_vec(),
            0o644,
        ),
        (
            "usr/lib/firmware/amd-ucode/microcode_amd_fam17h.bin".to_owned(),
            b"amd".to_vec(),
            0o644,
        ),
    ]
}

/// The package module, as far as a build is concerned: it says what it
/// installs from -- the test archive at `root`, the components named -- and
/// its one step installs the packages named, fetched through the build and
/// installed by dpkg in the sandbox.
pub(crate) struct Installs {
    /// The test archive's root.
    pub(crate) root: String,
    /// The components of the suite it reads the indexes of.
    pub(crate) components: &'static [&'static str],
    /// What its step installs, by name.
    pub(crate) names: &'static [&'static str],
}

/// The module's id, and its step's summary.
const INSTALLS: &str = "installs";

/// What the installing step is called.
pub(crate) const INSTALLING: &str = "install from the test archive";

impl Module for Installs {
    fn id(&self) -> &'static str {
        INSTALLS
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        true
    }
    fn upstream(&self, _: &Rootfs) -> Option<Upstream> {
        Some(Upstream {
            source: "the test archive".to_owned(),
            asking: Ok(Archive {
                keyring: signer(),
                releases: vec![Release {
                    url: format!("{}/{SUITE}/InRelease", self.root),
                    indexes: self
                        .components
                        .iter()
                        .map(|component| format!("{component}/binary-amd64/Packages"))
                        .collect(),
                }],
            }),
        })
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(INSTALLS, INSTALLING, Limit::minutes(1))
                .installs(self.names.iter().copied())
                .reads_nothing()
                .writes_anything(),
        ])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let wanted = Wanted {
            url: format!("{}/{}", self.root, GREETING.file),
            file: GREETING
                .file
                .rsplit_once('/')
                .map_or(GREETING.file, |(_, file)| file)
                .to_owned(),
            size: GREETING.size(),
        };
        build
            .sandbox
            .fetch(std::slice::from_ref(&wanted))
            .map_err(|refusal| Error::sandboxed(INSTALLS, "fetching the package", refusal))?;
        let environment = [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into();
        build
            .sandbox
            .run(
                build.image,
                &[vec![
                    BUSYBOX.to_owned(),
                    "dpkg".to_owned(),
                    "-i".to_owned(),
                    format!("/var/cache/apt/archives/{}", wanted.file),
                ]],
                &environment,
            )
            .map_err(|refusal| Error::sandboxed(INSTALLS, "installing the package", refusal))?;
        // What the maintainer script wrote, carried back out of the sandbox.
        match build.image.read("/var/lib/greeting/state") {
            Some(b"configured\n") => Ok(()),
            other => Err(Error::sandboxed(
                INSTALLS,
                "installing the package",
                Refusal(format!(
                    "the maintainer script left {:?}",
                    other.map(String::from_utf8_lossy)
                )),
            )),
        }
    }
}
