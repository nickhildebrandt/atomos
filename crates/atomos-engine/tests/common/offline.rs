// SPDX-License-Identifier: Apache-2.0

//! A whole build that reaches no network.
//!
//! Two things stand in for the world a build reaches: Debian's archive, as the
//! test archive in `tests/fixtures/archive/` (made by its `make-fixtures.sh`,
//! signed by a key of its own) served over HTTP on the loopback; and the
//! package module, as a module that lays a root from the archive's essential
//! and required packages and installs what its step names, each chosen and
//! fetched by the extractor and installed by dpkg in the build sandbox --
//! as `atomos_modules::apt` does it, and no more.
//!
//! The root is small and real: busybox, static -- whose `dpkg` applet stands
//! in for Debian's dpkg, which a test cannot carry with its C library and its
//! Perl, and whose shell runs the maintainer scripts; `base-files`, `/bin` a
//! link to `usr/bin` as trixie's is; `init-system-helpers`' `invoke-rc.d`;
//! and the kernel, the stub, the microcode and the `os-release` a build makes
//! a bootable file of. Debian's own root is laid the same way, and measured
//! (docs/measurements/0091).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use atomos_config::schema::Config;
use atomos_cryptography::tls::Uninterrupted;
use atomos_modulekit::build::Build;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::packages::{Chosen, Variant};
use atomos_modulekit::sandbox::{Dpkg, Refusal};
use atomos_modulekit::step::Step;
use atomos_modulekit::upstream::{Archive, Release, Upstream};
use atomos_testkit::timeout::Timeout;

/// The kernel the root holds, as `uname -r` would say it.
pub(crate) const KERNEL: &str = "6.12.0-atomos-amd64";

/// The suite the test archive publishes.
const SUITE: &str = "dists/trixie";

/// Where the test archive is in the source tree.
pub(crate) fn fixtures() -> PathBuf {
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

/// What a step installs: a file, and a maintainer script that writes another
/// and asks `invoke-rc.d` to start its service.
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

/// Every package of the root, as the test archive names them, by name.
pub(crate) const ROOT: &[(&str, &str)] = &[
    ("atomos-test-boot", "1"),
    ("base-files", "13.8"),
    ("busybox", "1:1.37.0-6"),
    ("init-system-helpers", "1.69"),
];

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
                // A connection that could not be accepted is waited out as
                // every server of atomos's waits it out; one that went wrong
                // after is the client's to retry, and what the build made of
                // that is what it says.
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a refused accept's backoff, as every server of atomos's waits one out (atomos_journal::accepting): while no descriptor or memory is free the listener stays readable, and nothing says when one is"
                )]
                atomos_journal::accepting::serve(
                    listener
                        .incoming()
                        .take_while(|_| !stop.load(Ordering::SeqCst)),
                    "the test archive",
                    |connection| {
                        if let Ok(Some(path)) = answer(connection, &fixtures()) {
                            fetched.lock().expect("held by nobody else").push(path);
                        }
                    },
                    std::thread::sleep,
                    |_, line| eprintln!("{line}"),
                );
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

    /// Every file served whole, by its path under the root, as many times
    /// as it was, in no order that matters.
    pub(crate) fn every_fetched(&self) -> std::collections::BTreeMap<String, usize> {
        let mut counted = std::collections::BTreeMap::new();
        for path in self.fetched.lock().expect("held by nobody else").iter() {
            *counted.entry(path.clone()).or_insert(0) += 1;
        }
        counted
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
    let mut reader = BufReader::new(Uninterrupted::new(
        connection.try_clone()?,
        Timeout::Answer.duration(),
    ));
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

/// The package module, as far as a build is concerned: it says what it
/// installs from -- the test archive at `root`, the components named -- and
/// its two steps lay the root and install the packages named, each chosen
/// and fetched by the extractor and installed by dpkg in the sandbox, as
/// `atomos_modules::apt` does it.
pub(crate) struct Installs {
    /// The test archive's root.
    pub(crate) root: String,
    /// The components of the suite it reads the indexes of.
    pub(crate) components: &'static [&'static str],
    /// What its second step installs, by name.
    pub(crate) names: &'static [&'static str],
    /// Whether it lays the root the slow way, as the differential test's
    /// reference: dpkg given one package a run, in the same order.
    pub(crate) reference: bool,
    /// Where the tree is kept as the installing step left it, for a test
    /// that compares two.
    pub(crate) seen: Seen,
}

/// The tree as a build's installing step left it, every path's entry.
pub(crate) type Seen = std::sync::Arc<
    std::sync::Mutex<Option<std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>>>,
>;

/// The module's id.
const INSTALLS: atomos_modulekit::module::ModuleId =
    atomos_modulekit::module::ModuleId::new("installs");

/// What the step that lays the root is called.
pub(crate) const LAYING: &str = "lay the root from the test archive";

/// What the installing step is called.
pub(crate) const INSTALLING: &str = "install from the test archive";

/// Where the sandbox hands the packages over, in the tree.
const HANDED: &str = "/var/cache/atomos/packages";

/// `dpkg --install` of `packages`, as they are handed over, depending on
/// nothing installed first where `depends_forced`.
fn dpkg(depends_forced: bool, packages: &[Chosen]) -> Dpkg {
    Dpkg::Install {
        archives: packages
            .iter()
            .map(|chosen| format!("{HANDED}/{}", chosen.file.file))
            .collect(),
        depends_forced,
    }
}

impl Installs {
    /// The root: the essential packages' files laid, an empty database, and
    /// dpkg over them and the rest.
    fn lay(&self, build: &mut Build<'_>) -> Result<(), Error> {
        lay(build, Variant::Required, self.reference)
    }

    /// `names`, and what they need, into the root.
    fn install(&self, build: &mut Build<'_>) -> Result<(), Error> {
        let names: Vec<String> = self.names.iter().map(|name| (*name).to_owned()).collect();
        install(build, &names)?;
        let refused = |refusal| Error::sandboxed(INSTALLS, "installing the package", refusal);
        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(build.image.entries().clone());
        }
        // What the greeting's maintainer script wrote, carried back out of
        // the sandbox, where the greeting is installed.
        if !self.names.contains(&GREETING.name) {
            return Ok(());
        }
        match build.image.read("/var/lib/greeting/state") {
            Some(b"configured\n") => Ok(()),
            other => Err(refused(Refusal(format!(
                "the maintainer script left {:?}",
                other.map(String::from_utf8_lossy)
            )))),
        }
    }
}

/// Install `names`, and what they need, into the tree `build` holds, as
/// `atomos_modules::apt::install` installs Debian's: chosen and fetched by
/// the extractor, and installed by dpkg in the sandbox, a batch a run.
pub(crate) fn install(build: &mut Build<'_>, names: &[String]) -> Result<(), Error> {
    let refused = |refusal| Error::sandboxed(INSTALLS, "installing the package", refusal);
    let packages = build
        .sandbox
        .packages()
        .ok_or_else(|| refused(Refusal("no extractor".to_owned())))?;
    let batches = packages.resolve(build.image, names).map_err(refused)?;
    let files: Vec<_> = batches
        .iter()
        .flatten()
        .map(|chosen| chosen.file.clone())
        .collect();
    build.sandbox.fetch(&files).map_err(refused)?;
    let commands: Vec<Dpkg> = batches.iter().map(|batch| dpkg(false, batch)).collect();
    build
        .sandbox
        .dpkg(build.image, &commands, &environment())
        .map_err(refused)
}

/// Lay the test archive's root of `variant` into the tree `build` holds, as
/// `atomos_modules::apt::lay` lays Debian's: the essential packages' files
/// laid, an empty database, and dpkg over them and the rest -- one package a
/// run, in the same order, where `reference` asks for the differential
/// test's reference.
pub(crate) fn lay(build: &mut Build<'_>, variant: Variant, reference: bool) -> Result<(), Error> {
    let refused = |refusal| Error::sandboxed(INSTALLS, "laying the root", refusal);
    let packages = build
        .sandbox
        .packages()
        .ok_or_else(|| refused(Refusal("no extractor".to_owned())))?;
    let root = packages.root(variant).map_err(refused)?;
    let files: Vec<_> = root.all().map(|chosen| chosen.file.clone()).collect();
    build.sandbox.fetch(&files).map_err(refused)?;
    packages
        .extract(build.image, &root.essential)
        .map_err(refused)?;
    build
        .image
        .write("/var/lib/dpkg/status", b"", 0o644)
        .map_err(|source| Error::tree(INSTALLS, "dpkg's database", source))?;
    let commands: Vec<Dpkg> = if reference {
        // One package a run, in the same order. Not `--unpack` each and
        // `--configure` them after, as the reference with Debian's dpkg
        // does (docs/measurements/0091): busybox's `--configure` writes
        // back the database without the control fields of what it
        // configured.
        root.all()
            .map(|chosen| dpkg(true, std::slice::from_ref(chosen)))
            .collect()
    } else {
        std::iter::once(dpkg(true, &root.essential))
            .chain(root.rest.iter().map(|batch| dpkg(false, batch)))
            .collect()
    };
    build
        .sandbox
        .dpkg(build.image, &commands, &environment())
        .map_err(refused)
}

/// What dpkg and the maintainer scripts run with.
fn environment() -> std::collections::BTreeMap<String, String> {
    [("PATH".to_owned(), "/usr/sbin:/usr/bin".to_owned())].into()
}

impl Module for Installs {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        INSTALLS
    }
    fn upstream(&self) -> Option<Upstream> {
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
            Step::new(INSTALLS, LAYING, Limit::minutes(1))
                .with("root", "the test archive's")
                .reads_nothing()
                .writes_anything()
                .installs(std::iter::empty::<String>()),
            // What it installs is an input, as a package module's is: a
            // step that installs other packages is another step.
            Step::new(INSTALLS, INSTALLING, Limit::minutes(1))
                .with("packages", self.names.join(" "))
                .installs(self.names.iter().copied())
                .reads_nothing()
                .writes_anything(),
        ])
    }
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key("root") {
            self.lay(build)
        } else {
            self.install(build)
        }
    }
}

/// A lock list kept, as a first build makes one, for the image `image`.
pub(crate) fn kept(lock: atomos_engine::lock::Lock, image: &str) -> atomos_engine::lock::Locking {
    atomos_engine::lock::Locking {
        lock,
        image: image.to_owned(),
        mode: atomos_engine::lock::Mode::Kept,
    }
}
