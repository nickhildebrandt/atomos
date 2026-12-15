// SPDX-License-Identifier: Apache-2.0

//! `ingress` -- the XDP program in front of the network stack (decision
//! 0086): what the ruleset drops anyway, dropped as the frame arrives, and
//! DHCP held to budgets per client, per port and in total: a client that
//! holds a lease keeps its own share whatever a flood of made-up clients
//! sends, and the flood takes no more leases than the newcomers' budgets
//! let through.
//!
//! Nothing in the configuration names it. Each network the machine is on
//! gets an attachment, and what it does there is derived from the network's
//! role ([`atomos_config::ingress::attachments`]), said with every other
//! decision on the command line (§6a).
//!
//! What the build writes for it:
//!
//! - **The object**, `/usr/lib/atomos/xdp/ingress.o`: the program's C
//!   sources, which `atomos-node` carries, compiled by Debian's `clang-19`
//!   in the build facility ([decision 0056]) -- an environment of its own
//!   that never becomes the image, every package of it named by version and
//!   checksum in the result's key. One command, no shell, no header of the
//!   environment's (`-nostdinc`): the same sources and the same compiler
//!   give the same bytes, kept under that key for the next build.
//! - **The unit**, `atomos-node.service`, through the unit module and so
//!   under its baseline: a user of the moment holding `CAP_BPF` and
//!   `CAP_NET_ADMIN` and nothing else, in the machine's network namespace
//!   with no address family at all, and the `bpf` call beside
//!   `@system-service` -- [`systemd::Exception::PacketFilter`]. It attaches
//!   by links, which the kernel closes with the process: nothing it did
//!   outlives it, and the ruleset holds every rule whether it runs or not.
//!   Where it limits DHCP it reads Kea's lease file, as a member of `_kea`,
//!   which the file is readable by and nobody else.
//! - **The VLAN offload off**, a drop-in beside each link file of udev's
//!   that a card matches ([`VLAN_OFFLOADS`]): a card that takes a frame's
//!   VLAN tag off in hardware
//!   hands the program the frame without it, and a VLAN's DHCP and storms
//!   would spend its parent's budgets. The kernel's way to read the tag
//!   beside the frame (`bpf_xdp_metadata_rx_vlan_tag`, Linux 6.8) is a
//!   program bound to one device, which igb, e1000e and virtio-net do not
//!   offer; so udev leaves the tag in the frame on every card, and the
//!   kernel takes it off in software, at a cost per frame of a few bytes
//!   moved. udev applies the first link file that matches a card, and no
//!   other: a USB card matches `73-usb-net-by-mac.link` before the default,
//!   so each of the two has the drop-in.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, which the build puts into the image.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::BTreeMap;

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::facility::{Facility, Package};
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_node::program::{PROGRAM, UNIT};
use atomos_node::xdp::layout::{COMPILER_ARGUMENTS, OBJECT, OBJECT_SHA256, SOURCE, SOURCES};

use crate::apt::{self, Request};
use crate::systemd::{self, Capability, Exception, Network, Service};

/// The drop-ins that leave a VLAN tag in the frame: one beside each link
/// file Debian's udev ships that matches a card -- a USB card, then any --
/// since udev applies the first link file that matches and no other. The
/// rest it ships match virtual interfaces alone (an oracle holds the list
/// to the files).
pub const VLAN_OFFLOADS: [&str; 2] = [
    "/etc/systemd/network/73-usb-net-by-mac.link.d/atomos-ingress.conf",
    "/etc/systemd/network/99-default.link.d/atomos-ingress.conf",
];

/// What it says.
const VLAN_OFFLOAD_TEXT: &str = "\
# Written by atomos: the XDP ingress program reads a frame's VLAN tag in the
# frame (decision 0086), which a card that takes it off in hardware hides.
[Link]
ReceiveVLANCTAGHardwareAcceleration=false
";

/// The name the configuration and the build log use.
pub const ID: &str = "ingress";

/// What the environment is given: Debian's clang, which has BPF's target
/// built in, and nothing else -- the program includes no header but its own.
pub const ENVIRONMENT: &[&str] = &["clang-19"];

/// The compiler, by the name Debian installs it under.
const COMPILER: &str = "clang-19";

/// Where the sources are laid and compiled in the environment.
const WORK: &str = "/usr/src/atomos-xdp";

/// The object's name, in the environment and among the results.
const COMPILED: &str = "ingress.o";

/// How long the step may take: installing the environment and one compile
/// of a few hundred lines, which takes a second. The environment is most of
/// it.
const LIMIT: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::minutes(10);

/// The module.
#[derive(Debug)]
pub struct Ingress;

impl Module for Ingress {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    /// The program's object, compiled in the build facility.
    fn builds_from_source(&self) -> bool {
        true
    }

    fn after(&self) -> &'static [&'static str] {
        // The environment is laid and given its compiler as an image's
        // packages are, and the unit is written through the unit module.
        &[apt::ID, systemd::ID]
    }

    /// One step, on a machine with an interface to attach to.
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let attachments = atomos_config::ingress::attachments(config);
        if attachments.is_empty() {
            return Ok(Vec::new());
        }
        let said: Vec<String> = attachments.iter().map(ToString::to_string).collect();
        let step = systemd::written_by(&unit(&said))
            .into_iter()
            .fold(
                Step::new(
                    ID,
                    format!(
                        "Compile the XDP ingress program and attach it: {}",
                        said.join(" ")
                    ),
                    LIMIT,
                ),
                Step::writes,
            )
            .writes(Place::path(OBJECT))
            .writes(Place::path(VLAN_OFFLOADS[0]))
            .writes(Place::path(VLAN_OFFLOADS[1]))
            .with("attachments", said.join(" "))
            .with("sources", hex::encode(sources_hash()));
        Ok(vec![step])
    }

    /// The step, its object held to the digest `atomos-node` pins.
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        self.laid(step, build, OBJECT_SHA256)
    }
}

impl Ingress {
    /// The step run, the object laid only where its SHA-256 is `pinned`:
    /// what the sources were reviewed as, whatever the compiler made of
    /// them. A compile of any other is refused before it is kept, naming
    /// both digests; and the pin is in the key a result is kept under, so
    /// that a kept result is one this pin admitted.
    fn laid(&self, step: &Step, build: &mut Build<'_>, pinned: &str) -> Result<(), Error> {
        let attachments = attachments_of(step)?;
        let Some(facility) = build.sandbox.facility() else {
            return Err(unsupported(
                "this build gives no build facility, which the XDP program is compiled in \
                 (decision 0056)"
                    .to_owned(),
            ));
        };
        let named: Vec<String> = ENVIRONMENT.iter().map(|name| (*name).to_owned()).collect();
        let packages = facility.packages(&named).map_err(|refusal| {
            Error::sandboxed(ID, "naming the environment's packages", refusal)
        })?;
        let key = key(self.cache_epoch(), &packages, pinned);
        let (results, from) = if let Some(results) = facility.built(&key) {
            (results, "kept")
        } else {
            let results = compiled(facility, (&named, &packages), build, pinned)?;
            facility.keep(&key, &results);
            (results, "compiled")
        };
        let Some(object) = results.read(&format!("/{COMPILED}")) else {
            return Err(unsupported(format!(
                "the compiler made no {COMPILED}, and nothing else is loaded in its place"
            )));
        };
        let laid = build.image.write(OBJECT, object, 0o644);
        laid.map_err(|error| Error::tree(ID, "the XDP program's object", error))?;
        let said = format!(
            "ingress: the XDP program, {from} ({}), {} bytes, SHA-256 {pinned}",
            hex::encode(key),
            object.len()
        );
        tracing::info!("{said}");
        for path in VLAN_OFFLOADS {
            let laid = build.image.write(path, VLAN_OFFLOAD_TEXT.as_bytes(), 0o644);
            laid.map_err(|error| Error::tree(ID, "the VLAN offload's drop-in", error))?;
        }
        systemd::install(build.image, &unit(&attachments))
    }
}

/// That `object` has the SHA-256 `pinned`.
///
/// # Errors
///
/// [`Error::Unsupported`], naming the object's digest and the pinned one.
fn held_to(object: &[u8], pinned: &str) -> Result<(), Error> {
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    hasher.update(object);
    let digest = hex::encode(hasher.finish());
    if digest == pinned {
        return Ok(());
    }
    Err(unsupported(format!(
        "the compiled XDP object has the SHA-256 {digest}, where atomos-node pins {pinned}: \
         the sources or the compiler changed, and the object is laid only once its digest is \
         reviewed and pinned anew in atomos-node's xdp/layout.rs (decision 0086)"
    )))
}

/// The attachments the step names, as `atomos-node` reads them.
fn attachments_of(step: &Step) -> Result<Vec<String>, Error> {
    let Some(said) = step.inputs.get("attachments") else {
        return Err(unsupported(
            "a step with no attachments in it, which the planner does not produce".to_owned(),
        ));
    };
    said.split(' ')
        .map(|word| {
            atomos_node::xdp::read(word)
                .map(|attachment| attachment.to_string())
                .map_err(|error| unsupported(atomos_journal::said(&error)))
        })
        .collect()
}

/// The unit that loads the program and keeps it attached: a member of
/// Kea's group where an attachment limits DHCP, to read its leases.
fn unit(attachments: &[String]) -> Service {
    let mut argv = vec![PROGRAM, "xdp"];
    argv.extend(attachments.iter().map(String::as_str));
    let leases = attachments
        .iter()
        .any(|attachment| attachment.contains('@'));
    Service {
        capabilities: vec![Capability::LoadPrograms, Capability::ManageNetwork],
        groups: if leases {
            vec![crate::kea::GROUP.to_owned()]
        } else {
            Vec::new()
        },
        limits: systemd::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            ..systemd::Limits::default()
        },
        ..Service::new(
            UNIT.trim_end_matches(".service"),
            "Drop before the network stack what the ruleset drops anyway",
        )
        .running(&argv)
        .reaching(Network::Interfaces)
        .excepted(Exception::PacketFilter)
        .wanted_by("multi-user.target")
    }
}

/// What the sources hash to: the step says it, so that a change to the
/// program is a change to the step.
fn sources_hash() -> [u8; 32] {
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    for (name, bytes) in SOURCES {
        for field in [name.as_bytes(), bytes] {
            hasher.update(&(field.len() as u64).to_le_bytes());
            hasher.update(field);
        }
    }
    hasher.finish()
}

/// What a result is kept under: this module's code, the sources, the
/// compiler's arguments, and every package of the environment -- and
/// nothing else, so that what does not change the object does not miss.
fn key(epoch: u64, packages: &[Package], pinned: &str) -> [u8; 32] {
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    let mut field = |bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    field(b"atomos xdp");
    field(&epoch.to_le_bytes());
    field(&sources_hash());
    for argument in COMPILER_ARGUMENTS {
        field(argument.as_bytes());
    }
    for package in packages {
        field(package.line().as_bytes());
    }
    field(pinned.as_bytes());
    hasher.finish()
}

/// The object compiled in an environment of its own -- a root with `named`
/// installed -- held to `packages`, and the object to the digest `pinned`:
/// the results, the object alone.
fn compiled(
    facility: &dyn Facility,
    (named, packages): (&[String], &[Package]),
    build: &Build<'_>,
    pinned: &str,
) -> Result<Rootfs, Error> {
    let mut environment = Rootfs::new();
    {
        let unwritten = Written::default();
        let mut beside = Build {
            image: &mut environment,
            sources: build.sources,
            sandbox: facility.environment(),
            written: &unwritten,
        };
        apt::lay(&mut beside)?;
        apt::install(&mut beside, &Request::of(named)?)?;
    }
    facility
        .holds_only(&environment, packages)
        .map_err(|refusal| Error::sandboxed(ID, "holding the environment to its key", refusal))?;
    for (name, bytes) in SOURCES {
        let laid = environment.write(&format!("{WORK}/{name}"), bytes, 0o644);
        laid.map_err(|error| Error::tree(ID, format!("laying {name} down"), error))?;
    }
    facility
        .environment()
        .run(&mut environment, &commands(), &variables())
        .map_err(|refusal| Error::sandboxed(ID, "compiling the XDP program", refusal))?;
    let Some(object) = environment.read(&format!("{WORK}/{COMPILED}")) else {
        return Err(unsupported(format!(
            "the compiler made no {COMPILED}, and nothing else is loaded in its place"
        )));
    };
    held_to(object, pinned)?;
    let mut results = Rootfs::new();
    let taken = results.write(&format!("/{COMPILED}"), object, 0o644);
    taken.map_err(|error| Error::tree(ID, "taking the object out", error))?;
    Ok(results)
}

/// The recipe's commands: the one compile, in the sources' directory so
/// that the object names its source by its name alone, whatever the
/// directory is.
#[must_use]
pub fn commands() -> Vec<Vec<String>> {
    vec![
        ["env", "-C", WORK, COMPILER]
            .iter()
            .chain(COMPILER_ARGUMENTS)
            .chain(&[SOURCE, "-o", COMPILED])
            .map(|word| (*word).to_owned())
            .collect(),
    ]
}

/// The environment the compile runs in: fixed, whatever the builder's own.
fn variables() -> BTreeMap<String, String> {
    [
        ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LC_ALL", "C.UTF-8"),
        ("LANG", "C.UTF-8"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

/// What this module cannot do, said as its own.
fn unsupported(problem: String) -> Error {
    Error::Unsupported {
        module: ID,
        problem,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};

    use atomos_modulekit::build::Build;
    use atomos_modulekit::facility::{Facility, Package, Pinned};
    use atomos_modulekit::module::{Error, Module};
    use atomos_modulekit::packages::{Chosen, Packages};
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Refusal, Sandbox, Wanted};
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    use atomos_modulekit::written::Written;
    use atomos_node::xdp::layout::{OBJECT, OBJECT_SHA256};

    use super::{COMPILED, ID, Ingress, LIMIT, WORK, commands, key};

    /// What the stand-in compiler makes: no compile of the sources.
    const COMPILED_BYTES: &[u8] = b"\x7fELF compiled";

    /// What says which release a tree is, which apt reads first.
    const OS_RELEASE: &[u8] = b"ID=debian\nVERSION_CODENAME=trixie\n";

    /// A package of `name`, as the stand-ins choose every one.
    fn chosen(name: &str) -> Chosen {
        let file = format!("{name}_1_amd64.deb");
        Chosen {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            file: Wanted {
                url: format!("http://deb.debian.org/debian/pool/main/{file}"),
                file,
                size: 0,
            },
        }
    }

    /// The environment's root, standing in: the release, laid by the
    /// extractor, and every package named chosen in one batch.
    struct Root;

    impl Packages for Root {
        fn root(&self) -> Result<atomos_modulekit::packages::Root, Refusal> {
            Ok(atomos_modulekit::packages::Root {
                essential: vec![chosen("base-files")],
                rest: Vec::new(),
            })
        }

        fn resolve(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            Ok(vec![names.iter().map(|name| chosen(name)).collect()])
        }

        fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
            image
                .write("/usr/lib/os-release", OS_RELEASE, 0o644)
                .expect("written");
            Ok(vec!["usr/lib/os-release".to_owned()])
        }
    }

    /// The environment's sandbox: apt's runs are nothing, and the compile
    /// leaves an object -- or nothing, or a refusal.
    #[derive(Default)]
    struct Compiler {
        leaves_nothing: bool,
        refuses: bool,
        asked: Mutex<Vec<Vec<String>>>,
    }

    impl Sandbox for Compiler {
        fn run(
            &self,
            image: &mut Rootfs,
            commands: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            let first = commands.first().and_then(|command| command.first());
            if first.map(String::as_str) != Some("env") {
                return Ok(());
            }
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(commands.iter().cloned());
            if self.refuses {
                return Err(Refusal("ingress.c:1: error".to_owned()));
            }
            if !self.leaves_nothing {
                image
                    .write(&format!("{WORK}/{COMPILED}"), COMPILED_BYTES, 0o644)
                    .expect("written");
            }
            Ok(())
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Root)
        }
    }

    /// The build facility, standing in: it refuses where the case says,
    /// has a result kept where it says, and keeps the keys it is given.
    #[derive(Default)]
    struct Workshop {
        refusing: Option<&'static str>,
        kept: Option<&'static [u8]>,
        compiler: Compiler,
        keys: Mutex<Vec<[u8; 32]>>,
    }

    impl Facility for Workshop {
        fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
            if self.refusing == Some("packages") {
                return Err(Refusal("refused at packages".to_owned()));
            }
            Ok(names
                .iter()
                .map(|name| Package {
                    name: name.clone(),
                    version: "1:19.1.7-3".to_owned(),
                    architecture: "amd64".to_owned(),
                    sha256: "ab".repeat(32),
                })
                .collect())
        }

        fn holds_only(&self, _: &Rootfs, _: &[Package]) -> Result<(), Refusal> {
            if self.refusing == Some("holding") {
                return Err(Refusal("refused at holding".to_owned()));
            }
            Ok(())
        }

        fn source(&self, _: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("the program's sources are atomos's own".to_owned()))
        }

        fn built(&self, _: &[u8; 32]) -> Option<Rootfs> {
            let kept = self.kept?;
            let mut results = Rootfs::new();
            results
                .write(&format!("/{COMPILED}"), kept, 0o644)
                .expect("written");
            Some(results)
        }

        fn keep(&self, key: &[u8; 32], _: &Rootfs) {
            self.keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(*key);
        }

        fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("an object is no kernel module".to_owned()))
        }

        fn environment(&self) -> &dyn Sandbox {
            &self.compiler
        }
    }

    /// The image's sandbox: it runs nothing, and gives the facility, if any.
    struct Machine<'a>(Option<&'a Workshop>);

    impl Sandbox for Machine<'_> {
        fn run(
            &self,
            _: &mut Rootfs,
            _: &[Vec<String>],
            _: &BTreeMap<String, String>,
        ) -> Result<(), Refusal> {
            Ok(())
        }

        fn facility(&self) -> Option<&dyn Facility> {
            self.0.map(|facility| facility as &dyn Facility)
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Root)
        }
    }

    /// A step that attaches as `attachments` says.
    fn step(attachments: Option<&str>) -> Step {
        let step = Step::new(ID, "Compile the XDP ingress program", LIMIT);
        match attachments {
            Some(attachments) => step.with("attachments", attachments),
            None => step,
        }
    }

    /// The SHA-256 of `object`, in hexadecimal.
    fn digest(object: &[u8]) -> String {
        let mut hasher = atomos_cryptography::digest::Sha256::new();
        hasher.update(object);
        hex::encode(hasher.finish())
    }

    /// `step` run with `facility`, a compile held to the digest of the
    /// stand-in compiler's object: what it came to, and the image.
    fn ran(facility: Option<&Workshop>, step: &Step) -> (Result<(), Error>, Rootfs) {
        ran_pinned(facility, step, Some(&digest(COMPILED_BYTES)))
    }

    /// `step` run with `facility`, a compile held to `pinned`, or to the
    /// digest `atomos-node` pins where that is none: what it came to, and
    /// the image.
    fn ran_pinned(
        facility: Option<&Workshop>,
        step: &Step,
        pinned: Option<&str>,
    ) -> (Result<(), Error>, Rootfs) {
        let mut image = Rootfs::new();
        let (sources, written) = (Sources::new("."), Written::default());
        let mut build = Build {
            image: &mut image,
            sources: &sources,
            sandbox: &Machine(facility),
            written: &written,
        };
        let done = match pinned {
            Some(pinned) => Ingress.laid(step, &mut build, pinned),
            None => Ingress.run(step, &mut build),
        };
        (done, image)
    }

    fn said(result: Result<(), Error>) -> String {
        atomos_journal::said(&result.expect_err("refused"))
    }

    #[test]
    fn the_object_is_compiled_once_kept_and_laid_where_the_loader_reads_it() {
        let workshop = Workshop::default();
        let (done, image) = ran(Some(&workshop), &step(Some("lan=early,dhcp@192.168.10.0")));
        done.expect("the step runs");
        assert_eq!(image.read(OBJECT), Some(COMPILED_BYTES));
        let unit = String::from_utf8_lossy(
            image
                .read("/etc/systemd/system/atomos-node.service")
                .expect("the unit"),
        )
        .into_owned();
        assert!(
            unit.contains(
                "\nExecStart=/usr/lib/atomos/atomos-node xdp lan=early,dhcp@192.168.10.0\n"
            ),
            "{unit}"
        );
        assert!(unit.contains("\nSupplementaryGroups=_kea\n"), "{unit}");
        for path in super::VLAN_OFFLOADS {
            assert_eq!(image.read(path), Some(super::VLAN_OFFLOAD_TEXT.as_bytes()));
        }
        let asked = workshop
            .compiler
            .asked
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(asked, commands());
        assert_eq!(
            workshop
                .keys
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
    }

    #[test]
    fn a_kept_object_is_laid_and_nothing_is_compiled() {
        let workshop = Workshop {
            kept: Some(b"\x7fELF kept"),
            ..Workshop::default()
        };
        let (done, image) = ran(Some(&workshop), &step(Some("uplink=early")));
        done.expect("the step runs");
        assert_eq!(image.read(OBJECT), Some(&b"\x7fELF kept"[..]));
        assert_eq!(
            workshop
                .compiler
                .asked
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner),
            Vec::<Vec<String>>::new()
        );
    }

    #[test]
    fn each_refusal_is_the_step_s_end_and_says_what_it_was_doing() {
        for (workshop, expected) in [
            (
                Workshop {
                    refusing: Some("packages"),
                    ..Workshop::default()
                },
                "naming the environment's packages",
            ),
            (
                Workshop {
                    refusing: Some("holding"),
                    ..Workshop::default()
                },
                "holding the environment to its key",
            ),
            (
                Workshop {
                    compiler: Compiler {
                        refuses: true,
                        ..Compiler::default()
                    },
                    ..Workshop::default()
                },
                "compiling the XDP program",
            ),
            (
                Workshop {
                    compiler: Compiler {
                        leaves_nothing: true,
                        ..Compiler::default()
                    },
                    ..Workshop::default()
                },
                "the compiler made no ingress.o",
            ),
        ] {
            let (done, image) = ran(Some(&workshop), &step(Some("lan=early")));
            let said = said(done);
            assert!(said.contains(expected), "{said}");
            assert!(image.read(OBJECT).is_none(), "{said}");
        }
    }

    #[test]
    fn a_compile_of_another_digest_than_the_pinned_one_is_refused_and_never_kept() {
        // The stand-in compiler's object is no compile of the sources: held
        // to the digest atomos-node pins, it is refused, naming both
        // digests, and neither laid nor kept.
        let workshop = Workshop::default();
        let (done, image) = ran_pinned(Some(&workshop), &step(Some("lan=early")), None);
        let said = said(done);
        assert!(
            said.contains(&format!(
                "the compiled XDP object has the SHA-256 {}, where atomos-node pins \
                 {OBJECT_SHA256}",
                digest(COMPILED_BYTES)
            )),
            "{said}"
        );
        assert!(image.read(OBJECT).is_none(), "{said}");
        assert!(
            workshop
                .keys
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "{said}"
        );
        // One byte changed in what was pinned is refused all the same.
        let mut changed = COMPILED_BYTES.to_vec();
        changed[1] ^= 1;
        let (done, _) = ran_pinned(
            Some(&Workshop::default()),
            &step(Some("lan=early")),
            Some(&digest(&changed)),
        );
        let refused = atomos_journal::said(&done.expect_err("refused"));
        assert!(refused.contains(&digest(COMPILED_BYTES)), "{refused}");
        assert!(refused.contains(&digest(&changed)), "{refused}");
    }

    #[test]
    fn a_result_kept_without_its_object_is_refused() {
        struct Emptied(Workshop);
        impl Facility for Emptied {
            fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
                self.0.packages(names)
            }
            fn holds_only(&self, root: &Rootfs, named: &[Package]) -> Result<(), Refusal> {
                self.0.holds_only(root, named)
            }
            fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
                self.0.source(pinned)
            }
            fn built(&self, _: &[u8; 32]) -> Option<Rootfs> {
                Some(Rootfs::new())
            }
            fn keep(&self, key: &[u8; 32], result: &Rootfs) {
                self.0.keep(key, result);
            }
            fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
                self.0.sign_module(module)
            }
            fn environment(&self) -> &dyn Sandbox {
                self.0.environment()
            }
        }
        struct Beside(Emptied);
        impl Sandbox for Beside {
            fn run(
                &self,
                _: &mut Rootfs,
                _: &[Vec<String>],
                _: &BTreeMap<String, String>,
            ) -> Result<(), Refusal> {
                Ok(())
            }
            fn facility(&self) -> Option<&dyn Facility> {
                Some(&self.0)
            }
        }
        let emptied = Beside(Emptied(Workshop::default()));
        let facility = emptied.0.0.sign_module(b"").expect_err("no module");
        assert!(facility.0.contains("no kernel module"));
        let source = emptied
            .0
            .source(&Pinned {
                url: "",
                sha256: "",
                size: 0,
                checksums: "",
                key: b"",
                key_sha256: "",
            })
            .expect_err("nothing fetched");
        assert!(source.0.contains("atomos's own"));
        assert!(emptied.packages().is_none());
        assert!(
            emptied
                .run(&mut Rootfs::new(), &[], &BTreeMap::new())
                .is_ok()
        );
        let mut image = Rootfs::new();
        let (sources, written) = (Sources::new("."), Written::default());
        let done = Ingress.run(
            &step(Some("lan=early")),
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox: &emptied,
                written: &written,
            },
        );
        assert!(said(done).contains("the compiler made no ingress.o"));
    }

    #[test]
    fn a_build_without_a_facility_or_a_step_without_its_attachments_is_refused() {
        assert!(said(ran(None, &step(Some("lan=early"))).0).contains("no build facility"));
        let workshop = Workshop::default();
        assert!(said(ran(Some(&workshop), &step(None)).0).contains("no attachments"));
        assert!(said(ran(Some(&workshop), &step(Some("lan=boot"))).0).contains("boot"));
    }

    #[test]
    fn the_key_moves_with_every_package_the_module_s_code_and_the_pin() {
        let package = |version: &str| Package {
            name: "clang-19".to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "cd".repeat(32),
        };
        let once = key(1, &[package("1")], OBJECT_SHA256);
        assert_eq!(once, key(1, &[package("1")], OBJECT_SHA256));
        assert_ne!(once, key(2, &[package("1")], OBJECT_SHA256));
        assert_ne!(once, key(1, &[package("2")], OBJECT_SHA256));
        // A kept result is one the pin it was kept under admitted.
        assert_ne!(once, key(1, &[package("1")], &"00".repeat(32)));
    }

    #[test]
    fn the_object_is_built_from_source_and_signed_by_nobody() {
        assert!(Ingress.builds_from_source());
        assert!(!Ingress.signs_kernel_modules());
    }

    #[test]
    fn the_compile_is_one_command_in_the_sources_directory() {
        let words = commands().concat().join(" ");
        assert_eq!(
            words,
            "env -C /usr/src/atomos-xdp clang-19 -target bpf -mcpu=v3 -O2 -nostdinc -Wall \
             -Wextra -Werror -c ingress.c -o ingress.o"
        );
    }
}
