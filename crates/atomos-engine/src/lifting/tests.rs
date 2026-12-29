// SPDX-License-Identifier: Apache-2.0

//! Lifting held to decision 0326's points 13, 14 and 18 and the study
//! `foreignsoftware`'s table (§5.4): each row of the table and each place
//! of the closed list with what it lifts to, and each breaker refused by
//! name. The lab's footprints are held beside the closed list, in
//! `places`'s tests, with the helpers here.

#![cfg(test)]

use std::collections::BTreeSet;

use atomos_composition::resource::{
    Account, Class, Content as Holds, Directory, DropIn, File, Group, Identifier, KernelModule,
    Link, Mode, Output, Owner, Setting, Sysctl, Tmpfiles, Unit, Value,
};
use atomos_composition::{Frame, Observed, Provenance, Resource};
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_objects::{
    DirectiveName, DropInTarget, Line, ModuleName, Name, NormalPath, Object, SectionName,
    SysctlKey, TreePath, UnitName,
};

use super::places::{Point, Scheduler};
use super::{Action, Granted, Lifted, Refused, Surroundings, lift};
use crate::sandbox::Changes;

/// The tree before the action: root's and a service's accounts, the
/// image's kernel, a file of the image's and the directories above.
fn below() -> Rootfs {
    tree([
        ("etc", Entry::directory(0o755)),
        (
            "etc/passwd",
            Entry::file(
                "root:x:0:0:root:/root:/bin/bash\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n",
                0o644,
            ),
        ),
        (
            "etc/group",
            Entry::file("root:x:0:\nmessagebus:x:101:\nadm:x:4:\n", 0o644),
        ),
        ("etc/example.conf", Entry::file("kept\n", 0o644)),
        ("opt", Entry::directory(0o755)),
        ("usr", Entry::directory(0o755)),
        ("usr/lib", Entry::directory(0o755)),
        ("usr/lib/modules", Entry::directory(0o755)),
        ("usr/lib/modules/7.3.10", Entry::directory(0o755)),
        ("var", Entry::directory(0o755)),
    ])
}

/// A tree of `entries`, held to nothing but the rules a layer's tree is.
#[expect(
    clippy::disallowed_methods,
    reason = "a layer as the sandbox reads it back, systemd's directories open to it, as lifting is handed one (ci/owners.tsv)"
)]
pub(super) fn tree<'a>(entries: impl IntoIterator<Item = (&'a str, Entry)>) -> Rootfs {
    Rootfs::seeded(
        entries
            .into_iter()
            .map(|(key, entry)| (key.to_owned(), entry))
            .collect(),
    )
    .expect("a tree")
}

/// A layer that left `entries` and took `gone` away.
fn layer<const N: usize>(entries: [(&str, Entry); N], gone: &[&str]) -> Changes {
    Changes {
        gone: gone.iter().map(|key| (*key).to_owned()).collect(),
        kept: tree(entries),
    }
}

/// A path of the vocabulary, as a test writes one: the lab's table in
/// `places` names its claims by it.
pub(super) fn path(text: &str) -> NormalPath {
    NormalPath::read(text).expect("a path")
}

fn name(text: &str) -> Name {
    Name::read(text).expect("a name")
}

/// The provenance every action of these tests has, a frame of its own:
/// the lab's table in `places` lifts its runs with it.
pub(super) fn provenance() -> Provenance {
    Provenance::new(Frame {
        module: name("project"),
        instance: name("site"),
    })
}

/// What an action claiming `outputs` lifts from `changes` over `below`.
fn lifted_by(
    changes: &Changes,
    below: &Rootfs,
    outputs: &[Output],
    writes_tree: bool,
    secrets: &[Granted<'_>],
) -> Result<Lifted, Refused> {
    let provenance = provenance();
    let outputs: BTreeSet<Output> = outputs.iter().cloned().collect();
    let build_host = BTreeSet::from(["6.12.122+deb13-cloud-amd64".to_owned(), "7.3.10".to_owned()]);
    let pools = [path("/tank/data")];
    lift(
        changes,
        below,
        &Action {
            provenance: &provenance,
            program: &path("/opt/example/install"),
            outputs: &outputs,
            writes_tree,
            secrets,
        },
        &Surroundings {
            build_host: &build_host,
            pools: &pools,
        },
    )
}

/// What an action claiming `/opt/example` lifts from `changes`.
fn lifted(changes: &Changes) -> Result<Lifted, Refused> {
    lifted_by(
        changes,
        &below(),
        &[Output::Subtree(path("/opt/example"))],
        false,
        &[],
    )
}

/// The identifiers of a refusal's reasons, each with what it says.
fn refusals(refused: &Refused) -> Vec<(&'static str, String)> {
    refused
        .reasons
        .iter()
        .map(|reason| (reason.id(), reason.text.clone()))
        .collect()
}

/// The identifiers and subjects of what was found.
fn found(lifted: &Lifted) -> Vec<(&'static str, Option<String>)> {
    lifted
        .findings
        .iter()
        .map(|finding| (finding.id(), finding.subject.clone()))
        .collect()
}

/// The resources lifted, without their provenance, which each test holds
/// once ([`normalising::every_resource_carries_the_action_s_provenance`]).
fn resources(lifted: &Lifted) -> Vec<Resource> {
    lifted
        .observed
        .iter()
        .map(|observed| observed.resource.clone())
        .collect()
}

fn owner(user: &str, group: &str) -> Owner {
    Owner {
        user: name(user),
        group: name(group),
    }
}

fn mode(bits: u16) -> Mode {
    Mode::new(bits).expect("a mode")
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    atomos_cryptography::digest::content(bytes)
}

/// A private key's opening line, made where it is used, so that this
/// file holds no line a scan for keys would find.
fn armour(label: &str) -> String {
    format!("-----BEGIN {label} PRIVATE {}-----", "KEY")
}

mod normalising {
    use super::{
        Entry, File, Holds, Observed, Output, Resource, below, digest, layer, lifted, lifted_by,
        mode, owner, path, provenance, resources,
    };

    /// Verifies: REQ-BUILD-758. Technique: metamorphic. Oracle: the overlay's
    /// copy-up (overlayfs(5)): a layer holding what the tree held, copied up
    /// unchanged, lifts to nothing, and adding such copies to a layer
    /// changes nothing of what it lifts to.
    #[test]
    fn a_copy_up_that_changed_nothing_is_no_change() {
        let unchanged = layer(
            [
                ("etc", Entry::directory(0o755)),
                ("etc/example.conf", Entry::file("kept\n", 0o644)),
                ("opt", Entry::directory(0o755)),
            ],
            &[],
        );
        let nothing = lifted(&unchanged).expect("lifted");
        assert!(nothing.observed.is_empty() && nothing.kept.is_empty());
        assert_eq!(nothing.summary(), "changed nothing");

        let alone = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("a", 0o644)),
            ],
            &[],
        );
        let with_copies = layer(
            [
                ("etc", Entry::directory(0o755)),
                ("etc/example.conf", Entry::file("kept\n", 0o644)),
                ("opt", Entry::directory(0o755)),
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("a", 0o644)),
            ],
            &[],
        );
        assert_eq!(
            resources(&lifted(&alone).expect("lifted")),
            resources(&lifted(&with_copies).expect("lifted"))
        );
        // A copy whose mode, owner or attributes changed is a change.
        for changed in [
            Entry::file("kept\n", 0o600),
            Entry::file("kept\n", 0o644).owned_by(atomos_modulekit::rootfs::Owner::user(100, 101)),
            Entry::file("kept\n", 0o644).with_xattr("user.a", "b"),
            Entry::file("changed\n", 0o644),
        ] {
            let refused = lifted(&layer([("etc/example.conf", changed)], &[]))
                .expect_err("a change outside the claim");
            assert_eq!(refused.reasons.len(), 1);
        }
    }

    /// Verifies: REQ-BUILD-758. Technique: partition (one representative of
    /// each class dropped, and of none). Oracle: decision 0326 points 14
    /// and 17 -- logs, caches, a machine's identity, bytecode stamped with
    /// a time in a cache and what a booted machine mounts over are dropped
    /// and counted; bytecode based on its source's hash is kept (PEP 552),
    /// and so is bytecode beside the sources (PEP 3147).
    #[test]
    fn what_no_image_keeps_is_dropped_by_its_class_and_counted() {
        let timed = [b"\x0b\x0e\x0d\x0a".as_slice(), &[0, 0, 0, 0], b"stamp"].concat();
        let unchecked = [b"\x0b\x0e\x0d\x0a".as_slice(), &[1, 0, 0, 0], b"hash"].concat();
        let checked = [b"\x0b\x0e\x0d\x0a".as_slice(), &[3, 0, 0, 0], b"hash"].concat();
        let changes = layer(
            [
                ("etc/ld.so.cache", Entry::file("cache", 0o644)),
                ("etc/machine-id", Entry::file("0123", 0o444)),
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/__pycache__", Entry::directory(0o755)),
                (
                    "opt/example/__pycache__/a.cpython-313.pyc",
                    Entry::file(timed.clone(), 0o644),
                ),
                (
                    "opt/example/__pycache__/b.cpython-313.pyc",
                    Entry::file(unchecked.clone(), 0o644),
                ),
                (
                    "opt/example/__pycache__/c.cpython-313.pyc",
                    Entry::file(checked.clone(), 0o644),
                ),
                ("opt/example/d.pyc", Entry::file(timed.clone(), 0o644)),
                ("run/example.pid", Entry::file("1", 0o644)),
                ("tmp/scratch", Entry::file("x", 0o644)),
                ("usr/share/mime/mime.cache", Entry::file("m", 0o644)),
                ("var/cache/example/index", Entry::file("i", 0o644)),
                ("var/lib/dbus/machine-id", Entry::file("0123", 0o444)),
                ("var/log/example.log", Entry::file("started", 0o644)),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        let directory = |text: &str| {
            Resource::Directory(atomos_composition::resource::Directory {
                path: path(text),
                mode: mode(0o755),
                owner: owner("root", "root"),
                exclusive: false,
            })
        };
        let file = |text: &str, bytes: &[u8]| {
            Resource::File(File {
                path: path(text),
                content: Holds::Laid(digest(bytes)),
                mode: mode(0o644),
                owner: owner("root", "root"),
                replaces: false,
            })
        };
        // Bytecode based on its source's hash, and bytecode beside the
        // sources, which may be a program's only code, are kept.
        assert_eq!(
            resources(&lifted),
            [
                directory("/opt/example"),
                directory("/opt/example/__pycache__"),
                file("/opt/example/__pycache__/b.cpython-313.pyc", &unchecked),
                file("/opt/example/__pycache__/c.cpython-313.pyc", &checked),
                file("/opt/example/d.pyc", &timed),
            ]
        );
        assert_eq!(
            lifted.summary(),
            "made 3 files and 2 directories under /opt/example; dropped 1 log, 3 caches, 2 \
             machine identities, 1 time-stamped bytecode file and 2 runtime files"
        );
    }

    /// Verifies: REQ-BUILD-762. Technique: partition. Oracle: decision 0326
    /// point 14 -- every resource lifted carries the action's provenance.
    #[test]
    fn every_resource_carries_the_action_s_provenance() {
        let changes = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("a", 0o644)),
            ],
            &[],
        );
        let lifted = lifted_by(
            &changes,
            &below(),
            &[Output::Subtree(path("/opt/example"))],
            false,
            &[],
        )
        .expect("lifted");
        assert_eq!(lifted.observed.len(), 2);
        assert!(
            lifted
                .observed
                .iter()
                .all(|Observed { provenance: by, .. }| *by == provenance())
        );
    }
}

mod secrets {
    use super::{Entry, Granted, Output, armour, below, layer, lifted, lifted_by, path, refusals};

    fn refused_as(
        entry_key: &str,
        entry: Entry,
        granted: &[Granted<'_>],
    ) -> Vec<(&'static str, String)> {
        let changes = layer(
            [("opt/example", Entry::directory(0o755)), (entry_key, entry)],
            &[],
        );
        refusals(
            &lifted_by(
                &changes,
                &below(),
                &[Output::Subtree(path("/opt/example"))],
                false,
                granted,
            )
            .expect_err("refused"),
        )
    }

    /// Verifies: REQ-BUILD-759. Technique: partition (each kind of key and
    /// keystore once; a certificate, a line that only names the words, and
    /// a file whose first bytes resemble none, refused by nothing).
    /// Oracle: decision 0326 point 14 -- private keys, keystores and SSH
    /// host keys are hard errors by kind (the study's §4.2: Elasticsearch's
    /// keystore and PKCS #12 certificates, a generated CA's key).
    #[test]
    fn a_generated_key_or_keystore_is_refused_by_its_kind() {
        let key = format!("certificate first\n{}\nMIIE\n", armour("RSA"));
        let pkcs12 = [
            0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03, 0x30, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48,
            0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
        ];
        let lucene = [&[0x3f, 0xd7, 0x6c, 0x17, 22][..], b"elasticsearch.keystore"].concat();
        for (key_path, bytes, said) in [
            ("opt/example/key.pem", key.into_bytes(), "a private key"),
            (
                "opt/example/a.jks",
                vec![0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2],
                "a keystore (Java's JKS)",
            ),
            (
                "opt/example/a.jceks",
                vec![0xce, 0xce, 0xce, 0xce, 0, 0, 0, 2],
                "a keystore (Java's JCEKS)",
            ),
            (
                "opt/example/http.p12",
                pkcs12.to_vec(),
                "a keystore (PKCS #12)",
            ),
            (
                "opt/example/elasticsearch.keystore",
                lucene,
                "a keystore (a Lucene codec's keystore)",
            ),
        ] {
            assert_eq!(
                refused_as(key_path, Entry::file(bytes, 0o600), &[]),
                [(
                    "generated-secret",
                    format!(
                        "/{key_path} holds {said}: every machine of the image would share it \
                         (decision 0326 point 14)"
                    )
                )]
            );
        }
        let changes = layer(
            [
                ("etc/ssh", Entry::directory(0o755)),
                ("etc/ssh/ssh_host_ed25519_key", Entry::file("opaque", 0o600)),
            ],
            &[],
        );
        assert_eq!(
            refusals(&lifted(&changes).expect_err("refused")),
            [(
                "generated-secret",
                "/etc/ssh/ssh_host_ed25519_key holds an SSH host key: every machine of the \
                 image would share it (decision 0326 point 14)"
                    .to_owned()
            )]
        );
        // What only resembles one is no key.
        for bytes in [
            b"-----BEGIN CERTIFICATE-----\nMIIB\n".to_vec(),
            format!("grep '{}' *.pem\n", "PRIVATE KEY").into_bytes(),
            vec![0x30, 0x03, 0x02, 0x01, 0x02],
            vec![0x30, 0x03, 0x02, 0x01, 0x03],
            vec![0x30, 0x80, 0x02, 0x01, 0x03],
            vec![0x30, 0x05, 0x02, 0x01, 0x03, 0x30, 0x00],
            vec![0x30, 0x85, 0, 0, 0, 0, 1],
            vec![0x31, 0x00],
            Vec::new(),
            vec![0x30],
            vec![0x30, 0x82, 0x01],
            vec![
                0x30, 0x0f, 0x02, 0x01, 0x03, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
                0x0d, 0x01, 0x07, 0x03,
            ],
            vec![0x3f, 0xd7, 0x6c, 0x17, 4, b'c', b'o', b'd', b'e'],
            vec![0x3f, 0xd7, 0x6c, 0x17],
        ] {
            let changes = layer(
                [
                    ("opt/example", Entry::directory(0o755)),
                    ("opt/example/a", Entry::file(bytes, 0o644)),
                ],
                &[],
            );
            assert!(lifted(&changes).is_ok());
        }
    }

    /// Verifies: REQ-BUILD-759. Technique: partition (raw, hexadecimal in
    /// each case, base64 standard and URL-safe at each of the three places
    /// a run of bytes can start in base64's groups), boundary (an empty
    /// secret finds nothing; a log the image drops). Oracle: decision 0326
    /// point 9 -- a granted secret's bytes, raw, base64 or hexadecimal,
    /// wherever written, fail the command; RFC
    /// 4648 sections 4 and 5.
    #[test]
    fn a_granted_secret_s_bytes_are_refused_however_written() {
        let secret = b"licence:\xfb\xff\xfe-0123456789";
        let granted = [Granted {
            name: "vendor-licence",
            bytes: secret,
        }];
        let base64 = |bytes: &[u8]| atomos_cryptography::base64::encode(bytes);
        let mut forms: Vec<(Vec<u8>, &str)> = vec![
            ([b"log: ".as_slice(), secret, b"\n"].concat(), ""),
            (hex::encode(secret).into_bytes(), ", in hexadecimal"),
            (hex::encode_upper(secret).into_bytes(), ", in hexadecimal"),
        ];
        for before in [&b""[..], b"a", b"ab"] {
            let standard = base64(&[before, secret, b"tail"].concat());
            forms.push((standard.clone().into_bytes(), ", in base64"));
            forms.push((
                standard.replace('+', "-").replace('/', "_").into_bytes(),
                ", in base64",
            ));
        }
        for (bytes, written) in forms {
            assert_eq!(
                refused_as("opt/example/log", Entry::file(bytes, 0o644), &granted),
                [(
                    "generated-secret",
                    format!(
                        "/opt/example/log holds the bytes of the secret vendor-licence{written}: \
                         a secret granted to an action never reaches its results (decision 0326 \
                         point 9)"
                    )
                )]
            );
        }
        // In a log the image drops, too: the action wrote them.
        let logged = base64(&[b"token=".as_slice(), secret].concat());
        assert_eq!(
            refused_as("var/log/example.log", Entry::file(logged, 0o644), &granted)[0].0,
            "generated-secret"
        );
        let empty = [Granted {
            name: "empty",
            bytes: b"",
        }];
        let changes = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("anything", 0o644)),
            ],
            &[],
        );
        assert!(
            lifted_by(
                &changes,
                &below(),
                &[Output::Subtree(path("/opt/example"))],
                false,
                &empty
            )
            .is_ok()
        );
        // Its bytes are never said.
        assert_eq!(
            format!("{:?}", granted[0]),
            "Granted { name: \"vendor-licence\", .. }"
        );
    }

    /// Verifies: REQ-BUILD-760. Technique: partition (a component that is
    /// the release, one ending in it after a `-`, one that only holds it,
    /// and a release the image's own kernel is). Oracle: decision 0326
    /// point 14 and the study's §4.2 (VirtualBox's modules built for the
    /// build host's kernel).
    #[test]
    fn a_path_naming_the_build_machine_s_kernel_is_refused() {
        let release = "6.12.122+deb13-cloud-amd64";
        for key_path in [
            format!("usr/lib/modules/{release}"),
            format!("usr/src/linux-headers-{release}"),
        ] {
            let changes = layer([(key_path.as_str(), Entry::directory(0o755))], &[]);
            assert_eq!(
                refusals(
                    &super::lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")
                ),
                [(
                    "build-host-leaked",
                    format!(
                        "/{key_path} names the release of the build machine's kernel, \
                         {release}: the build machine's, which no machine of the image runs, so \
                         the path leads nowhere there (decision 0326 point 14)"
                    )
                )]
            );
        }
        // The image's own kernel, and a name that only holds the release.
        for key_path in [
            "usr/lib/modules/7.3.10/extra",
            "opt/tool6.12.122+deb13-cloud-amd64",
        ] {
            let changes = layer([(key_path, Entry::directory(0o755))], &[]);
            assert!(super::lifted_by(&changes, &below(), &[], true, &[]).is_ok());
        }
    }
}

mod closed_list {
    use super::{
        Entry, File, Holds, Point, Resource, below, digest, found, layer, lifted, lifted_by, mode,
        owner, path, refusals, resources,
    };

    /// One path of each place of the closed list that is so by its place.
    const PLACED: [(&str, Point); 16] = [
        ("usr/lib/binfmt.d/example.conf", Point::BinaryFormat),
        (
            "usr/lib/systemd/system-generators/example",
            Point::Generator,
        ),
        (
            "usr/local/lib/systemd/system-generators/example",
            Point::Generator,
        ),
        (
            "usr/local/lib/systemd/system/socket.d/example.conf",
            Point::TopLevelDropIn,
        ),
        (
            "usr/local/share/dbus-1/system-services/org.example.service",
            Point::BusActivation,
        ),
        (
            "etc/systemd/system/service.d/example.conf",
            Point::TopLevelDropIn,
        ),
        (
            "usr/share/dbus-1/system-services/org.example.service",
            Point::BusActivation,
        ),
        ("etc/ld.so.preload", Point::LoaderPreload),
        ("etc/ld.so.conf.d/example.conf", Point::LoaderPath),
        ("etc/pam.d/example", Point::Pam),
        (
            "usr/lib/x86_64-linux-gnu/libnss_example.so.2",
            Point::NameService,
        ),
        ("etc/sudoers.d/example", Point::Sudoers),
        ("usr/share/polkit-1/rules.d/50-example.rules", Point::Polkit),
        (
            "usr/local/share/ca-certificates/example.crt",
            Point::TrustStore,
        ),
        (
            "etc/dpkg/dpkg.cfg.d/example",
            Point::PackageManagerConfiguration,
        ),
        (
            "etc/apt/apt.conf.d/50example",
            Point::PackageFetcherConfiguration,
        ),
    ];

    /// One file of each place that is so by what it says.
    const SAID: [(&str, &str, Point); 17] = [
        // A rule as udev reads it: a comment's backslash continues nothing,
        // a continued line joins with no blank, a carriage return ends a
        // line, a quote in a key's attribute opens no value, and the keys
        // before one udev cannot read are held all the same.
        (
            "etc/udev/rules.d/80-example.rules",
            "# a comment \\\nRUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/81-example.rules",
            "KERNEL==\"sda\", RU\\\nN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/82-example.rules",
            "# a comment\rRUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/83-example.rules",
            "ENV{\"}!=\"x\", RUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/84-example.rules",
            "RUN+=\"/usr/bin/example\", MODE=\"0660\n",
            Point::UdevProgram,
        ),
        // A quote a backslash takes into the value ends no value, as udev
        // reads it; in `e"..."` a backslash takes any character.
        (
            "etc/udev/rules.d/96-example.rules",
            "ENV{X}=\"a\\\"\", RUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/97-example.rules",
            "ENV{X}=e\"a\\\\\", RUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/95-example.rules",
            "IMPORT{file}=\"/opt/example/env\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/92-example.rules",
            "KERNEL==\"sda\" RUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "usr/local/lib/udev/rules.d/93-example.rules",
            "SUBSYSTEM==\"net\", TAG+=\"systemd\", ENV{SYSTEMD_WANTS}+=\"example.service\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/94-example.rules",
            "KERNEL==\"sda\", \\\n  RUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "usr/lib/tmpfiles.d/example.conf",
            "d /var/lib/example 0750 root root -\nL /etc/x - - - - /var/x\n",
            Point::Tmpfiles,
        ),
        (
            "etc/udev/rules.d/90-example.rules",
            "ACTION==\"add\", RUN+=\"/usr/bin/example\"\n",
            Point::UdevProgram,
        ),
        (
            "usr/lib/udev/rules.d/90-example.rules",
            "KERNEL==\"a,b\", PROGRAM=\"/usr/bin/id\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/udev/rules.d/91-example.rules",
            "IMPORT{program}=\"/usr/bin/id\"\n",
            Point::UdevProgram,
        ),
        (
            "etc/modprobe.d/example.conf",
            "install example /bin/true\n",
            Point::ModprobeCommand,
        ),
        (
            "usr/lib/modprobe.d/example.conf",
            "remove example \\\n /bin/true\n",
            Point::ModprobeCommand,
        ),
    ];

    /// Verifies: REQ-BUILD-761. Technique: partition (every place of the
    /// closed list, by its place or by what its file says). Oracle:
    /// decision 0326 point 13 -- each is held until acknowledged, its path
    /// the subject, where no typed form exists, and laid as any file is:
    /// within what the action claims.
    #[test]
    fn every_activation_point_without_a_typed_form_is_held_by_its_path() {
        let mut seen = std::collections::BTreeSet::new();
        let placed = PLACED.map(|(key, point)| (key, "laid\n", point));
        for (key, text, point) in placed.into_iter().chain(SAID) {
            assert_eq!(Point::at(key).unwrap_or(point), point, "{key}");
            seen.insert(point);
            let changes = layer([(key, Entry::file(text, 0o644))], &[]);
            // Unclaimed, it is refused besides.
            assert_eq!(
                refusals(&lifted(&changes).expect_err("unclaimed"))[0].0,
                "landed-out-of-place",
                "{key}"
            );
            let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held, not refused");
            assert_eq!(
                found(&lifted),
                [("activation-point-laid", Some(format!("/{key}")))],
                "{key}"
            );
            assert_eq!(
                lifted.findings[0].text,
                format!(
                    "/{key} is {point}: it runs or is trusted outside every review (decision \
                     0326 point 13); a project that means it acknowledges this path for the \
                     facts its finding names"
                )
            );
            assert_eq!(
                lifted.findings[0].facts.as_deref(),
                Some(hex::encode(super::digest(text.as_bytes())).as_str())
            );
            assert!(lifted.kept.contains_key(key));
            assert_eq!(
                resources(&lifted),
                [Resource::File(File {
                    path: path(&format!("/{key}")),
                    content: Holds::Laid(digest(text.as_bytes())),
                    mode: mode(0o644),
                    owner: owner("root", "root"),
                    replaces: false,
                })]
            );
            let (parent, _) = key.rsplit_once('/').expect("a directory");
            assert_eq!(
                lifted.summary(),
                format!("made 1 file under /{parent}; held 1 activation point")
            );
        }
        // Every point is held here or has a typed form, never both.
        assert!(
            Point::ALL
                .iter()
                .all(|point| seen.contains(point) != point.typed())
        );
    }

    /// Verifies: REQ-BUILD-761. Technique: breaker (each point with a typed
    /// form: a kernel parameter naming a program the kernel runs as root,
    /// by name, by its slashed spelling, ignored on error; the service
    /// manager's own configuration and its drop-ins, system's and
    /// user's). Oracle: decision 0326 point 13, amended 2026-12-29 -- each
    /// makes root or every service run a program a command laid, and is
    /// refused, saying how a project declares what it meant.
    #[test]
    fn every_activation_point_with_a_typed_form_is_refused_saying_how_to_declare_it() {
        let mut seen = std::collections::BTreeSet::new();
        let sysctl = "a kernel parameter naming a program the kernel runs as root, which has a \
                      typed form a person declares (decision 0326 point 13); a project that \
                      means it declares the kernel parameter as a Sysctl resource of its own";
        let manager = "the service manager's own configuration, which has a typed form a person \
                       declares (decision 0326 point 13); a project that means it declares a \
                       DropIn resource on the service manager, system.conf or user.conf";
        for (key, text, point, why) in [
            (
                "etc/sysctl.d/50-core.conf",
                "kernel.core_pattern = |/usr/bin/example %p\n",
                Point::KernelProgram,
                sysctl,
            ),
            (
                "etc/sysctl.d/50-modprobe.conf",
                "kernel.modprobe = /opt/example/x\n",
                Point::KernelProgram,
                sysctl,
            ),
            (
                "usr/lib/sysctl.d/50-poweroff.conf",
                "kernel/poweroff_cmd = /opt/example/x\n",
                Point::KernelProgram,
                sysctl,
            ),
            (
                "etc/sysctl.conf",
                "-kernel.hotplug = /opt/example/x\n",
                Point::KernelProgram,
                sysctl,
            ),
            (
                "etc/systemd/system.conf.d/50-example.conf",
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/opt/example/x.so\n",
                Point::ManagerConfiguration,
                manager,
            ),
            (
                "usr/lib/systemd/user.conf.d/50-example.conf",
                "[Manager]\nDefaultEnvironment=PATH=/opt/example/bin\n",
                Point::ManagerConfiguration,
                manager,
            ),
            (
                "etc/systemd/system.conf",
                "[Manager]\nManagerEnvironment=LD_PRELOAD=/opt/example/x.so\n",
                Point::ManagerConfiguration,
                manager,
            ),
        ] {
            seen.insert(point);
            let changes = layer([(key, Entry::file(text, 0o644))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!("/{key} may not be laid by this action: it sets {why}")
                )],
                "{key}"
            );
        }
        assert!(
            Point::ALL
                .iter()
                .all(|point| point.typed() == seen.contains(point))
        );
    }

    /// Verifies: REQ-BUILD-761. Technique: partition (what lies beside each
    /// place and is not it). Oracle: the closed list is closed -- a unit's
    /// own drop-in, a file named as a place is in another directory, and a
    /// library that is no name service's module are no activation points.
    #[test]
    fn what_only_lies_near_the_closed_list_is_not_on_it() {
        for key in [
            "etc/systemd/system/example.service.d/override.conf",
            "etc/systemd/system/a.service.d/x.conf",
            "etc/ld.so.preloaded",
            "opt/example/etc/pam.d/example",
            "usr/lib/x86_64-linux-gnu/libexample.so.1",
            "etc/rc.local",
            "etc/rcX.d/S01x",
        ] {
            assert_eq!(Point::at(key), None, "{key}");
        }
        assert_eq!(
            Point::at("etc/systemd/system/example-.service.d/a.conf"),
            Some(Point::TopLevelDropIn)
        );
        assert_eq!(Point::at("etc/systemd/system/x.y.d/a.conf"), None);
        assert_eq!(Point::at("etc/systemd/system/thing.d/a.conf"), None);
        // An activation point is held even where the action may write the
        // whole tree.
        let changes = layer(
            [("etc/ld.so.preload", Entry::file("/opt/x.so", 0o644))],
            &[],
        );
        let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
        assert_eq!(
            found(&lifted),
            [(
                "activation-point-laid",
                Some("/etc/ld.so.preload".to_owned())
            )]
        );
    }
}

mod kinds {
    use super::{
        Account, Class, DirectiveName, DropIn, DropInTarget, Entry, Group, Identifier,
        KernelModule, Line, ModuleName, Object, Resource, Scheduler, SectionName, Setting, Sysctl,
        SysctlKey, Tmpfiles, Unit, UnitName, Value, found, layer, lifted, mode, name, owner, path,
        refusals, resources,
    };

    fn section(
        name: &str,
        directives: &[(&str, &str)],
    ) -> (SectionName, Vec<(DirectiveName, Value)>) {
        (
            SectionName::read(name).expect("a section"),
            directives
                .iter()
                .map(|(directive, value)| {
                    (
                        DirectiveName::read(directive).expect("a directive"),
                        Value::text(Line::read(value).expect("a line")),
                    )
                })
                .collect(),
        )
    }

    /// Verifies: REQ-BUILD-762. Technique: partition (an account and a group
    /// made, a membership added to a group of the tree, an account taken
    /// away; a system's identifier and a person's at their boundary).
    /// Oracle: decision 0326 point 14 and the study's table -- accounts and
    /// groups are contributions to the accounts' aggregate, their
    /// identifiers the owner's to give, and what was taken away a claim.
    #[test]
    fn accounts_and_groups_are_contributions_to_the_accounts() {
        let changes = layer(
            [
                (
                    "etc/passwd",
                    Entry::file(
                        "root:x:0:0:root:/root:/bin/bash\nexample:x:999:999::/var/lib/example:/usr/sbin/nologin\n\
                         person:x:1000:1000::/home/person:/bin/bash\n",
                        0o644,
                    ),
                ),
                (
                    "etc/group",
                    Entry::file(
                        "root:x:0:\nmessagebus:x:101:\nadm:x:4:example\nexample:x:999:\nperson:x:1000:\n",
                        0o644,
                    ),
                ),
                ("etc/shadow", Entry::file("example:!:20000::::::\n", 0o640)),
                (
                    "etc/passwd-",
                    Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
                ),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        let account = |user: &str, class, home: &str, shell: &str, groups: &[&str]| {
            Resource::Account(Account {
                name: name(user),
                class,
                uid: Identifier::Allocated,
                groups: groups.iter().map(|group| name(group)).collect(),
                shell: path(shell),
                home: Some(path(home)),
            })
        };
        let group = |text: &str| {
            Resource::Group(Group {
                name: name(text),
                gid: Identifier::Allocated,
            })
        };
        assert_eq!(
            resources(&lifted),
            [
                account(
                    "example",
                    Class::System,
                    "/var/lib/example",
                    "/usr/sbin/nologin",
                    &["adm"]
                ),
                account("person", Class::Person, "/home/person", "/bin/bash", &[]),
                group("adm"),
                group("example"),
                group("person"),
            ]
        );
        assert_eq!(
            lifted.claims,
            [Object::Account(name("messagebus"))].into_iter().collect()
        );
        assert!(lifted.kept.is_empty());
        assert_eq!(lifted.summary(), "made 2 accounts and 3 groups");

        // A database after the action that is none is refused.
        let broken = layer([("etc/passwd", Entry::file("not an entry\n", 0o644))], &[]);
        assert_eq!(refusals(&refusal_of(&broken))[0].0, "landed-out-of-place");
        // Nor an entry whose name is none of the vocabulary's.
        let unnamed = layer(
            [("etc/group", Entry::file("root:x:0:\n-bad:x:5:\n", 0o644))],
            &[],
        );
        assert_eq!(refusals(&refusal_of(&unnamed))[0].0, "landed-out-of-place");
    }

    /// Verifies: REQ-BUILD-762. Technique: partition (a membership of a
    /// group no name of the vocabulary names; such a group taken away).
    /// Oracle: decision 0326 point 14 -- a database after the action whose
    /// names are none of the vocabulary's is refused.
    #[test]
    fn a_name_of_no_account_the_vocabulary_has_is_refused() {
        let member = layer(
            [
                (
                    "etc/passwd",
                    Entry::file(
                        "root:x:0:0:root:/root:/bin/bash\nexample:x:999:999::/:/usr/sbin/nologin\n",
                        0o644,
                    ),
                ),
                (
                    "etc/group",
                    Entry::file(
                        "root:x:0:\nmessagebus:x:101:\nadm:x:4:\n-bad:x:5:example\n",
                        0o644,
                    ),
                ),
            ],
            &[],
        );
        assert_eq!(refusals(&refusal_of(&member))[0].0, "landed-out-of-place");
        let before = super::tree([
            (
                "etc/passwd",
                Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
            ),
            ("etc/group", Entry::file("root:x:0:\n-old:x:7:\n", 0o644)),
        ]);
        let gone = layer([("etc/group", Entry::file("root:x:0:\n", 0o644))], &[]);
        assert_eq!(
            refusals(&super::lifted_by(&gone, &before, &[], true, &[]).expect_err("refused"))[0].0,
            "landed-out-of-place"
        );
    }

    fn refusal_of(changes: &super::Changes) -> super::Refused {
        lifted(changes).expect_err("refused")
    }

    /// Verifies: REQ-BUILD-762. Technique: partition (a unit in each of the
    /// two places, a unit's drop-in, a daemon's, a udev link's; a section
    /// named twice). Oracle: systemd.unit(5), systemd.syntax(7) -- each is
    /// the unit or drop-in its file says, rendered again by its writer.
    #[test]
    fn units_and_drop_ins_are_lifted_as_their_kinds() {
        let unit = "[Unit]\nDescription=Example\n[Service]\nExecStart=/opt/example/bin/example --serve\n\
                    [Unit]\nAfter=network.target\n[Install]\nWantedBy=multi-user.target\n";
        let changes = layer(
            [
                (
                    "usr/lib/systemd/system/example.service",
                    Entry::file(unit, 0o644),
                ),
                (
                    "etc/systemd/system/other.socket",
                    Entry::file("[Socket]\nListenStream=80\n", 0o644),
                ),
                (
                    "etc/systemd/system/example.service.d",
                    Entry::directory(0o755),
                ),
                (
                    "etc/systemd/system/example.service.d/limits.conf",
                    Entry::file("[Service]\nMemoryMax=1G\n", 0o644),
                ),
                ("etc/systemd/journald.conf.d", Entry::directory(0o755)),
                (
                    "etc/systemd/journald.conf.d/size.conf",
                    Entry::file("[Journal]\nSystemMaxUse=1G\n", 0o644),
                ),
                (
                    "usr/lib/systemd/network/99-default.link.d/name.conf",
                    Entry::file("[Link]\nNamePolicy=kernel\n", 0o644),
                ),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        let unit_name = |text: &str| UnitName::read(text).expect("a unit");
        assert_eq!(
            resources(&lifted),
            [
                Resource::DropIn(DropIn {
                    target: DropInTarget::Daemon(name("journald")),
                    name: name("size"),
                    sections: [section("Journal", &[("SystemMaxUse", "1G")])]
                        .into_iter()
                        .collect(),
                }),
                Resource::DropIn(DropIn {
                    target: DropInTarget::Unit(unit_name("example.service")),
                    name: name("limits"),
                    sections: [section("Service", &[("MemoryMax", "1G")])]
                        .into_iter()
                        .collect(),
                }),
                Resource::Unit(Unit {
                    name: unit_name("other.socket"),
                    sections: [section("Socket", &[("ListenStream", "80")])]
                        .into_iter()
                        .collect(),
                }),
                Resource::DropIn(DropIn {
                    target: DropInTarget::UdevLink(name("99-default")),
                    name: name("name"),
                    sections: [section("Link", &[("NamePolicy", "kernel")])]
                        .into_iter()
                        .collect(),
                }),
                Resource::Unit(Unit {
                    name: unit_name("example.service"),
                    sections: [
                        section(
                            "Unit",
                            &[("Description", "Example"), ("After", "network.target")]
                        ),
                        section(
                            "Service",
                            &[("ExecStart", "/opt/example/bin/example --serve")]
                        ),
                        section("Install", &[("WantedBy", "multi-user.target")]),
                    ]
                    .into_iter()
                    .collect(),
                }),
            ]
        );
        assert!(lifted.kept.is_empty());
        assert_eq!(lifted.summary(), "made 2 units and 3 drop-ins");
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (each `Exec*=` prefix,
    /// each writable place, a pool's dataset). Oracle: the study's D-30 --
    /// a unit's program in `/var`, `/home`, `/srv`, `/tmp`, `/run` or a pool
    /// is refused, naming it.
    #[test]
    fn a_unit_running_a_program_from_where_a_machine_writes_is_refused() {
        for (value, program) in [
            (
                "/var/lib/example/bin/example",
                "/var/lib/example/bin/example",
            ),
            ("-/home/person/run", "/home/person/run"),
            ("!!/srv/x --a", "/srv/x"),
            ("@/tmp/x x", "/tmp/x"),
            ("+/run/x", "/run/x"),
            (":/tank/data/x", "/tank/data/x"),
        ] {
            let changes = layer(
                [(
                    "etc/systemd/system/example.service",
                    Entry::file(format!("[Service]\nExecStartPre={value}\n"), 0o644),
                )],
                &[],
            );
            assert_eq!(
                refusals(&refusal_of(&changes)),
                [(
                    "landed-out-of-place",
                    format!(
                        "/etc/systemd/system/example.service may not be laid by this action: it \
                         runs {program}, from a place a booted machine writes (D-30)"
                    )
                )]
            );
        }
        // A drop-in alike.
        let changes = layer(
            [(
                "etc/systemd/system/example.service.d/run.conf",
                Entry::file("[Service]\nExecStart=\nExecStart=/srv/x\n", 0o644),
            )],
            &[],
        );
        assert_eq!(refusals(&refusal_of(&changes))[0].0, "landed-out-of-place");
    }

    /// Verifies: REQ-BUILD-762. Technique: partition (a wanted, a required
    /// and an upheld unit, an alias and a mask; a link elsewhere). Oracle:
    /// Q-398 and systemd.unit(5) -- each link that starts, names or masks a
    /// unit is taken back and said, its unit the subject.
    #[test]
    fn enablement_is_taken_back_and_said() {
        let changes = layer(
            [
                (
                    "etc/systemd/system/multi-user.target.wants/example.service",
                    Entry::symlink("/usr/lib/systemd/system/example.service"),
                ),
                (
                    "etc/systemd/system/sockets.target.requires/example.socket",
                    Entry::symlink("../example.socket"),
                ),
                (
                    "usr/lib/systemd/system/graphical.target.upholds/example.service",
                    Entry::symlink("../example.service"),
                ),
                (
                    "etc/systemd/system/dbus-org.example.service",
                    Entry::symlink("/usr/lib/systemd/system/example.service"),
                ),
                (
                    "etc/systemd/system/other.service",
                    Entry::symlink("/dev/null"),
                ),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        assert!(
            found(&lifted)
                .iter()
                .all(|found| *found == ("enablement-taken-back", None))
        );
        let units: Vec<&str> = lifted
            .findings
            .iter()
            .filter_map(|finding| {
                let (_, said) = finding.text.split_once("starts, names or masks ")?;
                Some(said.split_once(':')?.0)
            })
            .collect();
        assert_eq!(
            units,
            [
                "dbus-org.example.service",
                "example.service",
                "other.service",
                "example.socket",
                "example.service",
            ]
        );
        assert!(lifted.observed.is_empty() && lifted.kept.is_empty());
        assert_eq!(lifted.summary(), "took back 5 enablements");
        // A link two directories down, or in a directory of another kind,
        // starts nothing, and is a link like any other.
        for key in [
            "etc/systemd/system/a.target.wants/b/c.service",
            "etc/systemd/system/a.target.after/b.service",
        ] {
            assert_eq!(super::super::kinds::enablement(key), None, "{key}");
        }
    }

    /// Verifies: REQ-BUILD-762. Technique: partition (each kind's file in
    /// each of its places, each line form: comments, a `-` key, the path's
    /// spelling of a key, a continued line, `d` with and without a mode
    /// and owner). Oracle: sysctl.d(5), modules-load.d(5), modprobe.d(5),
    /// tmpfiles.d(5).
    #[test]
    fn kernel_parameters_modules_and_boot_directories_are_lifted_as_their_kinds() {
        let changes = layer(
            [
                (
                    "etc/sysctl.d/50-example.conf",
                    Entry::file(
                        "# comment\n; also\nnet.ipv4.ip_forward = 1\n-vm/max_map_count=262144\n",
                        0o644,
                    ),
                ),
                (
                    "usr/lib/modules-load.d/example.conf",
                    Entry::file("# load\nbr_netfilter\n", 0o644),
                ),
                ("etc/modules", Entry::file("overlay\n", 0o644)),
                (
                    "etc/modprobe.d/example.conf",
                    Entry::file("options zfs \\\n zfs_arc_max=1\nblacklist pcspkr\n", 0o644),
                ),
                (
                    "usr/lib/tmpfiles.d/example.conf",
                    Entry::file(
                        "d /var/lib/example 0750 example example -\nd /var/cache/example\n",
                        0o644,
                    ),
                ),
                (
                    "etc/passwd",
                    Entry::file(
                        "root:x:0:0:root:/root:/bin/bash\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\nexample:x:998:998::/:/usr/sbin/nologin\n",
                        0o644,
                    ),
                ),
                (
                    "etc/group",
                    Entry::file(
                        "root:x:0:\nmessagebus:x:101:\nadm:x:4:\nexample:x:998:\n",
                        0o644,
                    ),
                ),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        let module = |text: &str, setting| {
            Resource::KernelModule(KernelModule {
                name: ModuleName::read(text).expect("a module"),
                setting,
            })
        };
        let sysctl = |key: &str, value: &str| {
            Resource::Sysctl(Sysctl {
                key: SysctlKey::read(key).expect("a key"),
                value: Line::read(value).expect("a value"),
            })
        };
        let lifted_kinds: Vec<Resource> = resources(&lifted)
            .into_iter()
            .filter(|resource| !matches!(resource, Resource::Account(_) | Resource::Group(_)))
            .collect();
        assert_eq!(
            lifted_kinds,
            [
                module(
                    "zfs",
                    Setting::Options(Line::read("zfs_arc_max=1").expect("a line"))
                ),
                module("pcspkr", Setting::Block),
                module("overlay", Setting::Load),
                sysctl("net.ipv4.ip_forward", "1"),
                sysctl("vm.max_map_count", "262144"),
                module("br_netfilter", Setting::Load),
                Resource::Tmpfiles(Tmpfiles {
                    path: path("/var/lib/example"),
                    mode: mode(0o750),
                    owner: owner("example", "example"),
                }),
                Resource::Tmpfiles(Tmpfiles {
                    path: path("/var/cache/example"),
                    mode: mode(0o755),
                    owner: owner("root", "root"),
                }),
            ]
        );
        assert_eq!(
            lifted.summary(),
            "made 1 account, 1 group, 2 kernel parameters, 4 kernel modules' settings and 2 \
             directories made at boot"
        );
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (each kind's place with
    /// a file that is not its form). Oracle: decision 0326 point 13 -- a
    /// typed place holds only what its kind's writer renders.
    #[test]
    fn a_file_in_a_typed_place_not_in_its_kind_s_form_is_refused() {
        for (key, text) in [
            ("etc/sysctl.d/a.conf", "no assignment\n"),
            ("etc/sysctl.d/b.conf", "bad key! = 1\n"),
            ("etc/sysctl.d/c.conf", "a.b = \x01\n"),
            ("etc/sysctl.conf", "\u{fffd}"),
            ("etc/modules-load.d/a.conf", "not/a module\n"),
            ("etc/modprobe.d/a.conf", "alias pci:* example\n"),
            ("etc/modprobe.d/b.conf", "options\n"),
            ("etc/modprobe.d/c.conf", "options example \x01\n"),
            ("etc/tmpfiles.d/a.conf", "d relative 0755 - - -\n"),
            ("etc/tmpfiles.d/b.conf", "d /a 0755 -bad - -\n"),
            ("etc/tmpfiles.d/c.conf", "d /a 0755 - -bad -\n"),
            ("etc/systemd/system/README", "not a unit\n"),
            ("etc/systemd/system/a.service", "[Bad Section]\nA=b\n"),
            ("etc/systemd/system/b.service", "[Service]\nBad Key=b\n"),
            ("etc/systemd/system/c.service", "[Service]\nA=b\x01\n"),
            ("etc/systemd/system/d.service.d/-.conf", "[Service]\nA=b\n"),
        ] {
            let refused = refusal_of(&layer([(key, Entry::file(text, 0o644))], &[]));
            let (id, said) = &refusals(&refused)[0];
            assert_eq!(*id, "landed-out-of-place", "{key}");
            assert!(
                said.starts_with(&format!(
                    "/{key} may not be laid by this action: it lies where a typed kind lives and \
                     is not in that kind's form: "
                )),
                "{said}"
            );
        }
        // A unit systemd refuses to load, where it refuses it.
        let unloaded = layer(
            [(
                "etc/systemd/system/e.service",
                Entry::file("[Service]\nA=b\n[Unit\n", 0o644),
            )],
            &[],
        );
        let said = &refusals(&refusal_of(&unloaded))[0].1;
        assert!(
            said.contains("is not in that kind's form: systemd refuses it at 3:1: "),
            "{said}"
        );
        let invalid = layer(
            [("etc/sysctl.d/a.conf", Entry::file(vec![0xff, 0xfe], 0o644))],
            &[],
        );
        assert!(
            refusals(&refusal_of(&invalid))[0]
                .1
                .ends_with("it is not UTF-8")
        );
        let invalid = layer(
            [("etc/udev/rules.d/a.rules", Entry::file(vec![0xff], 0o644))],
            &[],
        );
        assert!(
            refusals(&refusal_of(&invalid))[0]
                .1
                .ends_with("it is not UTF-8")
        );
        // Conditional modes and lines beyond the seventh field are no `d`'s.
        for text in [
            "d /a ~0755 - - -\n",
            "d /a 0755 - - 1d\n",
            "d /a 0755 - - - arg\n",
            "d /a 0755 - - - - more\n",
        ] {
            let changes = layer([("etc/tmpfiles.d/a.conf", Entry::file(text, 0o644))], &[]);
            assert_eq!(
                found(&super::lifted_by(&changes, &super::below(), &[], true, &[]).expect("held"))
                    [0]
                .0,
                "activation-point-laid",
                "{text}"
            );
        }
        // A udev rule that runs nothing is a file like any other: here
        // outside the claim.
        let quiet = layer(
            [(
                "etc/udev/rules.d/a.rules",
                Entry::file("KERNEL==\"sda\", MODE=\"0600\"\n", 0o644),
            )],
            &[],
        );
        assert!(
            refusals(&refusal_of(&quiet))[0]
                .1
                .ends_with("it lies outside what the action claims")
        );
    }

    /// Verifies: REQ-BUILD-762. Technique: partition (dpkg's database, apt's
    /// sources, a keyring; cron's table, a periodic directory, the spool,
    /// an init script and its run-level link). Oracle: decision 0326 point
    /// 14 and the coordinator's amendment of 2026-12-23 -- what the package
    /// step owns is refused by name; cron's and init's files are held, their
    /// path the subject, and not kept.
    #[test]
    fn the_package_step_s_places_are_refused_and_schedulers_held() {
        for key in [
            "var/lib/dpkg/status",
            "etc/apt/sources.list.d/example.list",
            "usr/share/keyrings/example.gpg",
        ] {
            assert_eq!(
                refusals(&refusal_of(&layer([(key, Entry::file("x", 0o644))], &[]))),
                [(
                    "landed-out-of-place",
                    format!(
                        "/{key} may not be laid by this action: it is what the package step owns \
                         -- dpkg's database, apt's sources and keyrings --, and an action never \
                         installs a package (decision 0326 point 14)"
                    )
                )]
            );
        }
        for (key, scheduler) in [
            ("etc/crontab", Scheduler::Cron),
            ("etc/cron.daily/example-updater", Scheduler::Cron),
            ("var/spool/cron/crontabs/root", Scheduler::Cron),
            ("etc/init.d/example", Scheduler::Init),
            ("etc/rc2.d/S01example", Scheduler::Init),
            ("etc/rcS.d", Scheduler::Init),
        ] {
            assert_eq!(Scheduler::of(key), Some(scheduler));
            let lifted = lifted(&layer([(key, Entry::file("x", 0o755))], &[])).expect("held");
            assert_eq!(
                found(&lifted),
                [("cron-or-init-script", Some(format!("/{key}")))]
            );
            assert_eq!(
                lifted.findings[0].text,
                format!(
                    "/{key} is laid for {scheduler}, which atomos does not run: what it says is \
                     never done. A timer unit is the typed form"
                )
            );
            assert!(lifted.kept.is_empty());
            assert_eq!(lifted.summary(), "held 1 cron or init script");
        }
        assert_eq!(Scheduler::of("etc/rc.local"), Some(Scheduler::Init));
        assert_eq!(Scheduler::of("etc/rcX.d/S01example"), None);
    }
}

mod allow_list {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::Content;
    use proptest::prelude::*;

    use super::{
        Changes, Directory, Entry, File, Holds, Link, Output, Point, Resource, TreePath, below,
        digest, found, layer, lifted, lifted_by, mode, owner, path, refusals, resources, tree,
    };
    use crate::lifting::kinds::typed_place;

    /// Directories a layer's paths are drawn from: the action's claim, the
    /// closed list's places, the places a kind of lifting reads -- the
    /// local packages' among them --, a scheduler's and a booted machine's
    /// places, a cache, and elsewhere.
    const DIRECTORIES: [&str; 22] = [
        "opt/example",
        "opt/example/bin",
        "opt/example/__pycache__",
        "opt/other",
        "etc",
        "etc/pam.d",
        "etc/ld.so.conf.d",
        "etc/systemd/system-generators",
        "etc/systemd/system",
        "etc/systemd/user",
        "etc/sysctl.d",
        "etc/tmpfiles.d",
        "etc/udev/rules.d",
        "etc/cron.d",
        "etc/ssl/certs",
        "usr/local/bin",
        "usr/local/lib/systemd/system-generators",
        "usr/local/lib/udev/rules.d",
        "usr/share/dbus-1/system-services",
        "var/lib/example",
        "var/log",
        "var/lib/dbus",
    ];

    /// Names a path ends in.
    const NAMES: [&str; 8] = [
        "a",
        "b.conf",
        "c.service",
        "d.rules",
        "e.pem",
        "ld.so.preload",
        "f.pyc",
        "machine-id",
    ];

    /// What a file holds: plain bytes, a script, a kernel parameter, a
    /// directory systemd-tmpfiles makes, a rule running a program, a unit,
    /// a private key (made where it is used: [`super::armour`]).
    const CONTENTS: usize = 7;

    /// The file of each of [`CONTENTS`].
    fn content(index: usize) -> String {
        match index {
            0 => "kept\n".to_owned(),
            1 => "#!/bin/sh\nexit 0\n".to_owned(),
            2 => "kernel.core_pattern = |/bin/false\n".to_owned(),
            3 => "d /run/example 0755 root root -\n".to_owned(),
            4 => "ACTION==\"add\" RUN+=\"/opt/example/bin/a\"\n".to_owned(),
            5 => "[Service]\nExecStart=\"/var/lib/example/a\"\n".to_owned(),
            _ => format!("{}\nMIIE\n", super::armour("EC")),
        }
    }

    /// Where a link points.
    const TARGETS: [&str; 4] = [
        "a",
        "/opt/example/bin/a",
        "../../../srv/x",
        "/opt/example/b.conf",
    ];

    /// What lies at a path: a file, a link, or a further name of the first
    /// file of the layer.
    #[derive(Debug, Clone, Copy)]
    enum Laid {
        File,
        Link,
        Further,
    }

    /// A layer of up to twelve paths, each a file, a link or a further name
    /// of a file.
    fn layers() -> impl Strategy<Value = BTreeMap<String, Entry>> {
        proptest::collection::vec(
            (
                0..DIRECTORIES.len(),
                0..NAMES.len(),
                prop_oneof![Just(Laid::File), Just(Laid::Link), Just(Laid::Further)],
                0..CONTENTS,
                0..TARGETS.len(),
            ),
            0..12,
        )
        .prop_map(|paths| {
            let keyed: BTreeMap<String, (Laid, usize, usize)> = paths
                .into_iter()
                .map(|(directory, name, laid, content, target)| {
                    (
                        format!("{}/{}", DIRECTORIES[directory], NAMES[name]),
                        (laid, content, target),
                    )
                })
                .collect();
            let first = keyed
                .iter()
                .find(|(_, (laid, _, _))| matches!(laid, Laid::File))
                .map(|(key, _)| key.clone());
            keyed
                .into_iter()
                .map(|(key, (laid, content, target))| {
                    let entry = match (laid, &first) {
                        (Laid::Link, _) => Entry::symlink(TARGETS[target]),
                        (Laid::Further, Some(first)) if *first < key => Entry {
                            content: Content::HardLink(first.clone()),
                            ..Entry::file("", 0o644)
                        },
                        _ => Entry::file(self::content(content), 0o644),
                    };
                    (key, entry)
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUILD-763, REQ-BUILD-761, REQ-BUILD-759. Technique:
        /// property over layers drawn from the claim, the closed list, the
        /// typed places and elsewhere, of files, links and further names,
        /// the tree granted or not. Oracle: decision 0326 points 13 and 14
        /// -- no path outside what the action claims is lifted or kept
        /// without a finding naming it or a refusal; every place of the
        /// closed list laid is held or refused; no link is kept where a
        /// typed kind lives (a further name reads as its file); no private
        /// key is kept under any name.
        #[test]
        fn no_path_lands_outside_the_claim_unfound(
            entries in layers(),
            writes_tree in any::<bool>(),
        ) {
            let changes = Changes {
                gone: Vec::new(),
                kept: tree(entries.iter().map(|(key, entry)| (key.as_str(), entry.clone()))),
            };
            let claimed = path("/opt/example");
            match lifted_by(&changes, &below(), &[Output::Subtree(claimed.clone())], writes_tree, &[]) {
                Ok(lifted) => {
                    let named = |key: &str| {
                        lifted
                            .findings
                            .iter()
                            .any(|finding| finding.subject.as_deref() == Some(&*format!("/{key}")))
                    };
                    for observed in &lifted.observed {
                        if let Resource::File(File { path: laid, .. })
                        | Resource::Directory(Directory { path: laid, .. })
                        | Resource::Link(Link { path: laid, .. }) = &observed.resource
                        {
                            prop_assert!(
                                writes_tree || laid.within(&claimed),
                                "{laid} lifted outside the claim"
                            );
                        }
                    }
                    for (key, kept) in &lifted.kept {
                        prop_assert!(
                            writes_tree || path(&format!("/{key}")).within(&claimed) || named(key),
                            "/{key} kept outside the claim, unheld"
                        );
                        prop_assert!(
                            !(typed_place(key) && matches!(kept.content, Content::Symlink(_))),
                            "/{key} kept as a link where a typed kind lives"
                        );
                        let bytes = match &kept.content {
                            Content::File(bytes) => Some(bytes),
                            Content::HardLink(first) => match &lifted.kept[first].content {
                                Content::File(bytes) => Some(bytes),
                                _ => None,
                            },
                            _ => None,
                        };
                        prop_assert!(
                            !bytes.is_some_and(|bytes| crate::audit::holds_a_private_key(bytes)),
                            "/{key} kept holding a private key"
                        );
                    }
                    for key in entries.keys().filter(|key| Point::at(key).is_some()) {
                        let directory = matches!(entries[key].content, Content::Directory);
                        prop_assert!(directory || named(key), "/{key} of the closed list laid unheld");
                    }
                }
                Err(refused) => prop_assert!(!refused.reasons.is_empty()),
            }
        }
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (a path claimed, a
    /// subtree claimed, the tree granted; a path outside; a directory made
    /// only to hold what is claimed). Oracle: decision 0326 point 13 -- an
    /// action's bytes land in what it claims, or anywhere where it may
    /// write the tree, and nowhere else.
    #[test]
    fn bytes_land_only_within_what_the_action_claims() {
        let changes = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/bin", Entry::directory(0o755)),
                ("opt/example/bin/example", Entry::file("\x7fELF", 0o755)),
                ("opt/example/bin/run", Entry::symlink("example")),
                ("opt/example/bin/same", Entry::file("\x7fELF", 0o755)),
                ("usr/local", Entry::directory(0o755)),
                ("usr/local/bin", Entry::directory(0o755)),
                (
                    "usr/local/bin/example",
                    Entry::symlink("../../../opt/example/bin/example"),
                ),
            ],
            &[],
        );
        let claimed = [
            Output::Subtree(path("/opt/example")),
            Output::Path(path("/usr/local/bin/example")),
        ];
        let lifted = lifted_by(&changes, &below(), &claimed, false, &[]).expect("lifted");
        let directory = |text: &str| {
            Resource::Directory(Directory {
                path: path(text),
                mode: mode(0o755),
                owner: owner("root", "root"),
                exclusive: false,
            })
        };
        let file = |text: &str| {
            Resource::File(File {
                path: path(text),
                content: Holds::Laid(digest(b"\x7fELF")),
                mode: mode(0o755),
                owner: owner("root", "root"),
                replaces: false,
            })
        };
        let link = |text: &str, target: &str| {
            Resource::Link(Link {
                path: path(text),
                target: TreePath::read(target).expect("a path"),
                replaces: false,
            })
        };
        assert_eq!(
            resources(&lifted),
            [
                directory("/opt/example"),
                directory("/opt/example/bin"),
                file("/opt/example/bin/example"),
                link("/opt/example/bin/run", "/opt/example/bin/example"),
                file("/opt/example/bin/same"),
                link("/usr/local/bin/example", "/opt/example/bin/example"),
            ]
        );
        assert_eq!(lifted.kept.len(), 6);
        assert_eq!(lifted.summary(), "made 2 files, 2 directories and 2 links");
        // Nothing claimed: every path refused but the directories that
        // only hold them.
        let refused = lifted_by(&changes, &below(), &[], false, &[]).expect_err("refused");
        assert_eq!(
            refusals(&refused)
                .into_iter()
                .map(|(_, said)| said)
                .collect::<Vec<_>>(),
            [
                "/opt/example/bin/example may not be laid by this action: it lies outside what \
                 the action claims",
                "/opt/example/bin/run may not be laid by this action: it lies outside what the \
                 action claims",
                "/opt/example/bin/same may not be laid by this action: it lies outside what the \
                 action claims",
                "/usr/local/bin/example may not be laid by this action: it lies outside what the \
                 action claims",
            ]
        );
        // Granted the tree, all of it is lifted, the directories above the
        // link among it.
        let granted = lifted_by(&changes, &below(), &[], true, &[]).expect("lifted");
        assert_eq!(resources(&granted).len(), resources(&lifted).len() + 2);
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (a file of the image
    /// replaced, a directory of it changed; granted the tree and not).
    /// Oracle: decision 0326 point 13 -- what the action changed of the
    /// image is a replacement it may make only where it may write the tree.
    #[test]
    fn what_of_the_image_the_action_changed_replaces_it() {
        let replaced = layer(
            [
                ("etc/example.conf", Entry::file("changed\n", 0o640)),
                ("opt", Entry::directory(0o700)),
            ],
            &[],
        );
        let lifted = lifted_by(&replaced, &below(), &[], true, &[]).expect("lifted");
        assert_eq!(
            resources(&lifted),
            [
                Resource::File(File {
                    path: path("/etc/example.conf"),
                    content: Holds::Laid(digest(b"changed\n")),
                    mode: mode(0o640),
                    owner: owner("root", "root"),
                    replaces: true,
                }),
                Resource::Directory(Directory {
                    path: path("/opt"),
                    mode: mode(0o700),
                    owner: owner("root", "root"),
                    exclusive: false,
                }),
            ]
        );
        assert_eq!(lifted.summary(), "made 1 file and 1 directory");
        let refused = lifted_by(&replaced, &below(), &[], false, &[]).expect_err("refused");
        assert_eq!(refused.reasons.len(), 2);
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (a link into each
    /// writable place, one out of the tree; `PATH` and `LD_LIBRARY_PATH` in
    /// each environment file; a directory of the loader's search path,
    /// spelt loosely). Oracle: the study's D-30 -- no link, library path or
    /// `PATH` entry leads into a place a booted machine writes.
    #[test]
    fn links_and_search_paths_into_writable_places_are_refused() {
        for (target, said) in [
            (
                "/var/lib/example/bin",
                "its link leads to /var/lib/example/bin, a place a booted machine writes (D-30)",
            ),
            (
                "../../../srv/x",
                "its link leads to /srv/x, a place a booted machine writes (D-30)",
            ),
            (
                "/tank/data/bin",
                "its link leads to /tank/data/bin, a place a booted machine writes (D-30)",
            ),
            ("../../../../../..", "its link leads out of the tree"),
        ] {
            let changes = layer([("opt/example/bin/x", Entry::symlink(target))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!("/opt/example/bin/x may not be laid by this action: {said}")
                )]
            );
        }
        for (key, text, place) in [
            (
                "etc/environment",
                "LANG=C\nPATH=\"/usr/bin:/home/person/bin\"\n",
                "/home/person/bin",
            ),
            (
                "etc/environment.d/50-example.conf",
                "export LD_LIBRARY_PATH=/opt/x:/run/lib\n",
                "/run/lib",
            ),
            (
                "usr/lib/environment.d/50-example.conf",
                "PATH=/usr/bin:/var/x\n",
                "/var/x",
            ),
            (
                "etc/ld.so.conf.d/example.conf",
                "/opt/example/lib\n/var//lib/example/lib/\n",
                "/var//lib/example/lib/",
            ),
        ] {
            let changes = layer([(key, Entry::file(text, 0o644))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!(
                        "/{key} may not be laid by this action: it searches {place} for programs \
                         or libraries, a place a booted machine writes (D-30)"
                    )
                )]
            );
        }
        // An environment that searches only the image, and one with no
        // search path, are files like any other.
        let changes = layer(
            [
                (
                    "etc/environment",
                    Entry::file(
                        "PATH=/usr/local/bin:/usr/bin\nEDITOR=vi\nnot an assignment\n",
                        0o644,
                    ),
                ),
                ("etc/environment.d/a.conf", Entry::file(vec![0xff], 0o644)),
            ],
            &[],
        );
        assert_eq!(
            lifted_by(&changes, &below(), &[], true, &[])
                .expect("lifted")
                .kept
                .len(),
            2
        );
        // A user's drop-in systemd refuses a line of is held to what it
        // applies before that line.
        let refused_late = layer(
            [(
                "etc/systemd/user/app.service.d/10.conf",
                Entry::file("[Service]\nExecStartPre=/var/lib/app/run\n[Bad\n", 0o644),
            )],
            &[],
        );
        assert_eq!(
            refusals(&lifted_by(&refused_late, &below(), &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                "/etc/systemd/user/app.service.d/10.conf may not be laid by this action: it runs \
                 or searches /var/lib/app/run, a place a booted machine writes (D-30)"
                    .to_owned()
            )]
        );
        // A link there is read as the file it leads to, which must stand.
        let led = |target: &str| {
            layer(
                [
                    ("etc/environment.d/50-example.conf", Entry::symlink(target)),
                    (
                        "opt/example/env",
                        Entry::file("PATH=/usr/bin:/var/x\n", 0o644),
                    ),
                    ("opt/example/lib", Entry::directory(0o755)),
                ],
                &[],
            )
        };
        for (target, said) in [
            (
                "/opt/example/env",
                "it searches /var/x for programs or libraries, a place a booted machine writes \
                 (D-30)",
            ),
            (
                "/opt/example/lib",
                "its link leads to /opt/example/lib, where no file stands but a link, a directory \
                 or nothing, or through a link: where it reaches cannot be read (D-30)",
            ),
        ] {
            assert_eq!(
                refusals(&lifted_by(&led(target), &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!(
                        "/etc/environment.d/50-example.conf may not be laid by this action: {said}"
                    )
                )]
            );
        }
        // No link at, above or within a directory of them leads their
        // reading past them: a directory of drop-ins among them.
        for key in [
            "usr/lib/systemd/user",
            "etc/environment.d",
            "usr/share/systemd/user/app.service.d",
        ] {
            let changes = layer([(key, Entry::symlink("/opt/example"))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!(
                        "/{key} may not be laid by this action: it is a link at, above or \
                         within a directory whose files are read for where they reach (D-30), \
                         which would lead that reading past them"
                    )
                )]
            );
        }
        assert_eq!(
            found(&lifted(&layer([], &[])).expect("lifted")),
            [] as [(&str, Option<String>); 0]
        );
    }
}

mod owners {
    use atomos_composition::Resource;
    use atomos_composition::resource::Directory;
    use atomos_modulekit::rootfs::Owner;

    use super::{Entry, Output, below, layer, lifted_by, owner, path, refusals, resources};

    /// Verifies: REQ-BUILD-764. Technique: partition (root's, an account of
    /// the tree's, an account the action made; an identifier no account
    /// has, a group no group has). Oracle: decision 0326 point 18 and the
    /// study's lab (`1001:1001`) -- an entry is owned by name, and one whose
    /// identifier no account or group has is refused.
    #[test]
    fn an_owner_is_named_and_an_identifier_no_account_has_is_refused() {
        let changes = layer(
            [
                (
                    "etc/passwd",
                    Entry::file(
                        "root:x:0:0:root:/root:/bin/bash\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\nexample:x:998:998::/:/usr/sbin/nologin\n",
                        0o644,
                    ),
                ),
                (
                    "etc/group",
                    Entry::file(
                        "root:x:0:\nmessagebus:x:101:\nadm:x:4:\nexample:x:998:\n",
                        0o644,
                    ),
                ),
                (
                    "opt/example",
                    Entry::directory(0o755).owned_by(Owner::user(998, 998)),
                ),
                (
                    "opt/example/bus",
                    Entry::directory(0o750).owned_by(Owner::user(100, 4)),
                ),
            ],
            &[],
        );
        let claimed = [Output::Subtree(path("/opt/example"))];
        let lifted = lifted_by(&changes, &below(), &claimed, false, &[]).expect("lifted");
        let directories: Vec<Resource> = resources(&lifted)
            .into_iter()
            .filter(|resource| matches!(resource, Resource::Directory(_)))
            .collect();
        assert_eq!(
            directories,
            [
                Resource::Directory(Directory {
                    path: path("/opt/example"),
                    mode: super::mode(0o755),
                    owner: owner("example", "example"),
                    exclusive: false,
                }),
                Resource::Directory(Directory {
                    path: path("/opt/example/bus"),
                    mode: super::mode(0o750),
                    owner: owner("messagebus", "adm"),
                    exclusive: false,
                }),
            ]
        );
        for (uid, gid, laid) in [
            (1001, 1001, Entry::file("x", 0o644)),
            (0, 1001, Entry::file("x", 0o644)),
            (1001, 0, Entry::file("x", 0o644)),
            (1001, 1001, Entry::symlink("v1")),
        ] {
            let changes = layer([("opt/example", laid.owned_by(Owner::user(uid, gid)))], &[]);
            assert_eq!(
                refusals(
                    &lifted_by(&changes, &below(), &claimed, false, &[]).expect_err("refused")
                ),
                [(
                    "owner-not-allocated",
                    format!(
                        "/opt/example is owned by {uid}:{gid}, an identifier no account or group \
                         of the image has, which the first account made later would own \
                         (decision 0326 point 18)"
                    )
                )]
            );
        }
    }
}

mod claims_and_summary {
    use atomos_modulekit::rootfs::Content;

    use super::{
        Entry, Object, Output, Resource, below, layer, lifted, lifted_by, path, refusals, resources,
    };

    /// Verifies: REQ-BUILD-765. Technique: partition (a whiteout of a path
    /// the tree held within the claim, of one it did not, of one outside
    /// the claim). Oracle: Q-519 -- nothing is deleted at random: what the
    /// action took away is a claim on it -- and the coordinator's ruling of
    /// 2026-12-29 on decision 0326 point 13: a whiteout outside the claim is
    /// refused like bytes laid there, naming the path and the command.
    #[test]
    fn what_the_action_took_away_is_a_claim_on_it() {
        let changes = layer([], &["etc/example.conf", "opt/never-there"]);
        assert_eq!(
            refusals(&lifted(&changes).expect_err("outside the claim")),
            [(
                "landed-out-of-place",
                "/etc/example.conf may not be taken away by the command /opt/example/install of \
                 (project/site): it lies outside what the action claims, as bytes laid there \
                 would (decision 0326 point 13)"
                    .to_owned()
            )]
        );
        let claimed = [
            Output::Subtree(path("/opt")),
            Output::Path(path("/etc/example.conf")),
        ];
        let lifted = lifted_by(&changes, &below(), &claimed, false, &[]).expect("lifted");
        assert_eq!(
            lifted.claims,
            [Object::Path(path("/etc/example.conf"))]
                .into_iter()
                .collect()
        );
        assert_eq!(resources(&lifted), [] as [Resource; 0]);
        assert_eq!(lifted.summary(), "took away 1 path");
    }

    /// Verifies: REQ-BUILD-765. Technique: partition (one and many of a
    /// count, one entry kept and many, under a place and under none, every
    /// part of the line). Oracle: the study's §5.4 -- "made 1 account, 2
    /// units, 41 files under /opt/netdata, ..." -- one line per action.
    #[test]
    fn the_summary_says_what_the_action_made_in_one_line() {
        let one = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("a", 0o644)),
            ],
            &[],
        );
        let claim_one = [Output::Path(path("/opt/example/a"))];
        assert_eq!(
            lifted_by(&one, &below(), &claim_one, false, &[])
                .expect("lifted")
                .summary(),
            "made 1 file under /opt/example"
        );
        let many = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("a", 0o644)),
                ("opt/example/b", Entry::file("b", 0o644)),
                (
                    "etc/systemd/system/x.target.wants/y.service",
                    Entry::symlink("/y"),
                ),
                ("etc/cron.d/example", Entry::file("x", 0o644)),
                ("etc/pam.d/example", Entry::file("x", 0o644)),
                ("var/log/example.log", Entry::file("x", 0o644)),
            ],
            &["etc/example.conf"],
        );
        let claimed = [
            Output::Subtree(path("/opt/example")),
            Output::Path(path("/etc/pam.d/example")),
            Output::Path(path("/etc/example.conf")),
        ];
        let lifted = lifted_by(&many, &below(), &claimed, false, &[]).expect("lifted");
        assert_eq!(
            lifted.summary(),
            "made 3 files and 1 directory; took back 1 enablement; took away 1 path; held 1 \
             activation point and 1 cron or init script; dropped 1 log"
        );
        assert!(matches!(
            lifted
                .kept
                .get("etc/pam.d/example")
                .map(|entry| &entry.content),
            Some(Content::File(_))
        ));
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (a refusal of each
    /// identifier at once). Oracle: decision 0326 point 13 -- every reason
    /// is said at once, each as `error[<id>]`.
    #[test]
    fn every_reason_is_said_at_once() {
        let changes = layer(
            [
                ("etc/ssh/ssh_host_rsa_key", Entry::file("k", 0o600)),
                ("var/lib/dpkg/status", Entry::file("x", 0o644)),
            ],
            &[],
        );
        let refused = lifted(&changes).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "error[generated-secret]: /etc/ssh/ssh_host_rsa_key holds an SSH host key: every \
             machine of the image would share it (decision 0326 point 14)\n\
             error[landed-out-of-place]: /var/lib/dpkg/status may not be laid by this action: it \
             is what the package step owns -- dpkg's database, apt's sources and keyrings --, \
             and an action never installs a package (decision 0326 point 14)"
        );
        let _: &dyn std::error::Error = &refused;
    }
}

mod ways_around {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_composition::Grants;
    use atomos_composition::resource::Command;
    use atomos_modulekit::rootfs::Content;

    use super::{
        Action, Entry, File, Granted, Holds, Output, Resource, Surroundings, below, digest, found,
        layer, lift, lifted, lifted_by, mode, owner, path, provenance, refusals, resources, tree,
    };
    use crate::lifting::places::writable;
    use crate::sandbox::Changes;

    /// Verifies: REQ-BUILD-759. Technique: breaker (a key's bytes under a
    /// further name of a file the image drops). Oracle: decision 0326 point
    /// 14 -- a key is refused under whichever name the action laid it.
    #[test]
    fn a_key_under_a_further_name_of_a_dropped_file_is_refused() {
        let key = format!("{}\nMIIE\n", super::armour("EC"));
        let changes = Changes {
            gone: Vec::new(),
            kept: tree([
                ("etc/machine-id", Entry::file(key, 0o444)),
                ("opt/example", Entry::directory(0o755)),
                (
                    "opt/example/key",
                    Entry {
                        content: Content::HardLink("etc/machine-id".to_owned()),
                        ..Entry::file("", 0o444)
                    },
                ),
            ]),
        };
        assert_eq!(
            refusals(&lifted(&changes).expect_err("refused")),
            [(
                "generated-secret",
                "/opt/example/key holds a private key: every machine of the image would share \
                 it (decision 0326 point 14)"
                    .to_owned()
            )]
        );
        // A further name beside the file it names stays one; beside none,
        // it is kept as the file.
        let changes = Changes {
            gone: Vec::new(),
            kept: tree([
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/a", Entry::file("a", 0o644)),
                (
                    "opt/example/b",
                    Entry {
                        content: Content::HardLink("opt/example/a".to_owned()),
                        ..Entry::file("", 0o644)
                    },
                ),
            ]),
        };
        let kept = lifted(&changes).expect("lifted").kept;
        assert!(matches!(
            &kept["opt/example/b"].content,
            Content::HardLink(first) if first == "opt/example/a"
        ));
    }

    /// Verifies: REQ-BUILD-763. Technique: breaker (a link as a kind's
    /// file, as a kind's directory, a further name as a rule). Oracle:
    /// decision 0326 point 13 -- a typed place holds only what its kind's
    /// writer renders; a link there would lead its reader past lifting.
    #[test]
    fn a_link_where_a_typed_kind_lives_is_refused() {
        for (key, target) in [
            ("etc/sysctl.d/99-example.conf", "/opt/example/sysctl.conf"),
            ("etc/sysctl.d", "/opt/example/sysctl.d"),
            (
                "usr/local/lib/udev/rules.d/90-example.rules",
                "/opt/example/90.rules",
            ),
            (
                "etc/systemd/system/example.service.d/a.conf",
                "/opt/example/a.conf",
            ),
        ] {
            let changes = layer([(key, Entry::symlink(target))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!(
                        "/{key} may not be laid by this action: it is a link where a typed kind \
                         lives, which reads only a file of its own form there"
                    )
                )],
                "{key}"
            );
        }
        // A further name of a rule that runs a program is read as the rule.
        let changes = Changes {
            gone: Vec::new(),
            kept: tree([
                ("opt/example", Entry::directory(0o755)),
                (
                    "opt/example/90.rules",
                    Entry::file("RUN+=\"/opt/example/x\"\n", 0o644),
                ),
                (
                    "usr/lib/udev/rules.d/90-example.rules",
                    Entry {
                        content: Content::HardLink("opt/example/90.rules".to_owned()),
                        ..Entry::file("", 0o644)
                    },
                ),
            ]),
        };
        let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
        assert_eq!(
            found(&lifted),
            [(
                "activation-point-laid",
                Some("/usr/lib/udev/rules.d/90-example.rules".to_owned())
            )]
        );
    }

    /// Verifies: REQ-BUILD-761, REQ-BUILD-763. Technique: breaker (a link
    /// above a place of the closed list, at a directory of the users'
    /// units; a link back out of a name by `..`, relative and absolute; a
    /// target no path's spelling is). Oracle: decision 0326 point 13 and
    /// `path_resolution(7)` -- the kernel reads a name before the `..` after
    /// it, through whatever link the name is, so no link reaches the
    /// closed list or a place lifting cannot say.
    #[test]
    fn a_link_past_the_closed_list_or_back_through_a_name_is_refused() {
        for (key, target, said) in [
            (
                "etc/dbus-1",
                "/opt/example/dbus-1",
                "it is a link at or above a place of the closed list, which would lead its \
                 reader past lifting",
            ),
            (
                "etc/systemd/user",
                "/opt/example/user",
                "it is a link at or above a place of the closed list, which would lead its \
                 reader past lifting",
            ),
            (
                "opt/example/z",
                "y/../../srv/x",
                "its link climbs back out of a name by .., which the kernel reads through \
                 whatever link that name is",
            ),
            (
                "opt/example/w",
                "/opt/example/y/../../var/lib",
                "its link climbs back out of a name by .., which the kernel reads through \
                 whatever link that name is",
            ),
            (
                "opt/example/v",
                "/opt/\u{1}x",
                "its link leads to no path in its one spelling",
            ),
        ] {
            let changes = layer([(key, Entry::symlink(target))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!("/{key} may not be laid by this action: {said}")
                )],
                "{key}"
            );
        }
    }

    /// Verifies: REQ-BUILD-761. Technique: breaker (a glob, the path's
    /// spelling). Oracle: sysctl.d(5) -- a key's glob is expanded, so a
    /// pattern that matches the kernel's `core_pattern` sets it.
    #[test]
    fn a_kernel_parameter_s_glob_over_core_pattern_is_refused() {
        for line in [
            "kernel.core_patter* = |/opt/example/x\n",
            "kernel.*_pattern = |/opt/example/x\n",
            "kernel/core_pattern = |/opt/example/x\n",
            "kernel.core_patter[mn] = |/opt/example/x\n",
            "kernel.core_pattern* = |/opt/example/x\n",
        ] {
            let changes = layer([("etc/sysctl.d/50-x.conf", Entry::file(line, 0o644))], &[]);
            assert_eq!(
                refusals(&lifted(&changes).expect_err("refused"))[0].0,
                "landed-out-of-place",
                "{line}"
            );
        }
        let changes = layer(
            [(
                "etc/sysctl.d/50-x.conf",
                Entry::file(
                    "net.ipv4.conf.*.rp_filter = 1\nkernel.core_uses_pid = 1\n",
                    0o644,
                ),
            )],
            &[],
        );
        assert_eq!(resources(&lifted(&changes).expect("lifted")).len(), 2);
    }

    /// Verifies: REQ-BUILD-759. Technique: breaker (base64 and hexadecimal
    /// wrapped as `base64` and `xxd -p` wrap them). Oracle: RFC 2045
    /// section 6.8 -- encoded lines of 76 characters.
    #[test]
    fn a_granted_secret_wrapped_over_lines_is_refused() {
        let secret: Vec<u8> = (0..90_u8).map(|byte| byte.wrapping_mul(37)).collect();
        let granted = [Granted {
            name: "long",
            bytes: &secret,
        }];
        let wrap = |text: String, width: usize| {
            text.as_bytes()
                .chunks(width)
                .map(|line| String::from_utf8_lossy(line).into_owned())
                .collect::<Vec<_>>()
                .join("\n")
        };
        for written in [
            wrap(atomos_cryptography::base64::encode(&secret), 76),
            wrap(hex::encode(&secret), 60),
        ] {
            let changes = layer(
                [
                    ("opt/example", Entry::directory(0o755)),
                    ("opt/example/log", Entry::file(written, 0o644)),
                ],
                &[],
            );
            let refused = lifted_by(
                &changes,
                &below(),
                &[Output::Subtree(path("/opt/example"))],
                false,
                &granted,
            )
            .expect_err("refused");
            assert_eq!(refusals(&refused)[0].0, "generated-secret");
        }
    }

    /// Verifies: REQ-BUILD-764. Technique: breaker (a second name of root's
    /// identifier). Oracle: getpwuid(3) -- the first entry of an
    /// identifier is the name the system gives it.
    #[test]
    fn an_owner_is_the_first_name_of_its_identifier() {
        let changes = layer(
            [
                (
                    "etc/passwd",
                    Entry::file(
                        "root:x:0:0:root:/root:/bin/bash\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n\
                         toor:x:0:0::/root:/bin/bash\n",
                        0o644,
                    ),
                ),
                ("opt/example", Entry::directory(0o755)),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        assert!(resources(&lifted).contains(&Resource::Directory(
            atomos_composition::resource::Directory {
                path: path("/opt/example"),
                mode: mode(0o755),
                owner: owner("root", "root"),
                exclusive: false,
            }
        )));
    }

    /// Verifies: REQ-BUILD-764. Technique: partition (a directory every
    /// account writes, with its sticky bit and without; a file every
    /// account writes; one only its owner writes). Oracle: decision 0326
    /// point 14 and chmod(1) -- a path every account may write is held,
    /// one finding a path; a sticky directory is not.
    #[test]
    fn a_path_every_account_may_write_is_held() {
        let changes = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/drop", Entry::directory(0o1777)),
                ("opt/example/open", Entry::directory(0o777)),
                ("opt/example/said", Entry::file("x", 0o666)),
                ("opt/example/kept", Entry::file("x", 0o644)),
            ],
            &[],
        );
        let lifted = lifted(&changes).expect("lifted");
        assert_eq!(
            found(&lifted),
            [
                ("world-writable-laid", Some("/opt/example/open".to_owned())),
                ("world-writable-laid", Some("/opt/example/said".to_owned())),
            ]
        );
        assert_eq!(lifted.findings[0].facts.as_deref(), Some("mode 0777"));
        assert_eq!(
            lifted.findings[1].text,
            "/opt/example/said is a file every account may write: any account may change what \
             it says"
        );
        assert_eq!(
            lifted.summary(),
            "made 2 files and 3 directories under /opt/example; held 2 paths every account may \
             write"
        );
        assert!(resources(&lifted).contains(&Resource::File(File {
            path: path("/opt/example/said"),
            content: Holds::Laid(digest(b"x")),
            mode: mode(0o666),
            owner: owner("root", "root"),
            replaces: false,
        })));
    }

    /// Verifies: REQ-BUILD-765. Technique: partition (a whiteout of what
    /// the package step owns, of a log the image drops). Oracle: the
    /// coordinator's amendment of 2026-12-23 and decision 0326 point 14 --
    /// taking away what the package step owns is refused by name; what the
    /// image never keeps is no claim.
    #[test]
    fn what_the_action_took_away_is_held_to_what_it_may_change() {
        let below = tree([
            ("etc", Entry::directory(0o755)),
            (
                "etc/passwd",
                Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
            ),
            ("etc/group", Entry::file("root:x:0:\n", 0o644)),
            ("var/lib/dpkg/status", Entry::file("Package: x\n", 0o644)),
            ("var/log/example.log", Entry::file("started", 0o644)),
        ]);
        let gone = layer([], &["var/lib/dpkg/status"]);
        assert_eq!(
            refusals(&lifted_by(&gone, &below, &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                "/var/lib/dpkg/status may not be laid by this action: it takes away what the \
                 package step owns -- dpkg's database, apt's sources and keyrings --, and an \
                 action never removes a package (decision 0326 point 14)"
                    .to_owned()
            )]
        );
        let gone = layer([], &["var/log/example.log"]);
        let lifted = lifted_by(&gone, &below, &[], true, &[]).expect("lifted");
        assert!(lifted.claims.is_empty());
        assert_eq!(lifted.summary(), "changed nothing");
    }

    /// Verifies: REQ-BUILD-763. Technique: breaker (a quoted program, a
    /// search path, an environment's library, a loosely spelt path, a
    /// user's unit). Oracle: the study's D-30 and systemd.exec(5) -- no
    /// unit runs, searches or loads from a place a booted machine writes.
    #[test]
    fn a_unit_reaching_where_a_machine_writes_by_any_directive_is_refused() {
        for (key, unit, place) in [
            (
                "etc/systemd/system/a.service",
                "[Service]\nExecStart=\"/var/lib/example/run\" --serve\n",
                "/var/lib/example/run",
            ),
            (
                "etc/systemd/system/b.service",
                "[Service]\nExecSearchPath=/usr/bin:/var/lib/example/bin\nExecStart=run\n",
                "/var/lib/example/bin",
            ),
            (
                "etc/systemd/system/c.service",
                "[Service]\nEnvironment=\"LD_PRELOAD=/home/person/l.so\" A=b\nExecStart=/usr/bin/x\n",
                "/home/person/l.so",
            ),
            (
                "usr/local/lib/systemd/system/d.service",
                "[Service]\nExecStart=/var/./lib//example/../example/run\n",
                "/var/./lib//example/../example/run",
            ),
            (
                "etc/systemd/system/f.service",
                "[Service]\nEnvironment=\"GREETING=it's\" 'LD_LIBRARY_PATH=/run/lib'\nExecStart=/usr/bin/x\n",
                "/run/lib",
            ),
        ] {
            let changes = layer([(key, Entry::file(unit, 0o644))], &[]);
            assert_eq!(
                refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!(
                        "/{key} may not be laid by this action: it runs {place}, from a place a \
                         booted machine writes (D-30)"
                    )
                )],
                "{key}"
            );
        }
        // A program no path in its one spelling names is taken to be in
        // such a place, never in none.
        let changes = layer(
            [(
                "etc/systemd/system/g.service",
                Entry::file("[Service]\nExecStart=/opt/example/\u{1}run\n", 0o644),
            )],
            &[],
        );
        assert_eq!(
            refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused"))[0].0,
            "landed-out-of-place"
        );
        let changes = layer(
            [(
                "etc/systemd/user/e.service",
                Entry::file("[Service]\nExecStart=/home/person/bin/run\n", 0o644),
            )],
            &[],
        );
        assert_eq!(
            refusals(&lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused")),
            [(
                "landed-out-of-place",
                "/etc/systemd/user/e.service may not be laid by this action: it runs or searches \
                 /home/person/bin/run, a place a booted machine writes (D-30)"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-BUILD-763. Technique: partition (a command granted the
    /// tree; a path no path's spelling is). Oracle: decision 0326 point 13
    /// -- an action is what its command declares, and a path the image
    /// cannot name is laid nowhere.
    #[test]
    fn a_command_s_action_is_what_it_declares() {
        let command = Command {
            program: path("/usr/bin/example"),
            arguments: Vec::new(),
            environment: BTreeMap::new(),
            input: Vec::new(),
            outputs: BTreeSet::from([Output::Subtree(path("/opt/example"))]),
            grants: Grants {
                writes_tree: true,
                ..Grants::default()
            },
            reads: BTreeSet::new(),
        };
        let provenance = provenance();
        let action = Action::command(&command, &provenance, &[]);
        assert!(action.writes_tree && action.outputs == &command.outputs);
        let changes = layer([("srv/example", Entry::file("x", 0o644))], &[]);
        let build_host = BTreeSet::new();
        let surroundings = Surroundings {
            build_host: &build_host,
            pools: &[],
        };
        assert!(lift(&changes, &below(), &action, &surroundings).is_ok());
        let unspelled = layer([("opt/example/a\u{7}b", Entry::file("x", 0o644))], &[]);
        assert_eq!(
            refusals(&lifted(&unspelled).expect_err("refused")),
            [(
                "landed-out-of-place",
                "/opt/example/a\u{7}b may not be laid by this action: it is no path in its one \
                 spelling"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-BUILD-763. Technique: breaker (a specifier, an escape,
    /// quotes inside a word, the manager's environment, an environment
    /// file, a drop-in for every unit of a type, the loader's include, a
    /// preloaded library). Oracle: systemd.unit(5) "Specifiers",
    /// systemd.exec(5), ld.so(8) and the study's D-30 -- what systemd or
    /// the loader reads as a place in `/var` or `/home` is one.
    #[test]
    fn a_place_a_machine_writes_is_found_however_spelt() {
        for (key, text) in [
            (
                "etc/systemd/system/h.service",
                "[Service]\nExecStart=%S/example/run\n",
            ),
            (
                "etc/systemd/system/h2.service",
                "[Service]\nExecStart=%q/run\n",
            ),
            (
                "etc/systemd/system/h3.service",
                "[Service]\nExecStart=\\x2fvar/run\n",
            ),
            (
                "etc/systemd/system/i.service",
                "[Service]\nEnvironment=PATH=\"/var/lib/x/bin:/usr/bin\"\nExecStart=/usr/bin/x\n",
            ),
            (
                "etc/systemd/system.conf.d/x.conf",
                "[Manager]\nDefaultEnvironment=LD_PRELOAD=/var/lib/x/e.so\n",
            ),
            (
                "etc/systemd/system/j.service",
                "[Service]\nEnvironmentFile=-/var/lib/x/env\nExecStart=/usr/bin/x\n",
            ),
            (
                "etc/systemd/system/service.d/x.conf",
                "[Service]\nExecStartPre=/var/lib/x/run\n",
            ),
            ("etc/ld.so.conf.d/y.conf", "include /var/lib/x/*.conf\n"),
            ("etc/environment", "LD_PRELOAD=/home/person/l.so\n"),
        ] {
            let changes = layer([(key, Entry::file(text, 0o644))], &[]);
            let refused = lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused");
            assert_eq!(refusals(&refused)[0].0, "landed-out-of-place", "{key}");
        }
        // Each specifier of such a place is read as it; the
        // configuration's own directory is none such.
        for spelt in ["%S/x", "%C/x", "%L/x", "%t/x", "%T/x", "%V/x", "%h/x"] {
            assert!(writable(spelt, &[]), "{spelt}");
        }
        assert!(!writable("%E/x", &[]));
        let changes = layer(
            [(
                "etc/systemd/system/k.service",
                Entry::file("[Service]\nExecStart=%E/example/run\n", 0o644),
            )],
            &[],
        );
        assert!(lifted_by(&changes, &below(), &[], true, &[]).is_ok());
    }

    /// Verifies: REQ-BUILD-762, REQ-BUILD-764. Technique: breaker (a key
    /// of twenty stars, an owner by number, a database that is not text,
    /// a copy-up of a file's second name). Oracle: sysctl.d(5),
    /// tmpfiles.d(5), decision 0326 point 18 and overlayfs(5) -- a glob is
    /// matched in time linear in its length; an owner the accounts' owner
    /// did not give is refused; an unchanged copy-up is no change.
    #[test]
    fn what_reads_as_another_form_is_held_to_its_own() {
        let stars = layer(
            [(
                "etc/sysctl.d/z.conf",
                Entry::file("********************x = 1\n", 0o644),
            )],
            &[],
        );
        assert!(lifted_by(&stars, &below(), &[], true, &[]).is_ok());
        for (key, bytes) in [
            (
                "etc/tmpfiles.d/n.conf",
                b"d /run/x 0755 1001 1001 -\n".to_vec(),
            ),
            ("etc/passwd", vec![0xff]),
        ] {
            let changes = layer([(key, Entry::file(bytes, 0o644))], &[]);
            let refused = lifted_by(&changes, &below(), &[], true, &[]).expect_err("refused");
            assert_eq!(refusals(&refused)[0].0, "landed-out-of-place", "{key}");
        }
        let before = tree([
            ("usr/bin/perl", Entry::file("perl", 0o755)),
            (
                "usr/bin/perl5",
                Entry {
                    content: Content::HardLink("usr/bin/perl".to_owned()),
                    ..Entry::file("", 0o755)
                },
            ),
        ]);
        let copied = layer([("usr/bin/perl5", Entry::file("perl", 0o755))], &[]);
        let lifted = lifted_by(&copied, &before, &[], false, &[]).expect("nothing");
        assert_eq!(lifted.summary(), "changed nothing");
    }

    /// Verifies: REQ-BUILD-759. Technique: breaker (a granted secret as a
    /// path, a link's target, an extended attribute). Oracle: decision 0326
    /// point 9 -- a granted secret's bytes anywhere the layer holds them
    /// fail the action.
    #[test]
    fn a_granted_secret_anywhere_in_the_layer_is_refused() {
        let granted = [Granted {
            name: "token",
            bytes: b"t0ken-0123456789",
        }];
        let changes = layer(
            [
                ("opt/example", Entry::directory(0o755)),
                ("opt/example/t0ken-0123456789", Entry::file("x", 0o644)),
                ("opt/example/t", Entry::symlink("t0ken-0123456789")),
                (
                    "opt/example/x",
                    Entry::file("x", 0o644).with_xattr("user.a", "t0ken-0123456789"),
                ),
                // A log the image drops, at a path naming the build
                // machine: the secret it holds still fails (REQ-BUILD-759).
                (
                    "var/log/6.12.122+deb13-cloud-amd64/make.log",
                    Entry::file("token dDBrZW4tMDEyMzQ1Njc4OQ==\n", 0o644),
                ),
            ],
            &[],
        );
        let refused = lifted_by(
            &changes,
            &below(),
            &[Output::Subtree(path("/opt/example"))],
            false,
            &granted,
        )
        .expect_err("refused");
        assert_eq!(
            refusals(&refused)
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            ["generated-secret"; 4]
        );
    }

    /// Verifies: REQ-BUILD-762. Technique: breaker (the local start
    /// script). Oracle: systemd-rc-local-generator(8) -- `/etc/rc.local`
    /// is System V's, held and never kept.
    #[test]
    fn the_local_start_script_is_held_as_init_s() {
        let changes = layer(
            [("etc/rc.local", Entry::file("#!/bin/sh\n/opt/x\n", 0o755))],
            &[],
        );
        let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
        assert_eq!(
            found(&lifted),
            [("cron-or-init-script", Some("/etc/rc.local".to_owned()))]
        );
        assert!(lifted.kept.is_empty());
    }

    /// Verifies: REQ-BUILD-761. Technique: partition (a scheduler's
    /// directory; a link at an activation point to a file the layer laid,
    /// to the same file with other bytes, to a further name, to the tree's
    /// file). Oracle: decision 0326 point 13 -- what a held finding is
    /// acknowledged for says what lies there, a link's the bytes it leads
    /// to, so that a change behind the link lapses the acknowledgement.
    #[test]
    fn a_held_finding_s_facts_say_what_lies_there() {
        let facts_of = |rules: &str, link: &str| {
            let changes = layer(
                [
                    ("etc/cron.weekly", Entry::directory(0o755)),
                    ("etc/sudoers.d/example", Entry::symlink(link)),
                    ("opt/example/rules", Entry::file(rules, 0o644)),
                    (
                        "opt/example/further",
                        Entry {
                            content: Content::HardLink("opt/example/rules".to_owned()),
                            ..Entry::file("", 0o644)
                        },
                    ),
                ],
                &[],
            );
            let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
            lifted
                .findings
                .iter()
                .map(|finding| finding.facts.as_deref().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        };
        let quiet = "example ALL=(root) /usr/bin/true\n";
        let loud = "ALL ALL=(ALL) NOPASSWD: ALL\n";
        let digest_of = |text: &str| hex::encode(super::digest(text.as_bytes()));
        assert_eq!(
            facts_of(quiet, "/opt/example/rules"),
            [
                "a directory".to_owned(),
                format!("a link to /opt/example/rules, {}", digest_of(quiet))
            ]
        );
        assert_eq!(
            facts_of(loud, "../../opt/example/rules")[1],
            format!("a link to /opt/example/rules, {}", digest_of(loud))
        );
        assert_eq!(
            facts_of(loud, "/opt/example/further")[1],
            format!("a link to /opt/example/further, {}", digest_of(loud))
        );
        assert_eq!(
            facts_of(loud, "/etc/example.conf")[1],
            format!("a link to /etc/example.conf, {}", digest_of("kept\n"))
        );
    }

    /// Verifies: REQ-BUILD-761. Technique: breaker (a link at an activation
    /// point to a link, a directory, nothing, a file taken away, through
    /// the layer's link, through the tree's, back out of a name). Oracle:
    /// decision 0326 point 13 -- a held point is acknowledged for its bytes;
    /// where a link leads to none, none can be, and it is refused.
    #[test]
    fn a_link_at_an_activation_point_leading_to_no_file_is_refused() {
        let below = tree([
            ("etc", Entry::directory(0o755)),
            (
                "etc/passwd",
                Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
            ),
            ("etc/group", Entry::file("root:x:0:\n", 0o644)),
            ("etc/example.conf", Entry::file("kept\n", 0o644)),
            ("lib", Entry::symlink("usr/lib")),
            ("usr/lib/x", Entry::file("x", 0o644)),
        ]);
        for (target, why) in [
            ("/opt/example/link", "its link leads to /opt/example/link"),
            ("/opt/example", "its link leads to /opt/example"),
            ("/opt/example/none", "its link leads to /opt/example/none"),
            ("/etc/example.conf", "its link leads to /etc/example.conf"),
            (
                "/opt/example/link/x",
                "its link leads to /opt/example/link/x",
            ),
            ("/lib/x", "its link leads to /lib/x"),
        ] {
            let changes = layer(
                [
                    ("etc/pam.d/example", Entry::symlink(target)),
                    ("opt/example", Entry::directory(0o755)),
                    ("opt/example/link", Entry::symlink("/usr")),
                ],
                &["etc/example.conf"],
            );
            assert_eq!(
                refusals(&lifted_by(&changes, &below, &[], true, &[]).expect_err("refused")),
                [(
                    "landed-out-of-place",
                    format!(
                        "/etc/pam.d/example may not be laid by this action: {why}, where no file \
                         stands but a link, a directory or nothing, or through a link: no bytes \
                         there can be acknowledged"
                    )
                )],
                "{target}"
            );
        }
        let changes = layer([("etc/cron.d/example", Entry::symlink("/opt/a/../b"))], &[]);
        assert_eq!(
            refusals(&lifted_by(&changes, &below, &[], true, &[]).expect_err("refused"))[0].1,
            "/etc/cron.d/example may not be laid by this action: its link climbs back out of a \
             name by .., which the kernel reads through whatever link that name is"
        );
    }

    /// Verifies: REQ-BUILD-764. Technique: breaker (a directory
    /// systemd-tmpfiles makes at every boot, every account may write it;
    /// with the sticky bit; not). Oracle: decision 0326 point 14 -- every
    /// world-writable path is held, made at boot as laid.
    #[test]
    fn a_directory_made_at_boot_every_account_may_write_is_held() {
        let changes = layer(
            [(
                "etc/tmpfiles.d/example.conf",
                Entry::file(
                    "d /srv/x 0777 root root - -\nd /srv/y 1777 root root -\nd /srv/z 0755 root \
                     root -\n",
                    0o644,
                ),
            )],
            &[],
        );
        let lifted = lifted_by(&changes, &below(), &[], true, &[]).expect("held");
        assert_eq!(
            found(&lifted),
            [("world-writable-laid", Some("/srv/x".to_owned()))]
        );
        assert_eq!(
            lifted.findings[0].text,
            "/srv/x (made at every boot by /etc/tmpfiles.d/example.conf) is a directory every \
             account may write, without the sticky bit: any account may change or take away \
             what it holds"
        );
        assert_eq!(lifted.findings[0].facts.as_deref(), Some("mode 0777"));
        assert_eq!(
            lifted.summary(),
            "made 3 directories made at boot; held 1 path every account may write"
        );
    }
}
