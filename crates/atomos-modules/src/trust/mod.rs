// SPDX-License-Identifier: Apache-2.0

//! `trust` -- the instance's own root among a machine's authorities (round 15,
//! the project's derivation), and the organisation's own authorities its
//! project names (D-20261223-0652-4, D-20261224-1413-11).
//!
//! Where a machine of a project serves a site with a certificate of the
//! internal CA, every machine of the project is to reach it as a device that
//! was given the root does: the root, as the build that made it wrote it, is
//! put among the machine's own authorities, and the bundle every client
//! reads is written with it ([`bundle`]) -- curl, OpenSSL, `GnuTLS` and the
//! Rust programs alike. Not a field: a machine of the project does not
//! choose to trust the project.
//!
//! An organisation's authority is laid among them as the anchor atomos made
//! for it and its cross-certificate (`atomos_pki::organisation`): whatever
//! it signed is trusted for the project's domain alone -- narrower where
//! its own name constraints are -- by every program that reads the bundle
//! or the directory, the self-signed authority itself never laid there.
//! The machine's people trust them: their programs, and their browser,
//! which is told each authority with the names it counts for by its
//! managed policy ([`BROWSER_POLICY`], `CACertificatesWithConstraints`) --
//! Chromium reads no bundle of the machine's. Containers do not yet
//! (roadmap M18.53), nor ever Java's keystore, which ignores the
//! constraints: an image with a hook of the package's program is refused.
//! atomos's own programs do not: they look a root up in
//! [`ATOMOS_DIRECTORY`], the directory without them, written by the one
//! writer of `/etc/ssl/certs`'s names on every image (Q-568, decision
//! 0391); Unbound reads the same roots as one file, [`ATOMOS_BUNDLE`].
//!
//! The distribution's roots are those Debian's `ca-certificates` ships,
//! installed through the package module, until atomos reads Mozilla's own
//! list; the bundle and its links are this module's, written as the
//! package's program would write them, and no program runs for them.

pub mod bundle;

use std::collections::BTreeMap;

use atomos_config::project::Trust;
use atomos_config::project::authorities::{BROWSER_POLICY, browser_policy};
use atomos_config::schema::Config;
use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::tls::trust::{
    ATOMOS_BUNDLE, ATOMOS_DIRECTORY, Hashed, Unhashable, looked_up_by,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::{Content, Owner, Rootfs};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("trust");

/// Debian's authorities: the distribution's roots, read from where it lays
/// them ([`bundle::DISTRIBUTED`]).
const PACKAGE: &str = "ca-certificates";

/// The module.
#[derive(Debug)]
pub struct TrustModule;

impl Module for TrustModule {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for TrustModule {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // A root not made is a warning of the configuration's, and nothing to
        // put in; the bundle and atomos's own store are written on every
        // image all the same, so that atomos's programs read the one store
        // everywhere (Q-568).
        let root = config.trust.as_ref().and_then(|trust| trust.root.as_ref());
        let browsed = browser_policy(config).map_err(|refused| unsupported(&refused))?;
        // What the bundle is made of, the package's list of them and its
        // program's hooks, and the directory it is written in.
        let mut step = [bundle::DISTRIBUTED, bundle::LOCAL, bundle::DIRECTORY, HOOKS]
            .into_iter()
            .fold(
                apt::installing(
                    Step::new(
                        ID,
                        "Trust the instance's root and the organisation's authorities",
                        crate::limits::INSTALLS,
                    ),
                    [PACKAGE],
                ),
                |step, directory| step.reads(Place::under(directory)),
            )
            .reads(Place::path(LIST))
            .writes(Place::path(ATOMOS_BUNDLE))
            .writes(Place::under(ATOMOS_DIRECTORY));
        if let Some(policy) = browsed {
            step = step
                .writes(Place::path(BROWSER_POLICY))
                .with(BROWSER, policy);
        }
        if let Some(root) = root {
            step = step.with(ROOT, root);
        }
        for authority in &config.authorities {
            // Planned before the build binds the pair -- what the machines
            // need of each other, and `validate`, which keeps nothing --
            // the authority is named, and its step refused if it runs so.
            let Some(constrained) = authority.constrained.as_ref() else {
                step = step.with(
                    format!("{UNBOUND}{}", authority.file_stem()),
                    &authority.name,
                );
                continue;
            };
            for (path, certificate) in authority
                .laid_in()
                .into_iter()
                .zip(laid_pair(&authority.name, constrained)?)
            {
                step = step.with(format!("{AUTHORITY}{path}"), certificate);
            }
        }
        Ok(vec![step.declared("trust", None)])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if let Some((_, name)) = step.inputs.iter().find(|(key, _)| key.starts_with(UNBOUND)) {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the organisation's authority {name} has no anchor to hold it to the project's \
                     domain: the build makes it beside the project's keys before the image is \
                     built, and this one did not"
                ),
            });
        }
        if let Some(root) = step.inputs.get(ROOT) {
            // A certificate is a value: a comment before it is text in front
            // of the authority every client reads, and its claim asks it
            // whole. Ended by a line break, as the bundle holds it: the
            // root's member of the bundle is its file, byte for byte.
            install_root(
                build,
                Trust::FILE,
                root,
                "the instance's root, which every machine of \
                 the project trusts (round 15)",
            )?;
        }
        let mut theirs = Vec::new();
        for (path, certificate) in step
            .inputs
            .iter()
            .filter_map(|(key, certificate)| Some((key.strip_prefix(AUTHORITY)?, certificate)))
        {
            install_root(
                build,
                path,
                certificate,
                "an organisation's authority the project names, held to its domain \
                 (D-20261224-1413-11)",
            )?;
            theirs.push(path.to_owned());
        }
        apt::install(build, &Request::of([PACKAGE])?)?;
        // Installed before this step or by it, the bundle is written again
        // with the roots in it -- where what the package's program would have
        // read besides the roots is what the bundle is written as.
        unhooked(build.image)?;
        unhashed(build.image)?;
        let roots = roots(build.image)?;
        listed(build.image, &roots)?;
        let written = bundle::written(&roots, bundle::DIRECTORY)
            .map_err(|unbundled| unsupported(&unbundled))?;
        laid(build.image, &written)?;
        own(build.image, roots, &theirs)?;
        if let Some(policy) = step.inputs.get(BROWSER) {
            write_file(build.image, BROWSER_POLICY, policy.as_bytes())?;
        }
        Ok(())
    }
}

/// The input that holds the instance's root, in PEM.
const ROOT: &str = "root";

/// What the input of a certificate of an organisation's authority's begins
/// with, before the file it is laid in.
const AUTHORITY: &str = "authority:";

/// What the input of an organisation's authority whose pair is not bound
/// yet begins with, before its file stem: its name, which a run refuses.
const UNBOUND: &str = "unbound:";

/// The input that holds the browser's policy, where the image carries
/// the browser.
const BROWSER: &str = "browser";

/// The anchor and the cross-certificate of the organisation's authority
/// `name`, in that order, each in PEM, from `pair`, as the build bound it:
/// each a root's file of the bundle's, one certificate each.
///
/// # Errors
///
/// A pair that is not two certificates, which the build that bound it
/// read as two.
fn laid_pair(name: &str, pair: &str) -> Result<[String; 2], Error> {
    let certificates =
        Certificate::read_pem_chain(pair.as_bytes()).map_err(|refused| unsupported(&refused))?;
    let [anchor, cross] = certificates.as_slice() else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the anchor of the authority {name} is {} certificate(s), where the build binds \
                 two",
                certificates.len()
            ),
        });
    };
    let pem =
        |certificate: &Certificate| certificate.pem().map_err(|refused| unsupported(&refused));
    Ok([pem(anchor)?, pem(cross)?])
}

/// atomos's own store laid in `image` from `roots`, without `theirs`, the
/// organisation's authorities the machine's people trust (Q-568, decision
/// 0391): its directory, by the one writer of a directory's names
/// ([`bundle::written`]), which atomos's programs look a root up in, every
/// link an earlier build left there taken away first; and the same roots
/// as one file, Unbound's.
///
/// # Errors
///
/// A root the bundle refuses, or what the tree refuses, naming the path.
fn own(
    image: &mut Rootfs,
    roots: BTreeMap<String, Vec<u8>>,
    theirs: &[String],
) -> Result<(), Error> {
    let roots: BTreeMap<String, Vec<u8>> = roots
        .into_iter()
        .filter(|(path, _)| !theirs.contains(path))
        .collect();
    let atomos =
        bundle::written(&roots, ATOMOS_DIRECTORY).map_err(|unbundled| unsupported(&unbundled))?;
    let directory = format!("{}/", &ATOMOS_DIRECTORY[1..]);
    let earlier: Vec<String> = image
        .entries()
        .range(directory.clone()..)
        .take_while(|(key, _)| key.starts_with(&directory))
        .map(|(key, _)| key.clone())
        .collect();
    taken_away(image, &earlier)?;
    image
        .directory(ATOMOS_DIRECTORY, 0o755, Owner::ROOT)
        .map_err(|source| Error::tree(ID, format!("making {ATOMOS_DIRECTORY}"), source))?;
    linked(image, &atomos.links)?;
    write_file(image, ATOMOS_BUNDLE, &atomos.contents)
}

/// Each of `links` laid in `image`, by its path, pointing at its target.
///
/// # Errors
///
/// What the tree refuses, naming the link.
fn linked(image: &mut Rootfs, links: &BTreeMap<String, String>) -> Result<(), Error> {
    for (link, target) in links {
        image
            .link(link, target)
            .map_err(|source| Error::tree(ID, format!("linking {link}"), source))?;
    }
    Ok(())
}

/// `contents` written at `path`, a file every reader may read.
///
/// # Errors
///
/// What the tree refuses, naming the path.
fn write_file(image: &mut Rootfs, path: &str, contents: &[u8]) -> Result<(), Error> {
    image
        .write(path, contents, 0o644)
        .map_err(|source| Error::tree(ID, format!("writing {path}"), source))
}

/// `certificate` installed at `path`, a root's file of the bundle's, ended
/// by a line break as the bundle holds it, for the reason `because`.
fn install_root(
    build: &mut Build<'_>,
    path: &str,
    certificate: &str,
    because: &str,
) -> Result<(), Error> {
    let mut contents = certificate.to_owned();
    if !contents.ends_with('\n') {
        contents.push('\n');
    }
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: path.to_owned(),
            contents,
            because: because.to_owned(),
        },
    )
}

/// The package's list of the distribution's roots it trusts, which its
/// program reads them by: each line a path under [`bundle::DISTRIBUTED`],
/// one with `!` before it left out, one with `#` a comment.
const LIST: &str = "/etc/ca-certificates.conf";

/// Where the package's program runs its hooks, each told the roots added
/// and taken away: another package's, such as Java's keystore.
const HOOKS: &str = "/etc/ca-certificates/update.d";

/// How many links a path is followed through before it is taken for one
/// that ends nowhere: the kernel's own bound (`MAXSYMLINKS`).
const LINKS_FOLLOWED: usize = 40;

/// The step's refusal, said whole.
fn unsupported(why: &dyn std::error::Error) -> Error {
    Error::Unsupported {
        module: ID,
        problem: atomos_error::said(why),
    }
}

/// A hook of the package's program in the image, refused: no program runs
/// for the bundle, so none would be told of the instance's root.
fn unhooked(image: &Rootfs) -> Result<(), Error> {
    let under = format!("{}/", &HOOKS[1..]);
    match image
        .entries()
        .range(under.clone()..)
        .next()
        .filter(|(key, _)| key.starts_with(&under))
    {
        Some((hook, _)) => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "/{hook} is a hook of Debian's update-ca-certificates, which another package \
                 laid; the bundle is written without that program, so the hook would never \
                 be told of the instance's root"
            ),
        }),
        None => Ok(()),
    }
}

/// The endings `openssl rehash` takes a file of the directory by, in any
/// case.
const REHASHED: [&str; 4] = ["pem", "crt", "cer", "crl"];

/// The opening of a revocation list in PEM, which `openssl rehash` links
/// by its issuer's hash as it links a certificate by its subject's.
const CRL: &str = "-----BEGIN X509 CRL-----";

/// A certificate or a revocation list of its own in
/// [`bundle::DIRECTORY`], refused: `openssl rehash` links every file there
/// that holds exactly one, by its hash, and the directory is written with
/// the roots' links alone -- a root's own `.pem` link, which is written
/// again, and the bundle, which holds more than one, aside.
fn unhashed(image: &Rootfs) -> Result<(), Error> {
    let directory = format!("{}/", &bundle::DIRECTORY[1..]);
    for (key, entry) in image
        .entries()
        .range(directory.clone()..)
        .take_while(|(key, _)| key.starts_with(&directory))
    {
        let name = &key[directory.len()..];
        let read = !name.contains('/')
            && name.rsplit_once('.').is_some_and(|(_, ending)| {
                REHASHED
                    .iter()
                    .any(|rehashed| ending.eq_ignore_ascii_case(rehashed))
            });
        let a_root_s = matches!(&entry.content, Content::Symlink(target)
            if target.starts_with(bundle::DISTRIBUTED) || target.starts_with(bundle::LOCAL));
        if !read || a_root_s {
            continue;
        }
        let Some(Content::File(contents)) = resolved(image, &format!("/{key}"))
            .and_then(|end| image.entries().get(&end))
            .map(|entry| &entry.content)
        else {
            continue;
        };
        let certificates = match Hashed::read(contents) {
            Ok(_) => 1,
            Err(Unhashable::NotOne { found }) => found,
            Err(Unhashable::Unread(_)) => 0,
        };
        let lists = String::from_utf8_lossy(contents).matches(CRL).count();
        if certificates + lists == 1 {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "/{key} holds a {} of its own in {}, which `openssl rehash` would link by \
                     its hash; the directory is written with the roots' links alone: lay a \
                     root under {} instead, and anything else elsewhere",
                    if certificates == 1 {
                        "certificate"
                    } else {
                        "revocation list"
                    },
                    bundle::DIRECTORY,
                    bundle::LOCAL,
                ),
            });
        }
    }
    Ok(())
}

/// Where `path` ends in `image`, every link on the way followed as the
/// kernel follows it, a link's own included: the key of what is there --
/// none where nothing is, or where the links go round.
fn resolved(image: &Rootfs, path: &str) -> Option<String> {
    let mut pending: Vec<String> = path.split('/').rev().map(str::to_owned).collect();
    let mut at: Vec<String> = Vec::new();
    let mut followed = 0;
    while let Some(part) = pending.pop() {
        match part.as_str() {
            "" | "." => {}
            ".." => {
                at.pop();
            }
            name => {
                at.push(name.to_owned());
                let entry = image.entries().get(&at.join("/"))?;
                if let Content::Symlink(target) = &entry.content {
                    followed += 1;
                    if followed > LINKS_FOLLOWED {
                        return None;
                    }
                    at.pop();
                    if target.starts_with('/') {
                        at.clear();
                    }
                    pending.extend(target.split('/').rev().map(str::to_owned));
                }
            }
        }
    }
    Some(at.join("/"))
}

/// Every root the bundle is made of: each file whose name ends in `.crt`
/// under [`bundle::DISTRIBUTED`] or [`bundle::LOCAL`], however deep, by its
/// path -- a link that ends at a regular file read as that file, as the
/// program's `find -L` and `test -f` read it.
///
/// # Errors
///
/// A link there that ends at a directory, which the program's search would
/// go into, and this one does not.
fn roots(image: &Rootfs) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let mut roots = BTreeMap::new();
    for directory in [bundle::DISTRIBUTED, bundle::LOCAL] {
        let under = format!("{}/", &directory[1..]);
        for (key, entry) in image
            .entries()
            .range(under.clone()..)
            .take_while(|(key, _)| key.starts_with(&under))
        {
            let path = format!("/{key}");
            let ending = match &entry.content {
                Content::Symlink(_) => resolved(image, &path)
                    .and_then(|end| image.entries().get(&end).map(|entry| (end, entry))),
                _ => Some((key.clone(), entry)),
            };
            match ending.map(|(end, entry)| (end, &entry.content)) {
                Some((_, Content::File(contents))) if bundle::read_as_a_root(&path) => {
                    roots.insert(path, contents.clone());
                }
                Some((end, Content::Directory)) if matches!(entry.content, Content::Symlink(_)) => {
                    return Err(Error::Unsupported {
                        module: ID,
                        problem: format!(
                            "{path} is a link to the directory /{end}, among the roots' \
                             files: the package's program would look for roots in it, and \
                             the bundle is written of the roots' own directories alone"
                        ),
                    });
                }
                _ => {}
            }
        }
    }
    Ok(roots)
}

/// The package's [`LIST`] held to `roots`: what the program reads of the
/// distribution's is every one of them, in their order -- as the package
/// writes the list when it is installed -- for the bundle is written of
/// them so.
///
/// # Errors
///
/// The list naming, at the first place they part, another root than the
/// ones given, or one more or one fewer.
fn listed(image: &Rootfs, roots: &BTreeMap<String, Vec<u8>>) -> Result<(), Error> {
    let text = String::from_utf8_lossy(image.read(LIST).unwrap_or_default()).into_owned();
    let read: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('!'))
        .collect();
    let under = format!("{}/", bundle::DISTRIBUTED);
    let shipped: Vec<&str> = roots
        .keys()
        .filter_map(|path| path.strip_prefix(&under))
        .collect();
    let Some(at) = (0..read.len().max(shipped.len())).find(|at| read.get(*at) != shipped.get(*at))
    else {
        return Ok(());
    };
    let said = |entry: Option<&&str>| {
        entry.map_or_else(|| "nothing more".to_owned(), |entry| (*entry).to_owned())
    };
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "{LIST} lists {} where the package ships {}: the bundle is written of every root \
             the package ships, in its order, as the package lists them when it is installed",
            said(read.get(at)),
            said(shipped.get(at)),
        ),
    })
}

/// `written` laid in the image, as a fresh run of the program leaves
/// [`bundle::DIRECTORY`]: every link into the roots' directories taken
/// away, however deep, and every link by a hash in the directory itself,
/// which `openssl rehash` makes again of what the directory holds; the
/// bundle and the links written; and then every link left ending nowhere
/// taken away.
fn laid(image: &mut Rootfs, written: &bundle::Bundle) -> Result<(), Error> {
    let directory = format!("{}/", &bundle::DIRECTORY[1..]);
    let links = |image: &Rootfs| -> Vec<(String, String)> {
        image
            .entries()
            .range(directory.clone()..)
            .take_while(|(key, _)| key.starts_with(&directory))
            .filter_map(|(key, entry)| match &entry.content {
                Content::Symlink(target) => Some((key.clone(), target.clone())),
                _ => None,
            })
            .collect()
    };
    let stale: Vec<String> = links(image)
        .into_iter()
        .filter(|(key, target)| {
            let name = &key[directory.len()..];
            target.starts_with(bundle::DISTRIBUTED)
                || target.starts_with(bundle::LOCAL)
                || (!name.contains('/') && looked_up_by(name))
        })
        .map(|(key, _)| key)
        .collect();
    taken_away(image, &stale)?;
    image
        .write(Trust::BUNDLE, &written.contents, 0o644)
        .map_err(|source| Error::tree(ID, format!("writing {}", Trust::BUNDLE), source))?;
    linked(image, &written.links)?;
    let dangling: Vec<String> = links(image)
        .into_iter()
        .filter(|(key, _)| resolved(image, key).is_none())
        .map(|(key, _)| key)
        .collect();
    taken_away(image, &dangling)
}

/// Each of `keys` taken out of `image`.
fn taken_away(image: &mut Rootfs, keys: &[String]) -> Result<(), Error> {
    for key in keys {
        let path = format!("/{key}");
        image
            .remove(&path)
            .map_err(|source| Error::tree(ID, format!("taking {path} away"), source))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::certificate::Certificate;
    use atomos_cryptography::tls::trust::{ATOMOS_BUNDLE, ATOMOS_DIRECTORY, Hashed, looked_up_by};
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::{Content, Owner, Rootfs};

    use super::bundle::{self, Bundle};
    use super::{
        HOOKS, LIST, laid, laid_pair, listed, own, resolved, roots, unhashed, unhooked, write_file,
    };

    /// What the image holds under `directory`, a path and what lies there
    /// a line each: a file's contents, a link's target.
    fn under(image: &Rootfs, directory: &str) -> Vec<String> {
        image
            .entries()
            .iter()
            .filter(|(key, _)| key.starts_with(directory))
            .filter_map(|(key, entry)| match &entry.content {
                Content::File(contents) => {
                    Some(format!("{key} = {}", String::from_utf8_lossy(contents)))
                }
                Content::Symlink(target) => Some(format!("{key} -> {target}")),
                Content::Directory | Content::HardLink(_) => None,
            })
            .collect()
    }

    /// An image of `files` and `links`, each by its path.
    fn image_of(files: &[(&str, &str)], links: &[(&str, &str)]) -> Rootfs {
        let mut image = Rootfs::new();
        for (path, contents) in files {
            image
                .write(path, contents.as_bytes(), 0o644)
                .expect("written");
        }
        for (path, target) in links {
            image.link(path, target).expect("linked");
        }
        image
    }

    /// Verifies: atomos's own directory holds exactly the roots of its own
    /// bundle, each found by the hash of its subject as a client looks it
    /// up, and no certificate of an organisation's authority the machine's
    /// people trust; a link an earlier build left there is gone. Technique:
    /// differential, by certificate -- the directory against the bundle,
    /// and both against the roots given. Oracle: OpenSSL's lookup by a
    /// subject's hash (`Hashed`), decision 0391.
    #[test]
    fn atomos_s_own_directory_holds_its_bundle_s_roots_and_no_authority_of_the_organisation_s() {
        let pair = include_str!("../../tests/fixtures/trust/organisation-pair.pem");
        let [anchor, cross] = laid_pair("Example Office Root", pair).expect("its two");
        let theirs = [
            "/usr/local/share/ca-certificates/atomos-office-anchor.crt",
            "/usr/local/share/ca-certificates/atomos-office-cross.crt",
        ];
        let given = [
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt",
                include_str!("../../tests/fixtures/trust/isrg-root-x1.pem"),
            ),
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X2.crt",
                include_str!("../../tests/fixtures/trust/isrg-root-x2.pem"),
            ),
            (
                "/usr/local/share/ca-certificates/atomos-instance.crt",
                include_str!("../../tests/fixtures/trust/office-root.pem"),
            ),
            (theirs[0], anchor.as_str()),
            (theirs[1], cross.as_str()),
        ];
        let mut image = image_of(
            &given,
            &[(
                "/etc/atomos/roots/Gone.pem",
                "/usr/share/ca-certificates/mozilla/Gone.crt",
            )],
        );
        let roots: BTreeMap<String, Vec<u8>> = given
            .iter()
            .map(|(path, pem)| ((*path).to_owned(), pem.as_bytes().to_vec()))
            .collect();
        own(&mut image, roots, &theirs.map(str::to_owned)).expect("laid");
        let hashed = |pem: &str| Hashed::read(pem.as_bytes()).expect("a certificate");
        let file = |key: &str| match &image.entries()[key].content {
            Content::File(contents) => contents.clone(),
            _ => panic!("{key} is no file"),
        };
        let mut in_bundle: Vec<Hashed> = Certificate::read_pem_chain(&file(&ATOMOS_BUNDLE[1..]))
            .expect("the bundle reads")
            .iter()
            .map(|certificate| hashed(&certificate.pem().expect("written")))
            .collect();
        let directory = format!("{}/", &ATOMOS_DIRECTORY[1..]);
        let mut in_directory = Vec::new();
        for (key, _) in image
            .entries()
            .iter()
            .filter(|(key, _)| key.starts_with(&directory))
        {
            let name = &key[directory.len()..];
            assert_ne!(name, "Gone.pem", "an earlier build's link left");
            if looked_up_by(name) {
                let root = hashed(&String::from_utf8_lossy(&file(
                    &resolved(&image, key).expect("ends at a root"),
                )));
                assert_eq!(root.name(0)[..8], name[..8], "{key}");
                in_directory.push(root);
            }
        }
        let order = |certificates: &mut Vec<Hashed>| {
            certificates.sort_by_key(|root| root.name(0));
        };
        order(&mut in_bundle);
        order(&mut in_directory);
        assert_eq!(in_directory, in_bundle);
        assert_eq!(in_bundle.len(), 3);
        for authority in [&anchor, &cross] {
            assert!(!in_directory.contains(&hashed(authority)), "{authority}");
        }
    }

    /// What the step refused with, said.
    fn refused(result: Result<(), Error>) -> String {
        match result {
            Err(Error::Unsupported {
                module: super::ID,
                problem,
            }) => problem,
            other => panic!("not refused by the module: {other:?}"),
        }
    }

    /// Verifies: a path is followed through every link on it, a link's own
    /// relative target from the link's directory, an absolute one from the
    /// root, `..` a step up. Technique: equivalence classes, with the
    /// boundary of the kernel's bound on links. Oracle: path resolution as
    /// `path_resolution(7)` gives it.
    #[test]
    fn a_path_is_followed_through_its_links_as_the_kernel_follows_it() {
        let mut image = image_of(
            &[("/usr/share/ca-certificates/mozilla/A.crt", "a")],
            &[
                (
                    "/etc/ssl/certs/A.pem",
                    "/usr/share/ca-certificates/mozilla/A.crt",
                ),
                ("/etc/ssl/certs/0123abcd.0", "A.pem"),
                ("/etc/ssl/certs/up.pem", "../certs/./A.pem"),
                ("/share", "usr/share"),
                (
                    "/etc/ssl/certs/through.pem",
                    "/share/ca-certificates/mozilla/A.crt",
                ),
                (
                    "/etc/ssl/certs/gone.pem",
                    "/usr/share/ca-certificates/mozilla/B.crt",
                ),
                ("/etc/ssl/certs/round", "round"),
            ],
        );
        for followed in [
            "/etc/ssl/certs/A.pem",
            "/etc/ssl/certs/0123abcd.0",
            "/etc/ssl/certs/up.pem",
            "/etc/ssl/certs/through.pem",
        ] {
            assert_eq!(
                resolved(&image, followed).as_deref(),
                Some("usr/share/ca-certificates/mozilla/A.crt"),
                "{followed}"
            );
        }
        assert_eq!(resolved(&image, "/etc/ssl").as_deref(), Some("etc/ssl"));
        assert_eq!(resolved(&image, "/etc/ssl/certs/gone.pem"), None);
        assert_eq!(resolved(&image, "/etc/ssl/certs/round"), None);
        // Forty links followed end where they end; one more is a loop.
        let mut chain = "/usr/share/ca-certificates/mozilla/A.crt".to_owned();
        for link in 0..super::LINKS_FOLLOWED {
            let path = format!("/link{link}");
            image.link(&path, &chain).expect("linked");
            chain = path;
        }
        assert!(resolved(&image, &chain).is_some());
        image.link("/one-more", &chain).expect("linked");
        assert_eq!(resolved(&image, "/one-more"), None);
    }

    /// Verifies: the roots are every `.crt` file of the two directories, a
    /// link that ends at one read as it, and a link to a directory there
    /// refused. Technique: equivalence classes -- a root of each directory,
    /// one deeper down, a file of another ending, a link to a root, a link
    /// that ends nowhere, a directory of that ending and a link to a
    /// directory. Oracle: the program's `find -L <directory> -type f -name
    /// '*.crt'` and `test -f`, which follow a link.
    #[test]
    fn the_roots_are_every_crt_file_under_the_two_directories_a_link_read_as_its_file() {
        let mut image = image_of(
            &[
                ("/usr/share/ca-certificates/mozilla/A.crt", "a"),
                ("/usr/share/ca-certificates/README", "not a root"),
                ("/usr/local/share/ca-certificates/atomos-instance.crt", "b"),
                ("/usr/local/share/ca-certificates/deeper/c.crt", "c"),
                ("/usr/share/doc/ca-certificates/d.crt", "elsewhere"),
            ],
            &[
                ("/usr/share/ca-certificates/mozilla/E.crt", "A.crt"),
                ("/usr/local/share/ca-certificates/gone.crt", "nowhere.crt"),
            ],
        );
        image
            .directory("/usr/local/share/ca-certificates/f.crt", 0o755, Owner::ROOT)
            .expect("made");
        assert_eq!(
            roots(&image).expect("the roots"),
            BTreeMap::from(
                [
                    ("/usr/local/share/ca-certificates/atomos-instance.crt", "b"),
                    ("/usr/local/share/ca-certificates/deeper/c.crt", "c"),
                    ("/usr/share/ca-certificates/mozilla/A.crt", "a"),
                    ("/usr/share/ca-certificates/mozilla/E.crt", "a"),
                ]
                .map(|(path, contents)| (path.to_owned(), contents.as_bytes().to_vec()))
            )
        );
        image
            .link("/usr/local/share/ca-certificates/more", "/srv/roots")
            .expect("linked");
        image
            .directory("/srv/roots", 0o755, Owner::ROOT)
            .expect("made");
        let why = refused(roots(&image).map(drop));
        assert!(
            why.starts_with(
                "/usr/local/share/ca-certificates/more is a link to the directory /srv/roots"
            ),
            "{why}"
        );
    }

    /// Verifies: the package's list is held to the roots: the same, in
    /// order, passes; another root, one more, one fewer or one left out by
    /// `!` is refused where they first part. Technique: equivalence
    /// classes. Oracle: the program's `sed -e '/^$/d' -e '/^#/d' -e '/^!/d'`
    /// over the list, which it reads the distribution's roots by.
    #[test]
    fn the_package_s_list_is_every_distributed_root_in_order_or_is_refused() {
        let roots: BTreeMap<String, Vec<u8>> = [
            "/usr/share/ca-certificates/mozilla/A.crt",
            "/usr/share/ca-certificates/mozilla/B.crt",
            "/usr/local/share/ca-certificates/atomos-instance.crt",
        ]
        .into_iter()
        .map(|path| (path.to_owned(), Vec::new()))
        .collect();
        let with_list = |list: &str| image_of(&[(LIST, list)], &[]);
        listed(
            &with_list("# the package's words\n\nmozilla/A.crt\nmozilla/B.crt\n"),
            &roots,
        )
        .expect("the list is the roots");
        for (list, said) in [
            (
                "mozilla/B.crt\nmozilla/A.crt\n",
                "lists mozilla/B.crt where the package ships mozilla/A.crt",
            ),
            (
                "mozilla/A.crt\n!mozilla/B.crt\n",
                "lists nothing more where the package ships mozilla/B.crt",
            ),
            (
                "mozilla/A.crt\nmozilla/B.crt\nmozilla/C.crt\n",
                "lists mozilla/C.crt where the package ships nothing more",
            ),
        ] {
            let why = refused(listed(&with_list(list), &roots));
            assert!(why.starts_with(&format!("{LIST} {said}:")), "{why}");
        }
        // No list and no root of the distribution's: nothing to hold.
        let own: BTreeMap<String, Vec<u8>> = roots
            .into_iter()
            .filter(|(path, _)| path.starts_with(bundle::LOCAL))
            .collect();
        listed(&Rootfs::new(), &own).expect("nothing listed, nothing shipped");
    }

    /// Verifies: a hook of the program's is refused, by its path; an empty
    /// directory of hooks is none. Technique: equivalence classes.
    #[test]
    fn a_hook_of_the_package_s_program_is_refused_and_an_empty_directory_is_none() {
        let mut image = Rootfs::new();
        image.directory(HOOKS, 0o755, Owner::ROOT).expect("made");
        unhooked(&image).expect("no hook");
        let hook = format!("{HOOKS}/jks-keystore");
        image.write(&hook, b"#!/bin/sh\n", 0o755).expect("written");
        let why = refused(unhooked(&image));
        assert!(
            why.starts_with(&format!(
                "{hook} is a hook of Debian's update-ca-certificates"
            )),
            "{why}"
        );
    }

    /// Verifies: a file of the directory that `openssl rehash` would link
    /// by its hash -- one certificate or one revocation list, by a name of
    /// its endings in any case, or a link to one -- is refused by its path;
    /// the bundle, a root's own link, a file of two certificates, one that
    /// holds none, one OpenSSL cannot read, one of another ending and one a
    /// directory down are not.
    /// Technique: equivalence classes. Oracle: `openssl rehash`, which
    /// links a file of `.pem`, `.crt`, `.cer` or `.crl` that holds exactly
    /// one certificate or list, and only in the directory itself.
    #[test]
    fn a_certificate_of_its_own_in_the_directory_is_refused_and_what_rehash_skips_is_not() {
        let root = include_str!("../../tests/fixtures/trust/office-root.pem");
        let other = include_str!("../../tests/fixtures/trust/isrg-root-x1.pem");
        let crl = include_str!("../../tests/fixtures/trust/revoking.crl");
        let two = format!("{root}{other}");
        let skipped = image_of(
            &[
                ("/etc/ssl/certs/ca-certificates.crt", two.as_str()),
                ("/etc/ssl/certs/two.pem", two.as_str()),
                ("/etc/ssl/certs/notes.pem", "no certificate"),
                (
                    "/etc/ssl/certs/unreadable.pem",
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                ),
                ("/etc/ssl/certs/snakeoil.key", root),
                ("/etc/ssl/certs/java/kept.pem", root),
                ("/usr/local/share/ca-certificates/atomos-instance.crt", root),
            ],
            &[
                (
                    "/etc/ssl/certs/atomos-instance.pem",
                    "/usr/local/share/ca-certificates/atomos-instance.crt",
                ),
                ("/etc/ssl/certs/gone.pem", "/nowhere.pem"),
                ("/etc/ssl/certs/directory.pem", "/usr"),
            ],
        );
        unhashed(&skipped).expect("nothing rehash would link");
        for (files, links, path, what) in [
            (
                vec![("/etc/ssl/certs/ssl-cert-snakeoil.pem", root)],
                vec![],
                "/etc/ssl/certs/ssl-cert-snakeoil.pem",
                "certificate",
            ),
            (
                vec![("/etc/ssl/certs/OTHER.CER", other)],
                vec![],
                "/etc/ssl/certs/OTHER.CER",
                "certificate",
            ),
            (
                vec![("/etc/ssl/certs/revoked.crl", crl)],
                vec![],
                "/etc/ssl/certs/revoked.crl",
                "revocation list",
            ),
            (
                vec![("/srv/project.pem", root)],
                vec![("/etc/ssl/certs/project.crt", "/srv/project.pem")],
                "/etc/ssl/certs/project.crt",
                "certificate",
            ),
        ] {
            let why = refused(unhashed(&image_of(&files, &links)));
            assert!(
                why.starts_with(&format!(
                    "{path} holds a {what} of its own in /etc/ssl/certs"
                )),
                "{why}"
            );
        }
    }

    /// Verifies: what stands where the bundle or a link goes is not written
    /// over, and the step says which it could not write. Technique: error
    /// guessing -- a directory at the bundle's path, a file at a link's.
    /// Oracle: the tree's own refusal of both.
    #[test]
    fn a_bundle_or_link_that_cannot_be_written_is_refused_by_its_path() {
        let written = Bundle {
            contents: b"the roots".to_vec(),
            links: BTreeMap::from([(
                "/etc/ssl/certs/Kept.pem".to_owned(),
                "/usr/share/ca-certificates/mozilla/Kept.crt".to_owned(),
            )]),
        };
        let said = |result: Result<(), Error>| match result {
            Err(error) => atomos_error::said(&error),
            Ok(()) => panic!("written over what stands there"),
        };
        let mut image = Rootfs::new();
        image
            .directory("/etc/ssl/certs/ca-certificates.crt", 0o755, Owner::ROOT)
            .expect("made");
        let why = said(laid(&mut image, &written));
        assert!(
            why.contains("writing /etc/ssl/certs/ca-certificates.crt"),
            "{why}"
        );
        let mut image = image_of(&[("/etc/ssl/certs/Kept.pem", "a file")], &[]);
        let why = said(laid(&mut image, &written));
        assert!(why.contains("linking /etc/ssl/certs/Kept.pem"), "{why}");
    }

    /// What stands where atomos's own directory goes is not written over,
    /// and the step says it could not make it. Technique: error guessing --
    /// a file at the directory's path. Oracle: the tree's own refusal.
    #[test]
    fn a_file_where_atomos_s_own_directory_goes_is_refused_by_its_path() {
        let mut image = image_of(&[(ATOMOS_DIRECTORY, "a file")], &[]);
        let Err(error) = own(&mut image, BTreeMap::new(), &[]) else {
            panic!("written over a file");
        };
        let why = atomos_error::said(&error);
        assert!(why.contains(&format!("making {ATOMOS_DIRECTORY}")), "{why}");
    }

    /// A file the module writes beside the bundle -- atomos's own
    /// store, the browser's policy -- that the tree cannot take is refused,
    /// naming its path. Technique: error guessing -- a directory where the
    /// file goes. Oracle: the tree's own refusal.
    #[test]
    fn a_file_beside_the_bundle_that_cannot_be_written_is_refused_by_its_path() {
        let mut image = Rootfs::new();
        image
            .directory("/etc/atomos/roots.pem", 0o755, Owner::ROOT)
            .expect("made");
        let Err(error) = write_file(&mut image, "/etc/atomos/roots.pem", b"the roots") else {
            panic!("written over a directory");
        };
        let why = atomos_error::said(&error);
        assert!(why.contains("writing /etc/atomos/roots.pem"), "{why}");
    }

    /// An authority's pair as the build bound it is two
    /// certificates, the anchor then the cross-certificate, and anything
    /// else is refused, naming the authority and how many it holds.
    /// Technique: boundary values -- one certificate, two. Oracle: the
    /// certificates as written.
    #[test]
    fn an_authority_s_pair_is_its_two_certificates_or_is_refused() {
        let pair = include_str!("../../tests/fixtures/trust/organisation-pair.pem");
        let [anchor, cross] = laid_pair("Example Office Root", pair).expect("its two");
        assert_eq!(format!("{anchor}{cross}"), pair);
        let Err(error) = laid_pair("Example Office Root", &anchor) else {
            panic!("one certificate taken for a pair");
        };
        let why = atomos_error::said(&error);
        assert!(
            why.contains("the anchor of the authority Example Office Root is 1 certificate(s)"),
            "{why}"
        );
    }

    /// What the module leaves in the directory is the bundle and
    /// the roots' links, and what is not the program's stays. Technique:
    /// state-based -- a directory as an earlier run of the package's
    /// program left it, for a root since gone. Oracle: a fresh run of the
    /// program, which takes away every link into the roots' directories,
    /// however deep, and `openssl rehash`'s links by a hash in the
    /// directory itself, and then every link left ending nowhere.
    #[test]
    fn the_directory_holds_the_bundle_and_the_roots_links_and_what_is_not_the_program_s() {
        let mut image = image_of(
            &[
                ("/etc/ssl/certs/ca-certificates.crt", "old"),
                ("/etc/ssl/elsewhere.pem", "a key's certificate"),
                ("/usr/share/ca-certificates/mozilla/Kept.crt", "kept"),
            ],
            &[],
        );
        for (link, target) in [
            ("Gone.pem", "/usr/share/ca-certificates/mozilla/Gone.crt"),
            ("Local.pem", "/usr/local/share/ca-certificates/Local.crt"),
            ("0123abcd.0", "Gone.pem"),
            ("0123abcd.1", "Local.pem"),
            ("ssl-cert.pem", "/etc/ssl/elsewhere.pem"),
            ("java/0123abcd.0", "Gone.pem"),
            (
                "java/Deeper.pem",
                "/usr/share/ca-certificates/mozilla/Kept.crt",
            ),
            ("java/kept.pem", "../ssl-cert.pem"),
            ("nowhere.pem", "/etc/ssl/none.pem"),
        ] {
            image
                .link(&format!("{}/{link}", bundle::DIRECTORY), target)
                .expect("linked");
        }
        let written = Bundle {
            contents: b"the roots".to_vec(),
            links: BTreeMap::from([
                (
                    "/etc/ssl/certs/Kept.pem".to_owned(),
                    "/usr/share/ca-certificates/mozilla/Kept.crt".to_owned(),
                ),
                (
                    "/etc/ssl/certs/89abcdef.0".to_owned(),
                    "Kept.pem".to_owned(),
                ),
            ]),
        };
        laid(&mut image, &written).expect("laid");
        assert_eq!(
            under(&image, "etc/ssl/certs/"),
            [
                "etc/ssl/certs/89abcdef.0 -> Kept.pem",
                "etc/ssl/certs/Kept.pem -> /usr/share/ca-certificates/mozilla/Kept.crt",
                "etc/ssl/certs/ca-certificates.crt = the roots",
                "etc/ssl/certs/java/kept.pem -> ../ssl-cert.pem",
                "etc/ssl/certs/ssl-cert.pem -> /etc/ssl/elsewhere.pem",
            ]
        );
        assert_eq!(
            image
                .entry("/etc/ssl/certs/ca-certificates.crt")
                .map(|entry| entry.mode),
            Some(0o644)
        );
    }
}
