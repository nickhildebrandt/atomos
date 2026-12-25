// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host authority on the command line
//! ([decision 0268](../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)):
//!
//! - **every build and validation** of a machine SSH answers on binds the
//!   project's authority's public half -- and the one a rotation replaced,
//!   while its transition lasts -- which the image trusts for the project's
//!   names, with the revocation list. No machine is certified: a machine's
//!   host key is admitted by no person comparing its fingerprint with its
//!   console's (the owner's decision of 2026-12-22 20:38, D-20261222-2038:
//!   no interim), and the one mechanism that admits a device, the same the
//!   first time and ever after, its design decided (D-20261224-1337), is
//!   not built yet -- until it is, a client
//!   that trusts the authority alone refuses every machine, and only an
//!   administrator at its console reaches it;
//! - **`atomos ssh revoke`** adds a host key to what the project revoked,
//!   which every machine built after and every client `atomos ssh trust`
//!   wrote refuses;
//! - **`atomos ssh trust`** has an administrator's OpenSSH client take the
//!   project's machines by their certificates alone: `@cert-authority` and
//!   `@revoked` lines in its `known_hosts`, and a file of its own, included
//!   at the top of its `config`, that refuses an uncertified key of the
//!   project's names rather than asking about it;
//! - **`atomos ssh retire`** ends the transition a rotation of the
//!   authority began.
//!
//! The authority's private half stays in the vault an administrator's key
//! opens; a machine never sees it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::edit::{Path as At, Replacement, Value};
use atomos_config::project::SshHosts;
use atomos_output::{Output, Summary};
use atomos_vault::administrator::PublicKey;

use crate::derived::{SSH_HOST_AUTHORITY_FILE, SSH_HOST_AUTHORITY_PREVIOUS_FILE};

/// What marks the lines `atomos ssh trust` writes of a project, before the
/// project's name: each `known_hosts` line's comment, and the comment over
/// the `Include` of its file in the client's `config`.
const MARK: &str = "atomos:";

/// The public half of an authority in `file`, from the first of `keys` that
/// holds it; none where none does.
///
/// # Errors
///
/// A file there that cannot be read, or that is no Ed25519 key.
fn public_in(keys: &[&Path], file: &str) -> Result<Option<PublicKey>, Error> {
    for keys in keys {
        let path = keys.join(file);
        match std::fs::read_to_string(&path) {
            Ok(line) => {
                return atomos_vault::ssh::host_key(&line)
                    .map(Some)
                    .with_context(|| {
                        format!(
                            "{} is not an SSH host authority's public half as the build writes \
                             it: `atomos vault rotate {}` makes the authority anew and writes it",
                            path.display(),
                            atomos_vault::ssh::ENTRY
                        )
                    });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        }
    }
    Ok(None)
}

/// A machine's `hosts` told the project's authority's public half, from the
/// first of `keys` that holds it -- and the one a rotation replaced, while
/// its transition lasts: what validating and building bind. A project with
/// no name to trust the authority for -- classes alone, and no domain --
/// trusts none.
///
/// # Errors
///
/// As [`public_in`].
pub(crate) fn bound(hosts: &mut SshHosts, keys: &[&Path]) -> Result<(), Error> {
    let named = !hosts.patterns.is_empty();
    let authority = public_in(keys, SSH_HOST_AUTHORITY_FILE)?.filter(|_| named);
    let previous = match &authority {
        Some(authority) => public_in(keys, SSH_HOST_AUTHORITY_PREVIOUS_FILE)?
            .filter(|previous| previous != authority),
        None => None,
    };
    hosts.authority = authority;
    hosts.previous_authority = previous;
    Ok(())
}

/// A host key given on the command line: the line itself, or a file
/// holding it -- the machine's `ssh_host_ed25519_key.pub`.
///
/// # Errors
///
/// A file that cannot be read, or what is given no Ed25519 host key.
fn given_key(key: &str) -> Result<PublicKey, Error> {
    let path = Path::new(key);
    let line = if !key.starts_with("ssh-") && path.is_file() {
        std::fs::read_to_string(path).with_context(|| format!("reading {key}"))?
    } else {
        key.to_owned()
    };
    Ok(atomos_vault::ssh::host_key(&line)?)
}

/// `source` changed to `changed`, written over the project's file at
/// `project` once it reads as a project.
///
/// # Errors
///
/// A changed file that does not read, or that cannot be written.
fn written(project: &Path, source: &str, changed: &str) -> Result<(), Error> {
    let display = project.display().to_string();
    let (_, rendered) = crate::reading::resolved(project, &display, changed)?;
    atomos_config::project::read(&display, &rendered)?;
    atomos_config::edit::replaced(&[Replacement {
        path: project.to_owned(),
        before: Some(source.to_owned()),
        after: Some(changed.to_owned()),
        mode: 0o644,
    }])
    .with_context(|| format!("writing {display}"))
}

/// `atomos ssh revoke`: the host key `key` -- the line itself, or a file
/// holding it -- added to what the project whose file is `project` revoked,
/// `revoked_host_keys`: every machine built after, and every client `atomos
/// ssh trust` writes for, refuses it, certificate and all.
///
/// # Errors
///
/// A key that is none, or a file that cannot be written.
pub(crate) fn revoke(project: &Path, key: &str, output: &Output) -> Result<(), Error> {
    let key = given_key(key)?;
    let read = crate::admin::read(project)?;
    let mut summary = Summary::new("SSH host key revoked");
    summary.row(["Fingerprint", &key.fingerprint()]);
    if read.revoked_ssh_host_keys().contains(&key) {
        summary.row(["Project", "revokes it already: nothing written"]);
        output.summary(&summary);
        return Ok(());
    }
    let source = crate::reading::hand_written(project)?;
    let mut document = crate::admin::document(&source)?;
    let entry = ("revoked_host_keys", Value::text(&key.to_string()));
    crate::admin::appended(&mut document, &At::root(), entry, &[])?;
    written(project, &source, document.text())?;
    summary.section("Next");
    summary.row([
        "atomos build",
        "every machine: each image carries the revocation list, which its SSH client holds \
         every host key to",
    ]);
    summary.row([
        "atomos ssh trust",
        "on every administrator's computer: its known_hosts refuses the key",
    ]);
    output.summary(&summary);
    Ok(())
}

/// The lines `atomos ssh trust` writes into a `known_hosts` for the
/// project `name`: each of `authorities` trusted for `patterns` -- the
/// project's, and the one a rotation replaced while its transition lasts
/// -- and one line for each of `revoked`.
fn trusted_lines(
    name: &str,
    authorities: &[&PublicKey],
    patterns: &[String],
    revoked: &[PublicKey],
) -> String {
    let mut out = String::new();
    for authority in authorities {
        let _ = writeln!(
            out,
            "@cert-authority {} {authority} {MARK}{name}",
            patterns.join(",")
        );
    }
    for key in revoked {
        let _ = writeln!(out, "@revoked * {key} {MARK}{name}");
    }
    out
}

/// `known_hosts` as it says `before`, with the lines of the project `name`
/// it had taken out and `lines` written at its end.
fn rewritten(before: &str, name: &str, lines: &str) -> String {
    let mark = format!("{MARK}{name}");
    let mut out = String::with_capacity(before.len() + lines.len());
    for line in before
        .lines()
        .filter(|line| line.split_ascii_whitespace().last() != Some(mark.as_str()))
    {
        let _ = writeln!(out, "{line}");
    }
    out.push_str(lines);
    out
}

/// Where another project `before` trusts an SSH host authority for
/// patterns that take a name `patterns`, the project `name`'s, take too --
/// by OpenSSH's own rules (`atomos_vault::ssh::pattern::overlap`), so that
/// `*.example` meets `*.office.example`, and `g?` meets `gw` -- the first
/// such: the other project, its patterns, and the name both take. Either
/// authority would vouch for the other's machine of that name (decision
/// 0268).
fn overlapping(before: &str, name: &str, patterns: &[String]) -> Option<(String, String, String)> {
    let own = format!("{MARK}{name}");
    let ours = patterns.join(",");
    before.lines().find_map(|line| {
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        let [marker, hosts, _, _, comment] = words.as_slice() else {
            return None;
        };
        let other = comment.strip_prefix(MARK)?;
        if *marker != "@cert-authority" || *comment == own {
            return None;
        }
        atomos_vault::ssh::pattern::overlap(&ours, hosts)
            .map(|taken| (other.to_owned(), (*hosts).to_owned(), taken))
    })
}

/// Refused where another project the `known_hosts` at `known` -- whose
/// text is `before` -- trusts an authority for takes a name the project
/// `name`'s `patterns` take ([`overlapping`]).
///
/// # Errors
///
/// That project, its patterns and the name, named.
fn alone(known: &Path, before: &str, name: &str, patterns: &[String]) -> Result<(), Error> {
    if let Some((other, theirs, taken)) = overlapping(before, name, patterns) {
        anyhow::bail!(
            "{} trusts the SSH host authority of the project {other} for {theirs}, and {name}'s \
             names, {}, take a name that does too -- {taken:?}: either authority would vouch \
             for the other's machine of that name, and this computer would take it as its own. \
             Give each project a domain of its own, below neither of the other's, and `atomos \
             ssh trust` each again",
            known.display(),
            patterns.join(",")
        );
    }
    Ok(())
}

/// The file of the project `name`'s settings `atomos ssh trust` writes in
/// the SSH directory `directory`: the project's names taken by their
/// certificates alone -- an uncertified key refused, never asked about --
/// and every host key held to the keys revoked, listed in `revoked`.
fn settings(name: &str, patterns: &[String], revoked: &Path) -> String {
    format!(
        "# {MARK}{name}: written by `atomos ssh trust`, and written again by it\n\
         Host {}\n    StrictHostKeyChecking yes\n    RevokedHostKeys \"{}\"\n",
        patterns.join(" "),
        revoked.display()
    )
}

/// The client's `config` as it says `before`, with the project `name`'s
/// `Include` of `settings` first -- OpenSSH takes the first value it reads
/// of a setting, so that nothing after it can weaken it -- and the one
/// written before taken out.
fn included(before: &str, name: &str, settings: &Path) -> String {
    let mark = format!("# {MARK}{name}");
    let include = format!("Include \"{}\"", settings.display());
    let mut out = format!("{mark}\n{include}\n");
    for line in before
        .lines()
        .filter(|line| *line != mark && *line != include)
    {
        let _ = writeln!(out, "{line}");
    }
    out
}

/// The file at `path` as it reads now; none where it is not there.
///
/// # Errors
///
/// A file there that cannot be read.
fn read_if_there(path: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// `atomos ssh trust`: the project whose file is `project` trusted by the
/// OpenSSH client whose directory is `directory` -- `~/.ssh` where none is
/// named: the project's lines written into its `known_hosts` in place of
/// the ones written before, the keys revoked into a list of the project's,
/// and a file of the project's settings, included first in its `config`.
/// What is said of a name another project trusted there shares.
///
/// # Errors
///
/// A project whose authority no build has made yet, a directory whose path
/// a client's settings cannot name, no home to find `~/.ssh` in, or a file
/// that cannot be read or written.
pub(crate) fn trust(
    project: &Path,
    directory: Option<&Path>,
    output: &Output,
) -> Result<(), Error> {
    let read = crate::admin::read(project)?;
    let keys = crate::material::beside(project);
    let authority = public_in(&[&keys], SSH_HOST_AUTHORITY_FILE)?.with_context(|| {
        format!(
            "{} holds no {SSH_HOST_AUTHORITY_FILE}: the build of a machine SSH answers on makes \
             the project's SSH host authority, and writes its public half there",
            keys.display()
        )
    })?;
    let previous = public_in(&[&keys], SSH_HOST_AUTHORITY_PREVIOUS_FILE)?
        .filter(|previous| *previous != authority);
    let patterns = read.ssh_host_patterns();
    anyhow::ensure!(
        !patterns.is_empty(),
        "{} names no machine a certificate is for: only classes, and no domain",
        project.display()
    );
    let directory = ssh_directory(directory, std::env::var_os("HOME"))?;
    let shown = directory.display().to_string();
    anyhow::ensure!(
        !shown.contains(['"', '%', '\n']),
        "{shown} cannot be named in an OpenSSH client's settings, which read a quotation mark \
         as the path's end and a percent sign as a token: name another directory"
    );
    let name = &read.name.value;
    let revoked = read.revoked_ssh_host_keys();
    let authorities: Vec<&PublicKey> = [Some(&authority), previous.as_ref()]
        .into_iter()
        .flatten()
        .collect();
    let known = directory.join("known_hosts");
    let before = read_if_there(&known)?;
    alone(
        &known,
        before.as_deref().unwrap_or_default(),
        name,
        &patterns,
    )?;
    let lines = trusted_lines(name, &authorities, &patterns, &revoked);
    let listed = directory.join(format!("atomos-{name}.revoked"));
    let configured = directory.join(format!("atomos-{name}.conf"));
    let config = directory.join("config");
    let list = revoked.iter().fold(String::new(), |mut list, key| {
        let _ = writeln!(list, "{key}");
        list
    });
    let mut replacements = vec![Replacement {
        path: known.clone(),
        after: Some(rewritten(
            before.as_deref().unwrap_or_default(),
            name,
            &lines,
        )),
        before,
        mode: 0o600,
    }];
    replacements.push(Replacement::of(&listed, Some(list), 0o600)?);
    replacements.push(Replacement::of(
        &configured,
        Some(settings(name, &patterns, &listed)),
        0o600,
    )?);
    let before = read_if_there(&config)?;
    replacements.push(Replacement {
        path: config.clone(),
        after: Some(included(
            before.as_deref().unwrap_or_default(),
            name,
            &configured,
        )),
        before,
        mode: 0o600,
    });
    atomos_config::edit::replaced(&replacements).with_context(|| format!("writing in {shown}"))?;
    output.summary(&trusted(
        &known,
        &configured,
        &authority,
        previous.as_ref(),
        &patterns,
        revoked.len(),
    ));
    Ok(())
}

/// What `atomos ssh trust` says it wrote: the client's files, the
/// `authority` -- and the `previous` one a rotation replaced, while its
/// transition lasts -- trusted for `patterns`, and the `revoked` keys'
/// count; and what follows today, that no machine is certified yet, said
/// where a client starts refusing them (D-20261222-2038).
fn trusted(
    known: &Path,
    configured: &Path,
    authority: &PublicKey,
    previous: Option<&PublicKey>,
    patterns: &[String],
    revoked: usize,
) -> Summary {
    let mut summary = Summary::new("SSH host authority trusted");
    summary.row(["known_hosts", &known.display().to_string()]);
    summary.row(["Settings", &configured.display().to_string()]);
    summary.row(["Authority", &authority.fingerprint()]);
    if let Some(previous) = previous {
        summary.row([
            "And until retired",
            &format!(
                "{}, the one the last rotation replaced",
                previous.fingerprint()
            ),
        ]);
    }
    summary.row(["Names", &patterns.join(", ")]);
    summary.row([
        "Uncertified",
        "refused, never asked about: a machine of these names is taken by its certificate alone",
    ]);
    summary.row([
        "Certified",
        "none yet: no machine is certified until the device admission is built, so this \
         computer refuses every machine of these names; only an administrator at a machine's \
         console reaches it",
    ]);
    summary.row(["Revoked", &revoked.to_string()]);
    summary
}

/// The SSH directory `named`, or else `~/.ssh` of the home `home` says:
/// absolute, as the client's `Include` names it, and made where it is not
/// there yet.
///
/// # Errors
///
/// An empty name; no home, or one that is not absolute, where none is
/// named; a directory that cannot be made.
fn ssh_directory(named: Option<&Path>, home: Option<std::ffi::OsString>) -> Result<PathBuf, Error> {
    let directory = match named {
        Some(named) => std::path::absolute(named).context("an SSH directory named by nothing")?,
        None => home
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .context("HOME says no directory, and ~/.ssh is found from it")?
            .join(".ssh"),
    };
    crate::material::make(&directory)?;
    Ok(directory)
}

/// What a rotation of the SSH host authority of the project whose file is
/// `project` keeps of the one it replaces, before it writes the new one's
/// public half: its public half, trusted beside the new one through the
/// rotation's transition -- or, `at_once`, where its key left with
/// somebody, nothing.
///
/// # Errors
///
/// A file that cannot be read, written or taken out.
pub(crate) fn replacing(project: &Path, at_once: bool) -> Result<(), Error> {
    let keys = crate::material::beside(project);
    let previous = keys.join(SSH_HOST_AUTHORITY_PREVIOUS_FILE);
    let current = read_if_there(&keys.join(SSH_HOST_AUTHORITY_FILE))?.filter(|_| !at_once);
    atomos_config::edit::replaced(&[Replacement::of(&previous, current, 0o644)?])?;
    Ok(())
}

/// `atomos ssh retire`: the transition a rotation of the SSH host authority
/// of the project whose file is `project` began, ended -- the authority it
/// replaced trusted no longer by the next build of each machine, nor by a
/// client `atomos ssh trust` writes for. No machine carries a certificate
/// of either: none is issued until the device admission is built
/// (D-20261222-2038).
///
/// # Errors
///
/// No transition, or a file that cannot be read or taken out.
pub(crate) fn retire(project: &Path, output: &Output) -> Result<(), Error> {
    // The project read as every verb reads it: a file that is none is
    // refused before anything beside it is touched.
    crate::admin::read(project)?;
    let keys = crate::material::beside(project);
    let previous = public_in(&[&keys], SSH_HOST_AUTHORITY_PREVIOUS_FILE)?.with_context(|| {
        format!(
            "{} holds no {SSH_HOST_AUTHORITY_PREVIOUS_FILE}: no rotation of the project's SSH \
             host authority is in its transition",
            keys.display()
        )
    })?;
    let file = keys.join(SSH_HOST_AUTHORITY_PREVIOUS_FILE);
    atomos_config::edit::replaced(&[Replacement::of(&file, None, 0o644)?])?;
    let mut summary = Summary::new("SSH host authority retired");
    summary.row(["Authority", &previous.fingerprint()]);
    summary.section("Next");
    summary.row([
        "atomos build",
        "every machine: each image trusts the project's authority alone",
    ]);
    summary.row([
        "atomos ssh trust",
        "on every administrator's computer: its client trusts the project's authority alone",
    ]);
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_config::project::SshHosts;
    use atomos_vault::administrator::PublicKey;

    use super::{
        SSH_HOST_AUTHORITY_FILE, SSH_HOST_AUTHORITY_PREVIOUS_FILE, bound, included, overlapping,
        rewritten, settings, ssh_directory, trusted_lines,
    };

    /// Two keys, each a real Ed25519 public key.
    const ONE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";

    fn key(line: &str) -> PublicKey {
        atomos_vault::ssh::host_key(line).expect("a key")
    }

    /// Verifies: REQ-LOGIN-113. Technique: partition -- no
    /// authority yet, the authority alone, the authority and the one a
    /// rotation replaced, no name to trust either for, a replaced one that
    /// is the authority itself. Oracle: specification -- decision 0268,
    /// "Rotation has a transition".
    #[test]
    fn a_machine_is_bound_the_authority_and_through_a_transition_the_one_it_replaced() {
        let keys = tempfile::tempdir().expect("the project's keys");
        let at = keys.path();
        let bind = |patterns: &[&str]| {
            let mut hosts = SshHosts {
                patterns: patterns.iter().map(|&pattern| pattern.to_owned()).collect(),
                principals: Vec::new(),
                revoked: Vec::new(),
                revoked_at: None,
                authority: None,
                previous_authority: None,
            };
            bound(&mut hosts, &[at]).expect("bound");
            (hosts.authority, hosts.previous_authority)
        };
        let named = ["*.office.example.com"];
        assert_eq!(bind(&named), (None, None), "no authority made yet");
        let write = |file: &str, line: &str| {
            std::fs::write(at.join(file), format!("{line}\n")).expect("written");
        };
        write(SSH_HOST_AUTHORITY_FILE, ONE);
        assert_eq!(bind(&named), (Some(key(ONE)), None));
        write(SSH_HOST_AUTHORITY_PREVIOUS_FILE, OTHER);
        assert_eq!(
            bind(&named),
            (Some(key(ONE)), Some(key(OTHER))),
            "through the transition, both"
        );
        assert_eq!(bind(&[]), (None, None), "no name to trust them for");
        write(SSH_HOST_AUTHORITY_PREVIOUS_FILE, ONE);
        assert_eq!(bind(&named), (Some(key(ONE)), None), "one authority once");
    }

    #[test]
    fn the_project_s_lines_replace_the_ones_written_before_and_nothing_else() {
        let (authority, previous) = (key(ONE), key(OTHER));
        let lines = trusted_lines(
            "office",
            &[&authority, &previous],
            &["*.office.example.com".to_owned()],
            std::slice::from_ref(&previous),
        );
        assert_eq!(
            lines,
            format!(
                "@cert-authority *.office.example.com {authority} atomos:office\n@cert-authority \
                 *.office.example.com {previous} atomos:office\n@revoked * {previous} \
                 atomos:office\n"
            )
        );
        let before = format!(
            "github.com ssh-ed25519 AAAA\n@cert-authority old {authority} atomos:office\n\
             @cert-authority * {authority} atomos:studio\n"
        );
        let after = rewritten(&before, "office", &lines);
        assert_eq!(
            after,
            format!(
                "github.com ssh-ed25519 AAAA\n@cert-authority * {authority} \
                 atomos:studio\n{lines}"
            ),
            "another project's line and a person's own kept"
        );
        assert_eq!(
            rewritten(&after, "office", &lines),
            after,
            "written twice, once"
        );
    }

    #[test]
    fn another_project_s_authority_trusted_for_a_name_of_the_project_s_is_found() {
        let authority = key(ONE);
        let before = format!(
            "gw ssh-ed25519 AAAA\n\
             @cert-authority gw {authority} atomos:office\n\
             @cert-authority gw {authority} somebody\n\
             @revoked gw {authority} atomos:studio\n\
             @cert-authority nas,files {authority} atomos:studio\n\
             @cert-authority *.example.com {authority} atomos:lab\n\
             @cert-authority g? {authority} atomos:studio\n"
        );
        // Its own line, a person's, and a revocation are none; a disjoint
        // list is none; a wildcard that covers the name is one.
        assert_eq!(
            overlapping(&before, "office", &["gw".to_owned(), "edge".to_owned()]),
            Some(("studio".to_owned(), "g?".to_owned(), "gw".to_owned()))
        );
        // A domain below another project's: the other takes its names.
        assert_eq!(
            overlapping(&before, "office", &["*.office.example.com".to_owned()]),
            Some((
                "lab".to_owned(),
                "*.example.com".to_owned(),
                ".office.example.com".to_owned()
            ))
        );
        assert_eq!(
            overlapping(&before, "office", &["*.office.example.org".to_owned()]),
            None
        );
    }

    #[test]
    fn the_client_s_settings_refuse_the_project_s_uncertified_keys_and_are_included_first() {
        let revoked = Path::new("/home/ada/.ssh/atomos-office.revoked");
        assert_eq!(
            settings("office", &["gw".to_owned(), "files".to_owned()], revoked),
            "# atomos:office: written by `atomos ssh trust`, and written again by it\nHost gw \
             files\n    StrictHostKeyChecking yes\n    RevokedHostKeys \
             \"/home/ada/.ssh/atomos-office.revoked\"\n"
        );
        let file = Path::new("/home/ada/.ssh/atomos-office.conf");
        let before = "Host *\n    StrictHostKeyChecking no\n";
        let after = included(before, "office", file);
        assert_eq!(
            after,
            "# atomos:office\nInclude \"/home/ada/.ssh/atomos-office.conf\"\nHost *\n    \
             StrictHostKeyChecking no\n",
            "first: OpenSSH takes the first value it reads"
        );
        assert_eq!(
            included(&after, "office", file),
            after,
            "written twice, once"
        );
        let both = included(
            &after,
            "studio",
            Path::new("/home/ada/.ssh/atomos-studio.conf"),
        );
        assert!(
            both.starts_with(
                "# atomos:studio\nInclude \"/home/ada/.ssh/atomos-studio.conf\"\n# atomos:office\n"
            ),
            "{both}"
        );
    }

    #[test]
    fn the_ssh_directory_is_the_one_named_or_the_home_s_made_and_absolute() {
        let home = tempfile::tempdir().expect("a home");
        let directory = ssh_directory(None, Some(home.path().into())).expect("found");
        assert_eq!(directory, home.path().join(".ssh"));
        assert!(directory.is_dir());
        let named = home.path().join("elsewhere/ssh");
        assert_eq!(ssh_directory(Some(&named), None).expect("named"), named);
        assert!(named.is_dir());
        let said = format!(
            "{:#}",
            ssh_directory(Some(Path::new("")), None).expect_err("nothing")
        );
        assert!(
            said.starts_with("an SSH directory named by nothing"),
            "{said}"
        );
        for nowhere in [None, Some("relative".into())] {
            let said = format!("{:#}", ssh_directory(None, nowhere).expect_err("refused"));
            assert!(said.starts_with("HOME says no directory"), "{said}");
        }
    }
}
