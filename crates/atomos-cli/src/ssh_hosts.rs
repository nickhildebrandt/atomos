// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host certificates on the command line
//! ([decision 0268](../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)):
//!
//! - **`atomos ssh admit`** records a machine's host key in the project file,
//!   vouched for by its fingerprint as the machine's console says it -- the
//!   one moment a person checks a key, once for the machine's life rather
//!   than once for every client;
//! - **every build** of a machine SSH answers on has the project's authority
//!   certify that key for the machine's names, where no certificate is kept
//!   that holds -- for the key recorded, the names, the authority, and more
//!   than [`RENEWED_DAYS`] days left -- and the image carries it, with the
//!   authority's public half and the revocation list; a build no owner's key
//!   opens the vault for -- an automatic update -- ships the certificate
//!   kept, and says how long it holds;
//! - **`atomos ssh revoke`** moves a machine's key from what is recorded to
//!   what is revoked, which every machine built after and every client
//!   `atomos ssh trust` wrote refuses;
//! - **`atomos ssh trust`** has an administrator's OpenSSH client take the
//!   project's machines by their certificates alone: `@cert-authority` and
//!   `@revoked` lines in its `known_hosts`, and a file of its own, included
//!   at the top of its `config`, that refuses an uncertified key of the
//!   project's names rather than asking about it;
//! - **`atomos key retire ssh-host-authority`** ends the transition a
//!   rotation of the authority, `atomos key rotate ssh-host-authority`,
//!   began, once every machine carries a certificate of the new one.
//!
//! The authority's private half is opened only to issue, from the vault an
//! administrator's key opens, on the computer that builds; a machine never
//! sees it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_config::expectations::SSH_CLIENT_POLICY;
use atomos_config::schema::Config;
use atomos_config::warnings::Warning;
use atomos_error::{Context as _, Error};
use atomos_output::{Output, Route, Summary, Verbatim};
use atomos_vault::administrator::PublicKey;
use atomos_vault::ssh::{HostAuthority, HostCertificate, Issuing, RENEWED_DAYS};
use atomos_yaml_edit::{Operation, Path as At, Placement, Replacement, Value};

use crate::derived::{SSH_HOST_AUTHORITY_FILE, SSH_HOST_AUTHORITY_PREVIOUS_FILE};
use crate::reading::Place;

/// Where a machine's host certificate is kept, in the machine's own keys
/// directory: the last one its builds issued, used again until it is due.
pub(crate) const CERTIFICATE_FILE: &str = "ssh-host-certificate.pub";

/// What marks the lines `atomos ssh trust` writes of a project, before the
/// project's name: each `known_hosts` line's comment, and the comment over
/// the `Include` of its file in the client's `config`.
const MARK: &str = "atomos:";

/// Seconds in a day.
const DAY: u64 = 24 * 60 * 60;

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
                             it: `atomos key rotate ssh-host-authority` makes the authority anew \
                             and writes it",
                            path.display()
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

/// The public halves of the project's SSH host authorities, the one now
/// and the one before it in a rotation's transition, beside the project
/// whose file is `project`: none before a build made one.
///
/// # Errors
///
/// As [`public_in`].
pub(crate) fn authorities(project: &Path) -> Result<Vec<PublicKey>, Error> {
    let keys = crate::material::beside(project);
    let authority = public_in(&[&keys], SSH_HOST_AUTHORITY_FILE)?;
    let previous = public_in(&[&keys], SSH_HOST_AUTHORITY_PREVIOUS_FILE)?
        .filter(|previous| Some(previous) != authority.as_ref());
    Ok([authority, previous].into_iter().flatten().collect())
}

/// Seconds since 1970, now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether `certificate` holds for `config` at `now`: it certifies the key
/// the project recorded, for the machine's names exactly, by an authority
/// the machine's peers trust -- the project's, or the one a rotation
/// replaced while its transition lasts -- and is valid now.
fn holds(certificate: &HostCertificate, config: &Config, now: u64) -> bool {
    let hosts = &config.ssh_hosts;
    let (after, before) = certificate.validity();
    let trusted = [hosts.authority.as_ref(), hosts.previous_authority.as_ref()];
    hosts.recorded.as_ref() == Some(certificate.key())
        && certificate.principals() == hosts.principals.as_slice()
        && trusted.contains(&Some(certificate.authority()))
        && after <= now
        && now < before
}

/// Whether a certificate that holds is to be issued again at `now`: one of
/// the authority a rotation replaced, or one with [`RENEWED_DAYS`] days
/// left or fewer.
fn due(certificate: &HostCertificate, config: &Config, now: u64) -> bool {
    let (_, before) = certificate.validity();
    config.ssh_hosts.authority.as_ref() != Some(certificate.authority())
        || before.saturating_sub(now) <= RENEWED_DAYS * DAY
}

/// The certificate kept in `machine_keys` where it holds for `config` at
/// `now` ([`holds`]); none where there is none, or it does not hold.
///
/// # Errors
///
/// A file there that cannot be read.
fn kept(config: &Config, machine_keys: &Path, now: u64) -> Result<Option<HostCertificate>, Error> {
    if config.ssh_hosts.authority.is_none() {
        return Ok(None);
    }
    let file = machine_keys.join(CERTIFICATE_FILE);
    let line = match std::fs::read_to_string(&file) {
        Ok(line) => line,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    // A file that is no certificate is one the next build replaces.
    Ok(HostCertificate::read(&line)
        .ok()
        .filter(|certificate| holds(certificate, config, now)))
}

/// What is said of `config`'s certificate `kept` at `now`, where it ends
/// within [`RENEWED_DAYS`] days: the risk analysis's finding of a machine
/// that lags (Q-485).
fn ending(config: &Config, kept: Option<&HostCertificate>, now: u64) -> Vec<Warning> {
    kept.map_or_else(Vec::new, |certificate| {
        atomos_config::risk::lagging_host_certificates(
            &[(config.name.value.to_string(), certificate.validity().1)],
            now,
        )
    })
}

/// `config` told the project's authority's public half, from the first of
/// `keys` that holds it -- and the one a rotation replaced, while its
/// transition lasts -- and its certificate kept in `machine_keys` where
/// that still holds: what validating binds, and what a build binds before
/// it issues what is due ([`issued`]). A project with no name to trust the
/// authority for -- classes alone, and no domain -- trusts none: no machine
/// of it is certified. What is said of the certificate kept where it ends
/// soon ([`ending`]).
///
/// # Errors
///
/// As [`public_in`] and [`kept`].
pub(crate) fn bound(
    config: &mut Config,
    keys: &[&Path],
    machine_keys: &Path,
) -> Result<Vec<Warning>, Error> {
    let named = !config.ssh_hosts.patterns.is_empty();
    let authority = public_in(keys, SSH_HOST_AUTHORITY_FILE)?.filter(|_| named);
    let previous = match &authority {
        Some(authority) => public_in(keys, SSH_HOST_AUTHORITY_PREVIOUS_FILE)?
            .filter(|previous| previous != authority),
        None => None,
    };
    config.ssh_hosts.authority = authority;
    config.ssh_hosts.previous_authority = previous;
    let at = now();
    let kept = kept(config, machine_keys, at)?;
    config.ssh_hosts.certificate = kept.as_ref().map(ToString::to_string);
    Ok(ending(config, kept.as_ref(), at))
}

/// What the build of `config` certifies at `now`, where it issues its
/// machine a certificate -- SSH answers on it, the project recorded its key
/// and has an authority, it has names, and the certificate `kept` is none
/// or [`due`]: the key, and the names, its last the certificate's id.
fn wanted(
    config: &Config,
    kept: Option<&HostCertificate>,
    now: u64,
) -> Option<(PublicKey, Vec<String>, String)> {
    let hosts = &config.ssh_hosts;
    let wanted = config.ssh.is_some()
        && hosts.authority.is_some()
        && kept.is_none_or(|kept| due(kept, config, now));
    let key = hosts.recorded.clone().filter(|_| wanted)?;
    let id = hosts.principals.last()?.clone();
    Some((key, hosts.principals.clone(), id))
}

/// The authority the project's `vault` holds, held to be `trusted`: the
/// public half beside the project's keys, which every image's
/// `ssh_known_hosts` carries.
///
/// # Errors
///
/// A vault without the authority, an entry that is none, or an authority
/// other than the one trusted -- a public half that is not the vault's.
fn authority_of(
    vault: &atomos_vault::project::Vault,
    trusted: Option<&PublicKey>,
) -> Result<HostAuthority, Error> {
    let entry = vault.get(atomos_vault::ssh::ENTRY).with_context(|| {
        format!(
            "the project's vault holds no {}, which its build makes: build a machine SSH \
             answers on",
            atomos_vault::ssh::ENTRY
        )
    })?;
    let authority = HostAuthority::read(entry.expose_secret())?;
    let public = authority.public()?;
    if trusted != Some(&public) {
        return Err(Error::message(format!(
            "{SSH_HOST_AUTHORITY_FILE} is not the public half of the authority the vault holds, \
         {}: an image would trust one key and carry a certificate of another -- take the file \
         out, and the next build writes it from the vault",
            public.fingerprint()
        )));
    }
    Ok(authority)
}

/// What a build that cannot open the vault says of `config`'s certificate
/// `kept` at `now`: how long the one it ships holds ([`ending`]) -- or,
/// where it has none, that its image carries none.
fn unrenewed(config: &Config, kept: Option<&HostCertificate>, now: u64) -> Vec<Warning> {
    if kept.is_some() {
        return ending(config, kept, now);
    }
    vec![Warning::new(
        &atomos_config::warnings::SSH_HOST_CERTIFICATE_ENDING,
        format!(
            "{} is built without its SSH host certificate: no owner's key is here to open \
                 the vault the project's SSH host authority is in, and no certificate of its \
                 key is kept -- every client that trusts the authority refuses the machine \
                 until an owner builds it",
            config.name.value
        ),
    )]
}

/// Whether the build of `config` -- given the keys `keys`, its machine's
/// own in `machine_keys` -- opens the administrator's key to issue its
/// certificate, as [`issued`] would: worked out before a command's first
/// step, so that it says then whether the passphrase can be had
/// (REQ-VAULT-241). `config` is told the authority as the build tells it
/// ([`bound`]).
///
/// # Errors
///
/// As [`bound`], and no home to find the administrator's key in where one
/// is wanted.
pub(crate) fn opens_the_key(
    config: &mut Config,
    keys: &[&Path],
    machine_keys: &Path,
) -> Result<bool, Error> {
    bound(config, keys, machine_keys)?;
    let at = now();
    let kept = kept(config, machine_keys, at)?;
    Ok(wanted(config, kept.as_ref(), at).is_some() && crate::vault::key_file()?.is_file())
}

/// What the build of `place`, whose machine `config` describes and whose
/// own keys are `machine_keys`, issues: its certificate, where [`wanted`]
/// -- the authority opened from the project's vault by an owner's key, the
/// certificate kept in `machine_keys` and bound into `config`, as a step of
/// `route`. Where no administrator's key is here to open it -- an
/// automatic update -- the vault is not opened: the certificate kept is
/// shipped, and what is said of it is answered ([`unrenewed`]); what is
/// said of the certificate shipped otherwise, where it ends soon
/// ([`ending`]).
///
/// # Errors
///
/// No home to find the administrator's key in, a vault that does not open
/// or holds no authority, an authority that cannot sign, or a file that
/// cannot be written.
pub(crate) fn issued(
    place: &Place,
    config: &mut Config,
    machine_keys: &Path,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<Warning>, Error> {
    let at = now();
    let kept = kept(config, machine_keys, at)?;
    // An image records no host key: only a project does, for its machines.
    let (Place::Machine { project, .. }, Some((key, principals, id))) =
        (place, wanted(config, kept.as_ref(), at))
    else {
        return Ok(ending(config, kept.as_ref(), at));
    };
    if !crate::vault::key_file()?.is_file() {
        return Ok(unrenewed(config, kept.as_ref(), at));
    }
    crate::vault::asked_for_opening(asking)?;
    let line = route.step(
        format!(
            "Certify {}'s SSH host key {}",
            config.name.value,
            key.fingerprint()
        ),
        || {
            let vault = crate::vault::opened_as_read(project, asking)?;
            let authority = authority_of(&vault, config.ssh_hosts.authority.as_ref())?;
            let certificate = HostCertificate::issued(
                &authority,
                &Issuing {
                    key,
                    names: principals,
                    serial: at,
                    id,
                    at,
                },
            )?;
            let line = format!("{certificate}\n");
            crate::material::replace_file(machine_keys, CERTIFICATE_FILE, &line, 0o644)?;
            Ok::<_, atomos_error::Error>(line)
        },
    )?;
    config.ssh_hosts.certificate = Some(line.trim_end().to_owned());
    Ok(Vec::new())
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
    crate::reading::project_read(project, &display, changed)?;
    crate::writing::replaced(&[Replacement {
        path: project.to_owned(),
        before: Some(source.to_owned()),
        after: Some(changed.to_owned()),
        mode: 0o644,
    }])
    .with_context(|| format!("writing {display}"))
}

/// The entry of `machine` in `host_keys` taken out of `document`, and the
/// list with it where it was the last.
fn without_entry(document: &mut atomos_yaml_edit::Document, machine: &str) -> Result<(), Error> {
    let list = At::root().key("host_keys");
    let entry = list.clone().item("machine", machine);
    if !document.contains(&entry) {
        return Ok(());
    }
    let path = if document.contains(&list.clone().index(1)) {
        entry
    } else {
        list
    };
    document.apply(&Operation::Remove { path })?;
    Ok(())
}

/// `atomos ssh admit`: `machine`'s host key `key` recorded in the project
/// whose file is `project`, vouched for by `fingerprint`, in place of one
/// recorded before -- which it revokes: a key replaced is one a board, a
/// disk or a TPM that left took with it.
///
/// # Errors
///
/// A key that is none, a fingerprint that is not the key's, a machine the
/// project does not have, a key the project revoked, or a file that cannot
/// be written.
pub(crate) fn admit(
    project: &Path,
    machine: &str,
    (key, fingerprint): (&str, &str),
    output: &Output,
) -> Result<(), Error> {
    let key = given_key(key)?;
    if key.fingerprint() != fingerprint {
        return Err(Error::message(format!(
            "the key's fingerprint is {}, and you vouched for {fingerprint}: read it again on the \
         machine's own console, `ssh-keygen -lf \
         /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`, and give the key it is the \
         fingerprint of",
            key.fingerprint()
        )));
    }
    let read = crate::admin::read(project)?;
    if read.revoked_ssh_host_keys().contains(&key) {
        return Err(Error::message(format!(
            "{} is revoked in {}: a revoked key is never a machine's again -- the machine makes a \
         new one, and that is the one to admit",
            key.fingerprint(),
            project.display()
        )));
    }
    let before = read.recorded_ssh_host_key(machine);
    let mut summary = Summary::new("SSH host key admitted");
    summary.row(["Machine", machine]);
    summary.row(["Fingerprint", &key.fingerprint()]);
    if before.as_ref() == Some(&key) {
        summary.row(["Project", "records it already: nothing written"]);
        output.summary(&summary);
        return Ok(());
    }
    let source = crate::reading::hand_written(project)?;
    let mut document =
        atomos_yaml_edit::read(&source).context("reading the project's file to change it")?;
    without_entry(&mut document, machine)?;
    document.appended(
        &At::root(),
        (
            "host_keys",
            Value::mapping(vec![
                ("machine", Value::text(machine)),
                ("key", Value::text(&key.to_string())),
            ]),
        ),
        Placement::Last,
    )?;
    if let Some(before) = &before {
        document.appended(
            &At::root(),
            ("revoked_host_keys", Value::text(&before.to_string())),
            Placement::Last,
        )?;
    }
    written(project, &source, document.text())?;
    if let Some(before) = before {
        summary.row([
            "Revokes",
            &format!(
                "{}, the key it replaces: every machine built after, and every client `atomos \
                 ssh trust` writes for, refuses it",
                before.fingerprint()
            ),
        ]);
    }
    summary.section("Next");
    summary.line(format!(
        "Build {machine}, so that its image carries the certificate of this key:"
    ));
    summary.block(&Verbatim::new("atomos build"));
    output.summary(&summary);
    Ok(())
}

/// `atomos ssh revoke`: `machine`'s recorded host key moved, in the project
/// whose file is `project`, from `host_keys` to `revoked_host_keys`.
///
/// # Errors
///
/// A machine with no key recorded, or a file that cannot be written.
pub(crate) fn revoke(project: &Path, machine: &str, output: &Output) -> Result<(), Error> {
    let read = crate::admin::read(project)?;
    let key = read.recorded_ssh_host_key(machine).with_context(|| {
        format!(
            "{} records no host key of {machine:?} to revoke",
            project.display()
        )
    })?;
    let source = crate::reading::hand_written(project)?;
    let mut document =
        atomos_yaml_edit::read(&source).context("reading the project's file to change it")?;
    without_entry(&mut document, machine)?;
    document.appended(
        &At::root(),
        ("revoked_host_keys", Value::text(&key.to_string())),
        Placement::Last,
    )?;
    written(project, &source, document.text())?;
    let mut summary = Summary::new("SSH host key revoked");
    summary.row(["Machine", machine]);
    summary.row(["Fingerprint", &key.fingerprint()]);
    summary.section("Next");
    summary.line(
        "Build every machine, so that each image carries the revocation list its SSH client \
         holds every host key to:",
    );
    summary.block(&Verbatim::new("atomos build"));
    summary.line("Run on every administrator's computer, so that its known_hosts refuses the key:");
    summary.block(&Verbatim::new("atomos ssh trust"));
    summary.line(
        "Admit the key the machine makes next, once you read its fingerprint on its console:",
    );
    summary.block(&Verbatim::new("atomos ssh admit"));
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
        return Err(Error::message(format!(
            "{} trusts the SSH host authority of the project {other} for {theirs}, and {name}'s \
             names, {}, take a name that does too -- {taken:?}: either authority would vouch \
             for the other's machine of that name, and this computer would take it as its own. \
             Give each project a domain of its own, below neither of the other's, and `atomos \
             ssh trust` each again",
            known.display(),
            patterns.join(",")
        )));
    }
    Ok(())
}

/// The file of the project `name`'s settings `atomos ssh trust` writes in
/// the SSH directory `directory`: the project's names taken as the
/// machine's own client takes them ([`SSH_CLIENT_POLICY`]) -- by their
/// certificates alone, an uncertified key refused, never asked about, and
/// Ed25519 alone -- and every host key held to the keys revoked, listed in
/// `revoked`. A host outside the project is the client's own to take.
fn settings(name: &str, patterns: &[String], revoked: &Path) -> String {
    let mut out = format!(
        "# {MARK}{name}: written by `atomos ssh trust`, and written again by it\nHost {}\n",
        patterns.join(" ")
    );
    for (keyword, value) in SSH_CLIENT_POLICY {
        let _ = writeln!(out, "    {keyword} {value}");
    }
    let _ = writeln!(out, "    RevokedHostKeys \"{}\"", revoked.display());
    out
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
    if patterns.is_empty() {
        return Err(Error::message(format!(
            "{} names no machine a certificate is for: only classes, and no domain",
            project.display()
        )));
    }
    let directory = ssh_directory(directory, std::env::var_os("HOME"))?;
    let shown = directory.display().to_string();
    if shown.contains(['"', '%', '\n']) {
        return Err(Error::message(format!(
            "{shown} cannot be named in an OpenSSH client's settings, which read a quotation mark \
         as the path's end and a percent sign as a token: name another directory"
        )));
    }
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
    crate::writing::replaced(&replacements).with_context(|| format!("writing in {shown}"))?;
    let mut summary = Summary::new("SSH host authority trusted");
    summary.row(["known_hosts", &known.display().to_string()]);
    summary.row(["Settings", &configured.display().to_string()]);
    summary.row(["Authority", &authority.fingerprint()]);
    if let Some(previous) = &previous {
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
    summary.row(["Revoked", &revoked.len().to_string()]);
    output.summary(&summary);
    Ok(())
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
/// `project` keeps of the one it replaces, put in place in the one write of
/// the new one ([`crate::derived::renewed_with`]): its public half, trusted
/// beside the new one through the rotation's transition -- or, `at_once`,
/// where its key left with somebody, nothing.
///
/// # Errors
///
/// A file that cannot be read.
pub(crate) fn previous_kept(project: &Path, at_once: bool) -> Result<Replacement, Error> {
    let keys = crate::material::beside(project);
    let previous = keys.join(SSH_HOST_AUTHORITY_PREVIOUS_FILE);
    let current = read_if_there(&keys.join(SSH_HOST_AUTHORITY_FILE))?.filter(|_| !at_once);
    Ok(Replacement::of(&previous, current, 0o644)?)
}

/// `atomos key retire ssh-host-authority`: the transition a rotation of the
/// SSH host authority of the project whose file is `project` began, ended
/// -- the authority it replaced trusted no longer by the next build of each
/// machine, nor by a client `atomos ssh trust` writes for -- once no machine
/// whose keys are kept beside the project carries a certificate of it.
///
/// # Errors
///
/// No transition, a machine that still carries a certificate of the
/// authority replaced, or a file that cannot be read or taken out.
pub(crate) fn retire(project: &Path, output: &Output) -> Result<(), Error> {
    let read = crate::admin::read(project)?;
    let keys = crate::material::beside(project);
    let previous = public_in(&[&keys], SSH_HOST_AUTHORITY_PREVIOUS_FILE)?.with_context(|| {
        format!(
            "{} holds no {SSH_HOST_AUTHORITY_PREVIOUS_FILE}: no rotation of the project's SSH \
             host authority is in its transition",
            keys.display()
        )
    })?;
    let mut behind = Vec::new();
    for machine in read.ssh_host_machines() {
        let kept = read_if_there(&keys.join(&machine).join(CERTIFICATE_FILE))?;
        let certificate = kept.and_then(|line| HostCertificate::read(&line).ok());
        if certificate.is_some_and(|certificate| *certificate.authority() == previous) {
            behind.push(machine);
        }
    }
    if !behind.is_empty() {
        return Err(Error::message(format!(
            "{} still carry a certificate of the authority the rotation replaced, {}: build each \
         first -- once the transition ends, every machine and every client refuses it",
            behind.join(", "),
            previous.fingerprint()
        )));
    }
    let file = keys.join(SSH_HOST_AUTHORITY_PREVIOUS_FILE);
    crate::writing::replaced(&[Replacement::of(&file, None, 0o644)?])?;
    let mut summary = Summary::new("SSH host authority retired");
    summary.row(["Authority", &previous.fingerprint()]);
    summary.section("Next");
    summary.line("Build every machine, so that each image trusts the project's authority alone:");
    summary.block(&Verbatim::new("atomos build"));
    summary.line(
        "Run on every administrator's computer, so that its client trusts the project's \
         authority alone:",
    );
    summary.block(&Verbatim::new("atomos ssh trust"));
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_config::schema::Config;
    use atomos_vault::administrator::PublicKey;
    use atomos_vault::ssh::{HostAuthority, HostCertificate, Issuing};

    use super::{
        authority_of, due, ending, holds, included, overlapping, rewritten, settings,
        ssh_directory, trusted_lines, unrenewed, wanted, without_entry,
    };

    /// Two keys, each a real Ed25519 public key.
    const ONE: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";

    /// Seconds in a day.
    const DAY: u64 = 86_400;

    /// 2026-12-22, noon.
    const NOW: u64 = 1_797_940_800;

    fn key(line: &str) -> PublicKey {
        atomos_vault::ssh::host_key(line).expect("a key")
    }

    /// `gw`, which SSH answers on, of a project without a domain: its key
    /// `recorded` and `authority` bound.
    fn machine(recorded: &PublicKey, authority: &PublicKey) -> Config {
        let mut config = atomos_config::recommended::on(
            "networks:\n  - name: lan\n    internet: none\n",
            "networks:\n  - network: lan\nusers:\n  - name: ada\n    service: false\nssh:\n  \
             reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - \
             ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n",
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        config.ssh_hosts.recorded = Some(recorded.clone());
        config.ssh_hosts.authority = Some(authority.clone());
        config
    }

    /// `config`'s certificate, by `authority`, issued `days` days before
    /// [`NOW`].
    fn issued_ago(authority: &HostAuthority, config: &Config, days: u64) -> HostCertificate {
        HostCertificate::issued(
            authority,
            &Issuing {
                key: config.ssh_hosts.recorded.clone().expect("recorded"),
                names: config.ssh_hosts.principals.clone(),
                serial: 1,
                id: "gw".to_owned(),
                at: NOW - days * DAY,
            },
        )
        .expect("issued")
    }

    #[test]
    fn a_certificate_is_issued_again_two_months_before_its_end_and_said_until_it_is() {
        let authority = HostAuthority::made().expect("an authority");
        let public = authority.public().expect("its public half");
        let config = machine(&key(ONE), &public);
        assert_eq!(config.ssh_hosts.principals, ["gw"]);

        // 65 days left: it holds, and is used again; nothing said.
        let fresh = issued_ago(&authority, &config, 300);
        assert!(holds(&fresh, &config, NOW) && !due(&fresh, &config, NOW));
        assert_eq!(wanted(&config, Some(&fresh), NOW), None);
        assert_eq!(ending(&config, Some(&fresh), NOW), []);

        // 59 days left: it holds, and is due -- and where no build issues
        // it again, said, with its day.
        let old = issued_ago(&authority, &config, 306);
        assert!(holds(&old, &config, NOW) && due(&old, &config, NOW));
        let (wanted_key, names, id) = wanted(&config, Some(&old), NOW).expect("wanted");
        assert_eq!(
            (wanted_key, names, id.as_str()),
            (key(ONE), vec!["gw".to_owned()], "gw")
        );
        let said = ending(&config, Some(&old), NOW);
        assert_eq!(said.len(), 1);
        assert!(
            said[0]
                .text
                .starts_with("gw's SSH host certificate ends on 2027-02-19 -- in 59 days"),
            "{}",
            said[0].text
        );
        assert_eq!(
            unrenewed(&config, Some(&old), NOW),
            said,
            "shipped, and said how long it holds"
        );

        // Ended: it holds no longer, and is issued anew.
        let ended = issued_ago(&authority, &config, 365);
        assert!(!holds(&ended, &config, NOW));
        assert!(wanted(&config, None, NOW).is_some());

        // None at all, and no owner's key here to issue one: said, plainly.
        let none = unrenewed(&config, None, NOW);
        assert_eq!(none.len(), 1);
        assert!(
            none[0]
                .text
                .starts_with("gw is built without its SSH host certificate"),
            "{}",
            none[0].text
        );
    }

    #[test]
    fn a_certificate_of_the_authority_a_rotation_replaced_holds_through_the_transition_and_is_due()
    {
        let before = HostAuthority::made().expect("an authority");
        let after = HostAuthority::made().expect("the next");
        let mut config = machine(&key(ONE), &after.public().expect("its half"));
        let fresh = issued_ago(&before, &config, 1);
        assert!(!holds(&fresh, &config, NOW), "an authority nobody trusts");
        config.ssh_hosts.previous_authority = Some(before.public().expect("its half"));
        assert!(
            holds(&fresh, &config, NOW),
            "trusted through the transition"
        );
        assert!(due(&fresh, &config, NOW), "and issued anew by the new one");
        // Of another key: not the machine's.
        config.ssh_hosts.recorded = Some(key(OTHER));
        assert!(!holds(&fresh, &config, NOW));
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
             files\n    StrictHostKeyChecking yes\n    HostKeyAlgorithms \
             ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n    CASignatureAlgorithms \
             ssh-ed25519\n    PubkeyAcceptedAlgorithms \
             ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,\
             sk-ssh-ed25519-cert-v01@openssh.com\n    RevokedHostKeys \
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

    #[test]
    fn the_vault_s_authority_issues_only_where_it_is_the_one_trusted() {
        let administrator = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let mut vault =
            atomos_vault::project::Vault::create(&[administrator.public().expect("its half")])
                .expect("a vault");
        let said = format!("{:#}", authority_of(&vault, None).expect_err("none held"));
        assert!(said.contains("holds no ssh_host_authority"), "{said}");

        let authority = atomos_vault::ssh::HostAuthority::made().expect("an authority");
        vault
            .put(
                atomos_vault::ssh::ENTRY,
                &authority.entry().expect("its entry"),
            )
            .expect("kept");
        let public = authority.public().expect("its public half");
        let read = authority_of(&vault, Some(&public)).expect("the one trusted");
        assert_eq!(read.public().ok(), Some(public));

        let other = atomos_vault::ssh::HostAuthority::made()
            .and_then(|other| other.public())
            .expect("another authority");
        for trusted in [None, Some(&other)] {
            let said = format!("{:#}", authority_of(&vault, trusted).expect_err("another"));
            assert!(
                said.starts_with("ssh-host-authority.pub is not the public half"),
                "{said}"
            );
        }
    }

    #[test]
    fn one_machine_s_entry_is_taken_out_and_the_others_kept_the_list_with_the_last() {
        let mut document = atomos_yaml_edit::read(
            "name: office\nhost_keys:\n  - machine: gw\n    key: ssh-ed25519 AAAA\n  - \
             machine: files\n    key: ssh-ed25519 BBBB\nsites: []\n",
        )
        .expect("a document");
        without_entry(&mut document, "gw").expect("taken out");
        let text = document.text().to_owned();
        assert!(
            !text.contains("machine: gw")
                && text.contains("host_keys:\n  - machine: files\n    key: ssh-ed25519 BBBB\n"),
            "{text}"
        );
        without_entry(&mut document, "gw").expect("nothing to take out");
        assert_eq!(
            document.text(),
            text,
            "a machine with no entry: nothing changed"
        );
        without_entry(&mut document, "files").expect("taken out");
        let text = document.text();
        assert!(
            !text.contains("host_keys") && text.contains("sites: []"),
            "{text}"
        );
    }
}
