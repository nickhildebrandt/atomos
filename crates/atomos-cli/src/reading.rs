// SPDX-License-Identifier: Apache-2.0

//! Reading a configuration, the way every command that takes one reads it.
//!
//! `validate` and `build` both do this and neither may do it differently: a
//! build that checked less than `validate` would be a build that succeeds on a
//! configuration the check refuses (master prompt section 24). So the reading
//! is four steps on the command's route, in one order, here.
//!
//! **Resolution comes first** (§14b): the `variables` block is read out of the
//! file before anything else, every variable is resolved once -- a literal, a
//! file, a command on the build machine -- and the configuration is rendered
//! with the values. What is parsed, checked, planned and built is that
//! rendered text, so there is nothing left to look up anywhere behind it.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use atomos_config::inputs;
use atomos_config::warnings::{Said, Warning};
use atomos_output::{Output, Route, Summary};

/// The four steps of reading a configuration, put on a route before they run.
pub(crate) struct Reading {
    read: usize,
    check: usize,
    inputs: usize,
    secrets: usize,
}

impl Reading {
    /// The steps, at the end of the route as it is.
    pub(crate) fn on(route: &Route) -> Self {
        Self {
            read: route.add("Read configuration and resolve variables"),
            check: route.add("Check schema and coherence"),
            inputs: route.add("Check build inputs on this machine"),
            secrets: route.add("Check secret references against the vault"),
        }
    }
}

/// A configuration as a command has it: the model, and what filling it in took.
///
/// The second half is not decoration. A value that came from a command is an
/// input like a package version (§13), so it is said, and a person who asks
/// why a machine says `v2.1.3` gets the command that said so.
pub(crate) struct Read {
    /// The configuration itself, rendered and checked.
    pub(crate) config: atomos_config::Config,
    /// Every variable, and where its value came from.
    pub(crate) variables: atomos_engine::variables::Resolved,
    /// What there is to say about the secrets it names.
    pub(crate) secrets: Secrets,
    /// Whose lines an error's line numbers are.
    pub(crate) lines: Lines,
}

/// What the secrets a configuration names come to.
pub(crate) enum Secrets {
    /// It names none.
    None,
    /// It names some, and every one is in the vault beside it.
    Held { names: usize },
    /// It names some, and there is no vault beside it to check them against.
    NoVault { names: usize, vault: PathBuf },
}

/// Read a configuration, resolve it, and check it, as steps on `route`.
///
/// Answers the configuration as the commands name it, and what was read.
pub(crate) fn checked(path: &Path, route: &Route, reading: &Reading) -> Result<(String, Read)> {
    let display = path.display().to_string();
    let (source, variables, rendered) = route.run(reading.read, || {
        let source = hand_written(path)?;
        let (variables, rendered) = resolved(path, &display, &source)?;
        Ok::<_, anyhow::Error>((source, variables, rendered))
    })?;
    let lines = Lines {
        display: display.clone(),
        rendered: rendered != source,
    };

    // Three parts, in order: syntax and coherence, then the inputs. The last is
    // the only one that looks at the machine, and it is why `validate` answers
    // "would this build run through here and now" rather than "is this text
    // well formed".
    let config = route.run(reading.check, || {
        let config = atomos_config::parse(&display, &rendered).map_err(|error| lines.of(error))?;
        // A setting that weakens the machine builds only acknowledged, with
        // a reason (round 15, rule 3.1).
        atomos_config::warnings::weakening(&display, &config).map_err(|error| lines.of(error))?;
        // The sockets the configuration names itself are held to the
        // settings' rules here, before anything is built: whether the rest is
        // bound is the build's to say, which knows whether it has a file.
        crate::machine::settings_for(&display, &config, None).map_err(|error| lines.of(error))?;
        Ok::<_, anyhow::Error>(config)
    })?;
    route.run(reading.inputs, || {
        inputs::check(&config, path).map_err(|error| lines.of(error))
    })?;
    let secrets = route.run(reading.secrets, || {
        secrets(&display, &config, path).map_err(|error| lines.of(error))
    })?;
    Ok((
        display,
        Read {
            config,
            variables,
            secrets,
            lines,
        },
    ))
}

/// Resolve every `vault:` reference against the vault beside the
/// configuration.
///
/// The names in a vault are stored in the clear precisely so that this can be
/// done without anybody typing a passphrase (master prompt section 20).
///
/// A vault that is **not there** is a note rather than an error: a
/// configuration is often read on a machine that is not the one holding its
/// secrets, and refusing would make `validate` useless there.
///
/// A vault that **is** there and does not hold a name is an error: that is a
/// reference to something that does not exist, which is the same kind of
/// mistake as a network nobody declared.
fn secrets(display: &str, config: &atomos_config::Config, path: &Path) -> Result<Secrets> {
    let references = config.references();
    if references.is_empty() {
        return Ok(Secrets::None);
    }
    // Names, not the places they are named: one secret two fields refer to is
    // one secret.
    let names = references
        .iter()
        .map(|reference| &*reference.entry)
        .collect::<std::collections::BTreeSet<_>>()
        .len();

    let vault = crate::vault::beside(path);
    if !vault.exists() {
        return Ok(Secrets::NoVault { names, vault });
    }

    let held = crate::vault::names(&vault)?;
    for reference in &references {
        if held.iter().any(|name| *name == *reference.entry) {
            continue;
        }
        // A WireGuard access's key is made, not typed; and so is the internal
        // CA's root, which a site is served from.
        let remedy = match reference.entry.strip_prefix("wireguard_") {
            Some(network) if reference.field == "wireguard.network" => {
                format!("make it with `atomos vault wireguard {display} {network}`")
            }
            _ if reference.entry == atomos_config::schema::vault::CA_ROOT => format!(
                "a site is served with a certificate of the internal CA: make its root with \
                 `atomos vault ca {display}`"
            ),
            _ => format!(
                "put it in with `atomos vault set {display} {}`, or refer to one that is there",
                reference.entry
            ),
        };
        anyhow::bail!(
            "{display}:{}: {}: the vault holds no entry called {:?}\n  \
             expected: one of the {} entr(ies) in {}\n  \
             found:    nothing of that name\n  \
             {remedy}",
            reference.at,
            reference.field,
            reference.entry,
            held.len(),
            vault.display(),
        );
    }
    Ok(Secrets::Held { names })
}

impl Read {
    /// What a summary says of every configuration it is about: its secrets,
    /// its variables, what the build decided, and what nothing builds yet.
    ///
    /// The decisions always, never behind a flag: a derived decision that is
    /// only visible to somebody who asked for it is a silent one for everybody
    /// else (§6a).
    pub(crate) fn told(&self, summary: &mut Summary) {
        match &self.secrets {
            Secrets::None => {}
            Secrets::Held { names } => {
                summary.row(["Secrets", &format!("{names} named, all in the vault")]);
            }
            Secrets::NoVault { names, vault } => {
                summary.row([
                    "Secrets",
                    &format!("{names} named; no vault at {}", vault.display()),
                ]);
            }
        }
        // How the vault opens, said where the secrets are (Q-123) -- and by a
        // hypervisor, by name, with the memory it costs (Q-120).
        if let Some(vault) = &self.config.vault {
            summary.row(["Vault", vault.value.unlock.value.described()]);
        }
        if !self.variables.how.is_empty() {
            summary.section("Variables");
            for filled in &self.variables.how {
                summary.row([
                    filled.name.as_str(),
                    filled.value.as_str(),
                    &format!("from {}", filled.from),
                ]);
            }
        }
        summary.section("Decisions");
        for decision in atomos_config::decisions::derive(&self.config) {
            summary.row([
                decision.about,
                decision.decided.as_str(),
                &format!("because {}", decision.because),
            ]);
        }
    }

    /// Every warning the configuration raises by itself -- its caveats, what
    /// it says that nothing builds yet, and what public DNS says of its sites
    /// of Let's Encrypt's -- each with its acknowledgement. Not every one a
    /// build raises: what the image and the archive say is the build's to
    /// add.
    pub(crate) fn warnings(&self) -> Vec<Said> {
        let raised = atomos_config::caveats::derive(&self.config)
            .into_iter()
            .chain(
                atomos_config::unbuilt::derive(&self.config)
                    .iter()
                    .map(atomos_config::unbuilt::Unbuilt::warning),
            )
            .chain(atomos_config::public::checked(&self.config))
            .collect();
        atomos_config::warnings::said(&self.config, raised, false)
    }

    /// What a person should know about the configuration that is neither its
    /// summary nor wrong: said after the summary, as notes.
    pub(crate) fn noted(&self, path: &Path, output: &Output) {
        if let Secrets::NoVault { .. } = &self.secrets {
            output.note(&format!(
                "the secrets' names would be checked against a vault without a passphrase; \
                 `atomos vault init {}` makes one",
                path.display()
            ));
        }
    }
}

/// A settings file, read and checked: where a refusal is, the way every other
/// error says it -- file, line and column (§6).
pub(crate) fn settings_read(path: &Path) -> Result<atomos_settings::Settings> {
    let written = hand_written(path)?;
    atomos_settings::Settings::read(&written).map_err(|refused| match refused.position {
        Some((line, column)) => {
            anyhow::anyhow!("{}:{line}:{column}: {}", path.display(), refused.error)
        }
        None => anyhow::anyhow!("{}: {}", path.display(), refused.error),
    })
}

/// The configuration a command reads: `named`, or -- where nothing is named
/// -- the one `*.atomos.yaml` in the working directory (Q-222). None there,
/// or several, is said with what was found, and the command asks for a name.
///
/// # Errors
///
/// No configuration named and none or several in the working directory, or
/// a working directory that cannot be read.
pub(crate) fn found(named: Option<&Path>) -> Result<PathBuf> {
    if let Some(named) = named {
        return Ok(named.to_owned());
    }
    let mut here: Vec<PathBuf> = std::fs::read_dir(".")
        .context("reading the working directory for its configuration")?
        .filter_map(Result::ok)
        .map(|entry| PathBuf::from(entry.file_name()))
        .filter(|name| {
            name.to_str().is_some_and(|name| {
                name.ends_with(".atomos.yaml") && name.len() > ".atomos.yaml".len()
            })
        })
        .collect();
    here.sort();
    match &here[..] {
        [one] => Ok(one.clone()),
        [] => anyhow::bail!(
            "no configuration is named, and the working directory holds no *.atomos.yaml: name \
             one, or `atomos init` makes one here"
        ),
        several => anyhow::bail!(
            "no configuration is named, and the working directory holds {}: {} -- name the one \
             meant",
            several.len(),
            several
                .iter()
                .map(|name| name.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The configuration and the words a vault verb was given (Q-222): `wanted`
/// words after a configuration, or the words alone and the configuration
/// [`found`] in the working directory.
///
/// # Errors
///
/// No configuration given, and none or several in the working directory.
pub(crate) fn with_words(words: &[String], wanted: usize) -> Result<(PathBuf, &[String])> {
    if words.len() > wanted {
        Ok((PathBuf::from(&words[0]), &words[1..]))
    } else {
        Ok((found(None)?, words))
    }
}

/// A file a person writes, read as the text it has to be.
///
/// Where it is not UTF-8, the line and column of the first byte that is not:
/// the standard library says only that there is one somewhere, and a file
/// saved in another encoding is usually right but for one accented letter.
pub(crate) fn hand_written(path: &Path) -> Result<String> {
    let display = path.display();
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {display}"))?;
    String::from_utf8(bytes).map_err(|error| {
        let before = error
            .as_bytes()
            .get(..error.utf8_error().valid_up_to())
            .and_then(|valid| std::str::from_utf8(valid).ok())
            .unwrap_or_default();
        let line = before.matches('\n').count() + 1;
        let column = before
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            + 1;
        anyhow::anyhow!(
            "{display}:{line}:{column}: not UTF-8 from here -- saved in another encoding, or \
             not text at all; save it as UTF-8"
        )
    })
}

/// Whose lines the line numbers in an error are.
///
/// They are lines of the text that was parsed. When rendering changed the text
/// -- a loop wrote lines the source does not have -- that is not the file on
/// disk, and every error that can carry one says so: the parser's, and as much
/// the inputs', the vault's, the plan's and a step's, which all point into the
/// same text.
pub(crate) struct Lines {
    /// The configuration, as the commands name it.
    display: String,
    /// Whether rendering changed anything.
    rendered: bool,
}

impl Lines {
    /// The error, with the note when its lines are not the file's.
    pub(crate) fn of(&self, error: impl Into<anyhow::Error>) -> anyhow::Error {
        let error = error.into();
        if !self.rendered {
            return error;
        }
        let display = &self.display;
        error.context(format!(
            "{display} after its variables were resolved; `atomos render {display}` prints \
             the text the line numbers refer to"
        ))
    }
}

/// Resolve a configuration's variables and render it (§14b).
pub(crate) fn resolved(
    path: &Path,
    display: &str,
    source: &str,
) -> Result<(atomos_engine::variables::Resolved, String)> {
    let declared = atomos_config::schema::variables::block_of(display, source)?;
    // No context of its own: the error starts with the file, line and column
    // of the variable, and says which variable and what it was doing.
    let resolved =
        atomos_engine::variables::resolve(display, &declared, crate::directory_of(path))?;
    let rendered = atomos_engine::variables::rendered(display, source, &resolved)?;
    Ok((resolved, rendered))
}

/// Every warning a command raised, said together at the end of what it says
/// (decision 0042): each by its identifier, or, where the configuration
/// acknowledged it, as acknowledged and why.
pub(crate) fn warned(output: &Output, warnings: &[Said]) {
    for said in warnings {
        match &said.because {
            Some(because) => output.note(&format!(
                "warning[{}] is acknowledged: {because}",
                said.warning.id()
            )),
            None => warn(output, &said.warning),
        }
    }
}

/// One warning, said by its identifier.
pub(crate) fn warn(output: &Output, warning: &Warning) {
    output.warning(warning.id(), &warning.text);
}

#[cfg(test)]
mod tests {
    use super::hand_written;

    #[test]
    fn a_file_in_another_encoding_is_refused_where_it_stops_being_text() {
        let path = std::env::temp_dir().join(format!("atomos-latin1-{}.yaml", std::process::id()));
        std::fs::write(&path, b"name: x\ndescription: caf\xe9\n").expect("written");
        let said = hand_written(&path).map_err(|error| format!("{error:#}"));
        let _ = std::fs::remove_file(&path);
        let said = said.expect_err("Latin-1 is not UTF-8");
        assert!(
            said.starts_with(&format!("{}:2:17: not UTF-8", path.display())),
            "{said}"
        );
    }
}
