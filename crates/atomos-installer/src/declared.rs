// SPDX-License-Identifier: Apache-2.0

//! What an image declares its installation is held to and lays out
//! (roadmap M8.29): the machine it is of and who names it, the networks its
//! settings may carry as PPPoE sessions alone, whether its vault is opened
//! by its TPM, what its configuration asks of the machine's hardware and
//! acknowledges below the recommended level, and each pool its
//! configuration declares -- how many disks the machine creates it on, the
//! least room a member's partition must have, and whether a member may be
//! on a disk anybody can take out.
//!
//! The build derives it from the configuration once and writes it into
//! every image at [`FILE`]; `atomos install` installs from the same
//! derivation, and atomos Setup's install program reads it from the image
//! it started -- so that both hold the settings, the machine and the disks
//! to the same rules (decisions 0099 and 0154, Q-070, Q-121, Q-370) and lay
//! the disks out alike, the program on the target knowing nothing of the
//! configuration (§5). The file is the image's own, signed with its system
//! by the verity root hash the UKI names: nothing on the ESP says it.
//!
//! ## The file
//!
//! A line each, in this order, each line's fields parted by one space and
//! the line ended by a line feed:
//!
//! ```text
//! machine <name>
//! naming <itself|by-its-image>
//! session <network>
//! keyed
//! hardware-minimum boot <bytes> memory <bytes> cores <count> disks <bytes,...> nvme <bytes> ports <count> capabilities <word,...>
//! hardware-recommended boot <bytes> memory <bytes> cores <count> disks <bytes,...> nvme <bytes> ports <count> capabilities <word,...>
//! hardware-copies <count>
//! hardware-phase <bytes> <count>
//! hardware-kept <parts> <bytes>
//! hardware-above <bytes> <bytes>
//! acknowledged <dimension|rule>
//! acknowledged <rule> <subject>
//! microcode
//! desktop
//! uses <function,...>
//! socket <name>
//! boot <disks>
//! boot-external
//! pool <name> <disks> <least> <internal|external>
//! ```
//!
//! - the machine's `<name>`: the configuration's, which names the
//!   installation's disks and what is said of it where its settings name no
//!   machine -- a class's machine's -- one label of lower-case letters,
//!   digits and hyphens, neither first nor last a hyphen, at most 63 long;
//! - `naming`: who names the machine (`atomos_settings::Naming`) -- a
//!   single machine its settings, `itself`; a class's machine its image,
//!   `by-its-image`, and its settings name nothing;
//! - a `session` line for each network the configuration addresses by
//!   PPPoE, in its order, none twice: the networks a socket may carry
//!   tagged with no network untagged beside them (Q-121), which only the
//!   image says;
//! - `keyed` where the machine's vault opens at boot -- by its TPM, or by a
//!   passphrase typed or handed over by the hypervisor -- with the
//!   device's own key, which atomos Setup alone makes there as it installs
//!   the machine (decision 0258, D-20261224-0120) and does not make yet
//!   (roadmap M8.30): no installation writes its disks until it does, as no
//!   command of the build PC does;
//! - what the configuration asks of the machine's hardware, the UKI the
//!   image is installed with aside, as one record of its lines
//!   ([`atomos_hardware::asked`]): the two levels, the UKI's copies, each
//!   phase, each share kept of the whole and what the rest holds above
//!   4 GiB -- which the installation closes over the UKI it installs by the
//!   one rule the build records the requirements by
//!   ([`atomos_hardware::asked::Asked::needs`]), raised to the floor the
//!   image carries in its own tree
//!   ([`atomos_hardware::requirements::FLOOR_IN_IMAGE`]);
//! - an `acknowledged` line for each dimension in which the configuration
//!   acknowledges a machine below the recommended level, by its word
//!   ([`atomos_hardware::judged::Dimension::word`]), in the order of
//!   [`atomos_hardware::judged::Dimension::ALL`], none twice; then one for
//!   each rule of the hardware's whose finding it acknowledges, by the
//!   rule's identifier, in the order of [`atomos_hardware::fitness::RULES`],
//!   none twice, each followed by one for each finding of that rule about a
//!   subject it acknowledges, by the rule's identifier and the subject -- a
//!   device by its slot, `acknowledged device-without-driver 0000:03:00.0`
//!   -- one word of printable ASCII, in the order of the subjects' bytes
//!   ([`atomos_hardware::judged::Acknowledged`]);
//! - what the hardware's rules judge a machine by
//!   ([`atomos_hardware::fitness::Configuration`]): `microcode` where the
//!   image takes the processors' microcode; `desktop` where it carries a
//!   session on the machine's own screen; `uses` and the functions of a
//!   machine's devices the configuration uses beyond its disks and sockets,
//!   of `wireless`, `display`, `sound`, `camera` and `bluetooth`, each once
//!   and in that order, parted by commas, where it uses one
//!   ([`atomos_hardware::fitness::Uses`]); and a `socket` line for each
//!   socket it binds a wired network to, as it names it -- one word of
//!   printable ASCII -- in its order, none twice (M8.46);
//! - `boot`: how many disks the machine's boot set is -- `1`, `2` or `3`
//!   ([`atomos_hardware::roles::Level`]): the disks its settings name in
//!   `boot`, each laid out with the boot region, and every other disk the
//!   settings name a pool's member alone;
//! - `boot-external` where the configuration acknowledges
//!   `boot-on-an-external-disk`: a disk of the boot set may be one anybody
//!   can take out where it carries a member of a pool whose configuration
//!   says `external: true`, the machine starting from that pool's disk by
//!   design (the storage design's §3.4) -- without it, the boot set is
//!   kept on the machine's own disks;
//! - a `pool` line for each pool, in the order the configuration declares
//!   them: its `<name>`, by the one grammar of the configuration's names --
//!   lower-case letters, digits and hyphens, a letter first and no hyphen
//!   last -- and at most [`atomos_pool_members::LONGEST_POOL`] long; `<disks>`, how
//!   many disks the machine creates it on, from one, in decimal without a
//!   leading nought; `<least>`, the fewest bytes a member's partition may
//!   have, in decimal -- on the state pool, room for what it reserves
//!   (Q-287) -- never under [`atomos_pools_model::SMALLEST`]; and `internal` where
//!   every member is on a disk fixed in the machine, `external` where the
//!   pool's configuration says `external: true`.
//!
//! Anything else -- another word, a field more or fewer, a line out of its
//! order or twice where it is once, a pool or a network twice, a line not
//! ended -- is refused, naming its line: a file that does not read installs
//! nothing.

use std::fmt::Write as _;

use atomos_hardware::asked::Asked;
use atomos_hardware::fitness::{Configuration, RULES, Uses};
use atomos_hardware::judged::{Acknowledged, Dimension};
use atomos_hardware::roles::Level;
use atomos_settings::Naming;

/// Where every image carries what it declares, under its root
/// ([`atomos_hardware::requirements::DECLARED`]).
pub const FILE: &str = atomos_hardware::requirements::DECLARED;

/// What an image declares its installation is held to, and each pool it
/// lays out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The machine's name, the configuration's.
    pub machine: String,
    /// Who names the machine.
    pub naming: Naming,
    /// The networks addressed by PPPoE, in the configuration's order.
    pub sessions: Vec<String>,
    /// Whether the machine's vault opens at boot with the device's own key,
    /// which atomos Setup alone makes there.
    pub keyed: bool,
    /// What the configuration asks of the machine's hardware, the UKI it
    /// is installed with aside.
    pub hardware: Asked,
    /// What the configuration acknowledges of what the hardware raises:
    /// each dimension below the recommended level, and each rule's finding.
    pub acknowledged: Acknowledged,
    /// What the configuration says the hardware's rules apply by.
    pub configuration: Configuration,
    /// How many disks carry the boot region.
    pub boot: Level,
    /// Whether a disk of the boot set may be one anybody can take out,
    /// where it carries a member of a pool that says `external: true`: the
    /// configuration acknowledges `boot-on-an-external-disk`.
    pub external_boot: bool,
    /// The pools, in the order the configuration declares them.
    pub pools: Vec<Pool>,
}

/// A pool, as its installation lays its members out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    /// Its name.
    pub name: String,
    /// How many disks the machine creates it on: exactly so many, each its
    /// member (Q-370).
    pub disks: u32,
    /// The fewest bytes a member's partition may have.
    pub least: u64,
    /// Whether a member may be on a disk anybody can take out.
    pub external: bool,
}

/// The word `naming` is written as.
fn naming_word(naming: Naming) -> &'static str {
    match naming {
        Naming::Itself => "itself",
        Naming::ByItsImage => "by-its-image",
    }
}

impl Declared {
    /// The pool called `name`, where the image declares one.
    #[must_use]
    pub fn pool(&self, name: &str) -> Option<&Pool> {
        self.pools.iter().find(|pool| pool.name == name)
    }

    /// The file, as [`FILE`] holds it.
    #[must_use]
    pub fn written(&self) -> String {
        // Writing into a string does not fail.
        let mut out = format!(
            "machine {}\nnaming {}\n",
            self.machine,
            naming_word(self.naming)
        );
        for session in &self.sessions {
            let _ = writeln!(out, "session {session}");
        }
        if self.keyed {
            out.push_str("keyed\n");
        }
        out.push_str(&self.hardware.lines());
        for dimension in &self.acknowledged.dimensions {
            let _ = writeln!(out, "acknowledged {}", dimension.word());
        }
        for rule in RULES {
            if self.acknowledged.rules.contains(rule.id()) {
                let _ = writeln!(out, "acknowledged {}", rule.id());
            }
            for (_, subject) in self
                .acknowledged
                .subjects
                .iter()
                .filter(|(id, _)| *id == rule.id())
            {
                let _ = writeln!(out, "acknowledged {} {subject}", rule.id());
            }
        }
        if self.configuration.microcode {
            out.push_str("microcode\n");
        }
        if self.configuration.desktop {
            out.push_str("desktop\n");
        }
        let used: Vec<&str> = USES
            .iter()
            .zip(used(self.configuration.uses))
            .filter_map(|(word, used)| used.then_some(*word))
            .collect();
        if !used.is_empty() {
            let _ = writeln!(out, "uses {}", used.join(","));
        }
        for socket in &self.configuration.sockets {
            let _ = writeln!(out, "socket {socket}");
        }
        let _ = writeln!(out, "boot {}", self.boot.disks());
        if self.external_boot {
            out.push_str("boot-external\n");
        }
        for pool in &self.pools {
            let _ = writeln!(
                out,
                "pool {} {} {} {}",
                pool.name,
                pool.disks,
                pool.least,
                if pool.external {
                    "external"
                } else {
                    "internal"
                }
            );
        }
        out
    }
}

/// The functions of a machine's devices a configuration may use beyond its
/// disks and sockets, by the words the file names them with, in their
/// order.
const USES: [&str; 5] = ["wireless", "display", "sound", "camera", "bluetooth"];

/// Whether `uses` uses each function of [`USES`], in its order.
const fn used(uses: Uses) -> [bool; 5] {
    [
        uses.wireless,
        uses.display,
        uses.sound,
        uses.camera,
        uses.bluetooth,
    ]
}

/// Whether `word` is one word of printable ASCII, as a subject and a socket
/// are written.
fn one_word(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Why a file of what an image declares was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{FILE}, line {line}: {problem}")]
pub struct Unread {
    /// The line, from one.
    pub line: usize,
    /// What is wrong with it.
    pub problem: String,
}

/// The lines of a file, each with its number, each ended by a line feed.
struct Lines<'a> {
    rest: &'a str,
    line: usize,
}

impl<'a> Lines<'a> {
    /// The next line, without its line feed, where one is left.
    ///
    /// # Errors
    ///
    /// A line left that is not ended.
    fn next(&mut self) -> Result<Option<&'a str>, Unread> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        self.line += 1;
        let (this, after) = self
            .rest
            .split_once('\n')
            .ok_or_else(|| self.refused("the line is not ended by a line feed"))?;
        self.rest = after;
        Ok(Some(this))
    }

    /// The line after the last one read, where one is left, not read.
    fn peek(&self) -> Option<&'a str> {
        (!self.rest.is_empty()).then(|| self.rest.split('\n').next().unwrap_or_default())
    }

    /// `problem`, at the line read last.
    fn refused(&self, problem: &str) -> Unread {
        Unread {
            line: self.line,
            problem: problem.to_owned(),
        }
    }

    /// The line expected next, `what` it is.
    ///
    /// # Errors
    ///
    /// None left, said as `what`, at the line that would have held it.
    fn expected(&mut self, what: &str) -> Result<&'a str, Unread> {
        match self.next()? {
            Some(line) => Ok(line),
            None => Err(Unread {
                line: self.line + 1,
                problem: format!("the file ends where {what} is"),
            }),
        }
    }
}

/// The file `text`, as [`FILE`] holds it.
///
/// # Errors
///
/// [`Unread`], naming the first line that is not as the file is written.
pub fn read(text: &str) -> Result<Declared, Unread> {
    let mut lines = Lines {
        rest: text,
        line: 0,
    };
    let machine = lines
        .expected("`machine <name>`, the file's first line")?
        .strip_prefix("machine ")
        .filter(|name| machine_named(name))
        .ok_or_else(|| {
            lines.refused(
                "not `machine <name>`, the name one label of lower-case letters, digits and \
                 hyphens, neither first nor last a hyphen, at most 63 long",
            )
        })?
        .to_owned();
    let naming = match lines.expected("`naming <itself|by-its-image>`")? {
        "naming itself" => Naming::Itself,
        "naming by-its-image" => Naming::ByItsImage,
        _ => return Err(lines.refused("not `naming itself` or `naming by-its-image`")),
    };
    let mut sessions: Vec<String> = Vec::new();
    while let Some(session) = lines.peek().and_then(|line| line.strip_prefix("session ")) {
        lines.next()?;
        if !network_named(session) {
            return Err(lines.refused(
                "a network's name is lower-case letters, digits and hyphens, a letter first and \
                 no hyphen last, and at most 15 long",
            ));
        }
        if sessions.iter().any(|known| known == session) {
            return Err(lines.refused("the network is declared twice"));
        }
        sessions.push(session.to_owned());
    }
    let keyed = optional(&mut lines, "keyed")?;
    let hardware = hardware(&mut lines)?;
    let acknowledged = acknowledged(&mut lines)?;
    let microcode = optional(&mut lines, "microcode")?;
    let desktop = optional(&mut lines, "desktop")?;
    let uses = uses(&mut lines)?;
    let sockets = sockets(&mut lines)?;
    let boot = lines
        .expected("`boot <disks>`")?
        .strip_prefix("boot ")
        .and_then(decimal)
        .and_then(|disks| u32::try_from(disks).ok())
        .and_then(Level::of)
        .ok_or_else(|| lines.refused("not `boot <disks>`, the disks 1, 2 or 3"))?;
    let external_boot = optional(&mut lines, "boot-external")?;
    let pools = pools(&mut lines)?;
    Ok(Declared {
        machine,
        naming,
        sessions,
        keyed,
        hardware,
        acknowledged,
        configuration: Configuration {
            microcode,
            desktop,
            uses,
            sockets,
        },
        boot,
        external_boot,
        pools,
    })
}

/// What the configuration acknowledges, an `acknowledged` line each.
///
/// # Errors
///
/// A line that names no dimension or rule, a subject that is not one word,
/// or a line out of its order or twice.
fn acknowledged(lines: &mut Lines<'_>) -> Result<Acknowledged, Unread> {
    let mut acknowledged = Acknowledged::default();
    // Where the last rule acknowledged stands among the rules, and the
    // subject it acknowledged, where it was about one.
    let mut last_rule: Option<(usize, Option<&str>)> = None;
    while let Some(word) = lines
        .peek()
        .and_then(|line| line.strip_prefix("acknowledged "))
    {
        lines.next()?;
        let in_order = "the dimensions acknowledged are each once, in the order memory, \
                        processors, capabilities, disks, ports, and then the rules, each once, \
                        in their order, each followed by its subjects in the order of their \
                        bytes";
        if let Some(dimension) = Dimension::named(word) {
            if last_rule.is_some()
                || acknowledged
                    .dimensions
                    .last()
                    .is_some_and(|last| *last >= dimension)
            {
                return Err(lines.refused(in_order));
            }
            acknowledged.dimensions.insert(dimension);
            continue;
        }
        let (id, subject) = word
            .split_once(' ')
            .map_or((word, None), |(id, subject)| (id, Some(subject)));
        let Some((at, rule)) = RULES.iter().enumerate().find(|(_, rule)| rule.id() == id) else {
            return Err(lines.refused(
                "not `acknowledged <dimension|rule>` or `acknowledged <rule> <subject>`: memory, \
                 processors, capabilities, disks or ports, or a rule of the hardware's",
            ));
        };
        if subject.is_some_and(|subject| !one_word(subject)) {
            return Err(lines.refused(
                "a subject acknowledged is one word of printable ASCII, parted from its rule by \
                 one space",
            ));
        }
        if last_rule.is_some_and(|last| last >= (at, subject)) {
            return Err(lines.refused(in_order));
        }
        last_rule = Some((at, subject));
        match subject {
            None => {
                acknowledged.rules.insert(rule.id());
            }
            Some(subject) => {
                acknowledged
                    .subjects
                    .insert((rule.id(), subject.to_owned()));
            }
        }
    }
    Ok(acknowledged)
}

/// The functions the configuration uses, its `uses` line, where it has one.
///
/// # Errors
///
/// A word of no function, one twice or out of its order, or a line of none.
fn uses(lines: &mut Lines<'_>) -> Result<Uses, Unread> {
    let Some(words) = lines.peek().and_then(|line| line.strip_prefix("uses ")) else {
        return Ok(Uses::NONE);
    };
    lines.next()?;
    let mut flags = [false; 5];
    let mut last = None;
    for word in words.split(',') {
        match USES.iter().position(|known| *known == word) {
            Some(at) if last.is_none_or(|last| last < at) => {
                flags[at] = true;
                last = Some(at);
            }
            _ => {
                return Err(lines.refused(
                    "not `uses <function,...>`: wireless, display, sound, camera or bluetooth, \
                     each once, in that order, parted by commas",
                ));
            }
        }
    }
    let [wireless, display, sound, camera, bluetooth] = flags;
    Ok(Uses {
        wireless,
        display,
        sound,
        camera,
        bluetooth,
    })
}

/// The sockets the configuration binds its wired networks to, a `socket`
/// line each.
///
/// # Errors
///
/// A socket that is not one word, or one twice.
fn sockets(lines: &mut Lines<'_>) -> Result<Vec<String>, Unread> {
    let mut sockets: Vec<String> = Vec::new();
    while let Some(socket) = lines.peek().and_then(|line| line.strip_prefix("socket ")) {
        lines.next()?;
        if !one_word(socket) {
            return Err(lines.refused("a socket is one word of printable ASCII"));
        }
        if sockets.iter().any(|known| known == socket) {
            return Err(lines.refused("the socket is declared twice"));
        }
        sockets.push(socket.to_owned());
    }
    Ok(sockets)
}

/// Whether the next of `lines` is `line`, a line the file may leave out,
/// taken where it is.
///
/// # Errors
///
/// A line not ended.
fn optional(lines: &mut Lines<'_>, line: &str) -> Result<bool, Unread> {
    let there = lines.peek() == Some(line);
    if there {
        lines.next()?;
    }
    Ok(there)
}

/// The record of the hardware the configuration asks for: every line
/// after the ones before it that the record takes as its own
/// ([`atomos_hardware::asked::is_its_line`]).
///
/// # Errors
///
/// A line of it missing or not as it is written, naming it.
fn hardware(lines: &mut Lines<'_>) -> Result<Asked, Unread> {
    let first = lines.line + 1;
    let mut record = String::new();
    while let Some(line) = lines
        .peek()
        .filter(|line| atomos_hardware::asked::is_its_line(line))
    {
        lines.next()?;
        record.push_str(line);
        record.push('\n');
    }
    atomos_hardware::asked::read(&record).map_err(|error| {
        let line = match &error {
            atomos_hardware::asked::Error::Line { line, .. } => first - 1 + line,
            _ => first,
        };
        Unread {
            line,
            problem: atomos_error::said(&error),
        }
    })
}

/// The pools, a line each, to the file's end.
///
/// # Errors
///
/// A line that is no pool's as it is written, or a pool twice.
fn pools(lines: &mut Lines<'_>) -> Result<Vec<Pool>, Unread> {
    let mut pools: Vec<Pool> = Vec::new();
    while let Some(this) = lines.next()? {
        let fields: Vec<&str> = this.split(' ').collect();
        let [word, name, disks, least, transport] = fields.as_slice() else {
            return Err(lines.refused(
                "not `pool <name> <disks> <least> <internal|external>`, five fields parted by \
                 one space, nor a line before the pools in its place",
            ));
        };
        if *word != "pool" {
            return Err(lines.refused("a line after the hardware's begins with `pool`"));
        }
        if !named(name) {
            return Err(lines.refused(
                "a pool's name is lower-case letters, digits and hyphens, a letter first and no \
                 hyphen last, and at most 32 long",
            ));
        }
        if pools.iter().any(|pool| pool.name == *name) {
            return Err(lines.refused("the pool is declared twice"));
        }
        let disks = decimal(disks)
            .and_then(|disks| u32::try_from(disks).ok())
            .filter(|disks| *disks > 0)
            .ok_or_else(|| lines.refused("the disks are a count from one, in decimal"))?;
        let least = decimal(least)
            .filter(|least| *least >= atomos_pools_model::SMALLEST)
            .ok_or_else(|| {
                lines.refused("the least is a member's bytes, in decimal, never under 64 MiB")
            })?;
        let external = match *transport {
            "internal" => false,
            "external" => true,
            _ => return Err(lines.refused("a pool's members are `internal` or `external`")),
        };
        pools.push(Pool {
            name: (*name).to_owned(),
            disks,
            least,
            external,
        });
    }
    Ok(pools)
}

/// Whether `name` is a machine's: one label a host name and DNS both take.
fn machine_named(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `name` is a pool's, by the one grammar of names.
fn named(name: &str) -> bool {
    name.len() <= atomos_pool_members::LONGEST_POOL && by_the_grammar(name)
}

/// Whether `name` is a network's, by the one grammar of names, which its
/// device takes: at most 15 long.
fn network_named(name: &str) -> bool {
    name.len() <= 15 && by_the_grammar(name)
}

/// Whether `name` is lower-case letters, digits and hyphens, a letter
/// first and no hyphen last.
fn by_the_grammar(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// `digits` as a decimal number without a leading nought, where it is one.
fn decimal(digits: &str) -> Option<u64> {
    let plain = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    plain.then(|| digits.parse().ok()).flatten()
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_hardware::asked::{Above, Asked, InPhase};
    use atomos_hardware::fitness::{Configuration, RULES, Rule, Uses};
    use atomos_hardware::judged::{Acknowledged, Dimension};
    use atomos_hardware::requirements::Level;
    use atomos_settings::Naming;
    use proptest::prelude::*;

    use super::{Declared, Pool, Unread, read};

    /// The record of [`asked`], as the file carries it.
    pub(crate) const HARDWARE: &str = "hardware-minimum boot 0 memory 0 cores 1 disks \
                                       20000000000 nvme 0 ports 0 capabilities \
                                       none\nhardware-recommended boot 0 memory 0 cores 1 disks \
                                       20000000000 nvme 0 ports 0 capabilities \
                                       none\nhardware-copies 3\nhardware-above 2147483648 \
                                       148897792\n";

    /// What a bare configuration asks, the UKI aside: a processor, a boot
    /// disk and the boot image's copies.
    pub(crate) fn asked() -> Asked {
        let level = Level {
            cores: 1,
            disks: vec![20_000_000_000],
            ..Level::default()
        };
        Asked {
            minimum: level.clone(),
            recommended: level,
            copies: 3,
            phases: Vec::new(),
            kept: Vec::new(),
            above: Above {
                from: 2 << 30,
                adds: 142 << 20,
            },
        }
    }

    /// A single machine `machine` whose vault no TPM opens, that
    /// acknowledges nothing and asks what [`asked`] asks, of one boot disk
    /// and `pools`.
    pub(crate) fn declared(machine: &str, pools: Vec<Pool>) -> Declared {
        Declared {
            machine: machine.to_owned(),
            naming: Naming::Itself,
            sessions: Vec::new(),
            keyed: false,
            hardware: asked(),
            acknowledged: Acknowledged::default(),
            configuration: Configuration::default(),
            boot: atomos_hardware::roles::Level::Single,
            external_boot: false,
            pools,
        }
    }

    /// A pool as the file says it.
    pub(crate) fn pool(name: &str, disks: u32, least: u64, external: bool) -> Pool {
        Pool {
            name: name.to_owned(),
            disks,
            least,
            external,
        }
    }

    #[test]
    fn the_file_is_a_line_each_in_its_order_and_a_pool_s_in_the_order_declared() {
        // Requirement: M8.29, Setup holds and lays disks out as `atomos
        // install` does, from what the image declares. Technique: example
        // of the format the module's documentation specifies, every line
        // there and every optional one away. Oracle: that text.
        let declared = Declared {
            naming: Naming::ByItsImage,
            sessions: vec!["wan".to_owned(), "wan2".to_owned()],
            keyed: true,
            acknowledged: Acknowledged {
                dimensions: [Dimension::Ports, Dimension::Memory].into(),
                rules: ["processor-vulnerable"].into(),
                subjects: [
                    ("device-without-driver", "0000:04:00.0".to_owned()),
                    ("device-without-driver", "0000:03:00.0".to_owned()),
                ]
                .into(),
            },
            configuration: Configuration {
                microcode: true,
                desktop: true,
                uses: Uses {
                    wireless: true,
                    sound: true,
                    ..Uses::NONE
                },
                sockets: vec![
                    "pci-0000:04:00.0".to_owned(),
                    "a4:bb:6d:00:1f:02".to_owned(),
                ],
            },
            boot: atomos_hardware::roles::Level::Mirrored,
            external_boot: true,
            ..declared(
                "gw01",
                vec![
                    pool("state", 2, 21_474_836_480, false),
                    pool("backup", 1, 536_870_912, true),
                ],
            )
        };
        let text = format!(
            "machine gw01\nnaming by-its-image\nsession wan\nsession wan2\nkeyed\n{HARDWARE}\
             acknowledged memory\nacknowledged ports\nacknowledged processor-vulnerable\n\
             acknowledged device-without-driver 0000:03:00.0\nacknowledged device-without-driver \
             0000:04:00.0\nmicrocode\ndesktop\nuses wireless,sound\nsocket pci-0000:04:00.0\nsocket \
             a4:bb:6d:00:1f:02\nboot 2\nboot-external\npool state 2 21474836480 internal\npool \
             backup 1 536870912 external\n"
        );
        assert_eq!(declared.written(), text);
        assert_eq!(read(&text), Ok(declared.clone()));
        assert_eq!(declared.pool("backup"), Some(&declared.pools[1]));
        assert_eq!(declared.pool("nothing"), None);
        // A single machine without a pool, a session, a seal or an
        // acknowledgement: its name, its naming and the hardware alone.
        let alone = super::tests::declared("box", Vec::new());
        let text = format!("machine box\nnaming itself\n{HARDWARE}boot 1\n");
        assert_eq!(alone.written(), text);
        assert_eq!(read(&text), Ok(alone));
    }

    #[test]
    fn a_line_not_as_the_file_is_written_is_refused_naming_it() {
        // Requirement: a file that does not read installs nothing. Technique:
        // partition of each field's wrong forms, and boundary of the least
        // (64 MiB) and of the pool's name's length (32). Oracle: the
        // format's specification above.
        let head = format!("machine gw01\nnaming itself\n{HARDWARE}boot 1\n");
        let good = format!("{head}pool data 1 67108864 internal\n");
        assert!(read(&good).is_ok());
        for (pool, problem) in [
            ("pool data 1 67108864 internal", "not ended"),
            ("pool data 1 67108864\n", "five fields"),
            ("pool  data 1 67108864 internal\n", "five fields"),
            ("pond data 1 67108864 internal\n", "begins with `pool`"),
            ("machine gw02\n", "five fields"),
            ("updates\n", "five fields"),
            ("session wan\n", "five fields"),
            ("pool Data 1 67108864 internal\n", "a pool's name"),
            ("pool 1data 1 67108864 internal\n", "a pool's name"),
            ("pool data- 1 67108864 internal\n", "a pool's name"),
            ("pool da_ta 1 67108864 internal\n", "a pool's name"),
            ("pool data 0 67108864 internal\n", "a count from one"),
            ("pool data 01 67108864 internal\n", "a count from one"),
            (
                "pool data 4294967296 67108864 internal\n",
                "a count from one",
            ),
            ("pool data 1 67108863 internal\n", "never under 64 MiB"),
            ("pool data 1 +67108864 internal\n", "never under 64 MiB"),
            (
                "pool data 1 67108864 removable\n",
                "`internal` or `external`",
            ),
        ] {
            let text = format!("{head}{pool}");
            let Err(Unread {
                line,
                problem: said,
            }) = read(&text)
            else {
                panic!("{text:?} was read");
            };
            assert_eq!(line, 8, "{text:?}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
        let twice = read(&format!("{good}pool data 1 67108864 internal\n"));
        assert!(
            matches!(&twice, Err(Unread { line: 9, problem }) if problem.contains("declared twice")),
            "{twice:?}"
        );
        let longest = "a".repeat(32);
        assert!(read(&format!("{head}pool {longest} 1 67108864 internal\n")).is_ok());
        assert!(read(&format!("{head}pool {longest}a 1 67108864 internal\n")).is_err());
        let said = read(&format!("{head}pool data\n"))
            .expect_err("short")
            .to_string();
        assert!(
            said.starts_with("/usr/lib/atomos/installation, line 8: "),
            "{said}"
        );
    }

    #[test]
    fn the_lines_before_the_pools_are_refused_out_of_their_order_or_form() {
        // Requirement: each line of the file in its one place and form.
        // Technique: partition -- each line missing, misspelt, twice or
        // out of its order. Oracle: the format's specification above.
        let minimum = HARDWARE.lines().next().unwrap_or_default();
        for (text, line, problem) in [
            (
                "machine gw01\n".to_owned(),
                2,
                "the file ends where `naming",
            ),
            (
                "machine gw01\nnaming nobody\n".to_owned(),
                2,
                "not `naming itself`",
            ),
            (
                format!("machine gw01\nnaming itself\nsession Wan\n{HARDWARE}"),
                3,
                "a network's name",
            ),
            (
                format!("machine gw01\nnaming itself\nsession sixteen-letters1\n{HARDWARE}"),
                3,
                "at most 15 long",
            ),
            (
                format!("machine gw01\nnaming itself\nsession wan\nsession wan\n{HARDWARE}"),
                4,
                "declared twice",
            ),
            (
                // No line of the file says whether the machine takes
                // updates: an installation lays no proof of its version.
                format!("machine gw01\nnaming itself\nupdates\n{HARDWARE}"),
                3,
                "line 1 is not `hardware-minimum`",
            ),
            (
                format!("machine gw01\nnaming itself\nkeyed\nkeyed\n{HARDWARE}"),
                4,
                "line 1 is not `hardware-minimum`",
            ),
            (
                format!("machine gw01\nnaming itself\n{minimum}\n"),
                4,
                "line 2 is not `hardware-recommended`",
            ),
            (
                format!("machine gw01\nnaming itself\n{minimum}\n{minimum}\n"),
                4,
                "line 2 is not `hardware-recommended`",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{}",
                    HARDWARE.replacen("cores 1", "cores 2", 1)
                ),
                3,
                "the recommended level asks less than the minimum",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}acknowledged speed\n"),
                7,
                "not `acknowledged <dimension|rule>`",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged ports\nacknowledged \
                     memory\n"
                ),
                8,
                "each once, in the order",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged ports\nacknowledged \
                     ports\n"
                ),
                8,
                "each once, in the order",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged \
                     processor-vulnerable\nacknowledged processor-vulnerable\n"
                ),
                8,
                "each once, in the order",
            ),
        ] {
            let Err(Unread {
                line: at,
                problem: said,
            }) = read(&text)
            else {
                panic!("{text:?} was read");
            };
            assert_eq!(at, line, "{text:?}: {said}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// What the hardware's rules judge by, `microcode` then `desktop`, each
    /// once and in its order before the boot line, or the file refused at
    /// the line out of it, where the boot line is.
    #[test]
    fn the_rules_lines_are_refused_out_of_their_order_or_twice() {
        for (text, line) in [
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}desktop\nmicrocode\n"),
                8,
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}microcode\ndesktop\ndesktop\n"),
                9,
            ),
        ] {
            let Unread {
                line: at,
                problem: said,
            } = read(&text).expect_err("refused");
            assert_eq!(at, line, "{text:?}: {said}");
            assert!(said.contains("not `boot <disks>`"), "{text:?}: {said}");
        }
    }

    #[test]
    fn the_boot_line_is_refused_missing_misplaced_or_beyond_three_disks() {
        // Requirement: `boot <disks>` after the acknowledged lines, of the
        // levels 1 to 3 alone (Q-508). Technique: partition -- missing, a
        // pool's line in its place, the boundary values 0 and 4. Oracle:
        // the format's specification above.
        for (text, line, problem) in [
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}"),
                7,
                "the file ends where `boot <disks>` is",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}pool data 1 67108864 internal\n"),
                7,
                "not `boot <disks>`",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}boot 4\n"),
                7,
                "the disks 1, 2 or 3",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}boot 0\n"),
                7,
                "the disks 1, 2 or 3",
            ),
            // A count as no writer writes one: a leading nought or sign.
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}boot 02\n"),
                7,
                "the disks 1, 2 or 3",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}boot +2\n"),
                7,
                "the disks 1, 2 or 3",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}boot 4294967297\n"),
                7,
                "the disks 1, 2 or 3",
            ),
            // The acknowledgement before the level, or twice.
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}boot-external\nboot 1\n"),
                7,
                "not `boot <disks>`",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}boot 1\nboot-external\nboot-external\n"
                ),
                9,
                "not `pool",
            ),
        ] {
            let Err(Unread {
                line: at,
                problem: said,
            }) = read(&text)
            else {
                panic!("{text:?} was read");
            };
            assert_eq!(at, line, "{text:?}: {said}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
    }

    #[test]
    fn the_subjects_uses_and_sockets_are_refused_out_of_their_order_or_form() {
        // Requirement: an acknowledged subject, the functions used and the
        // sockets named each in their one place and form (M8.46).
        // Technique: partition -- each line out of its order, twice, of
        // another form or of an unknown word. Oracle: the format's
        // specification above.
        for (text, line, problem) in [
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged \
                     device-without-driver 0000:04:00.0\nacknowledged device-without-driver \
                     0000:03:00.0\n"
                ),
                8,
                "followed by its subjects in the order of their bytes",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged \
                     device-without-driver 0000:03:00.0\nacknowledged processor-vulnerable\n"
                ),
                8,
                "each once, in the order",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged device-without-driver \
                     two words\n"
                ),
                7,
                "one word of printable ASCII",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged memory 0000:03:00.0\n"
                ),
                7,
                "`acknowledged <rule> <subject>`",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}uses sound,wireless\n"),
                7,
                "each once, in that order",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}uses sound,sound\n"),
                7,
                "each once, in that order",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}uses radio\n"),
                7,
                "not `uses <function,...>`",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}uses \n"),
                7,
                "not `uses <function,...>`",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}uses camera\nmicrocode\n"),
                8,
                "not `boot <disks>`",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}socket a\u{e9}\n"),
                7,
                "one word of printable ASCII",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}socket lan0\nsocket lan0\n"),
                8,
                "the socket is declared twice",
            ),
        ] {
            let Err(Unread {
                line: at,
                problem: said,
            }) = read(&text)
            else {
                panic!("{text:?} was read");
            };
            assert_eq!(at, line, "{text:?}: {said}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
    }

    #[test]
    fn the_hardware_record_is_read_whole_or_refused_at_its_line() {
        // Requirement: M8.29 and decision 0099, what the configuration asks
        // read in its one place and form, or nothing installed; the floor is
        // the image's own file's, never this one's. Technique: partition --
        // the record missing, its last line missing, a line out of its
        // order, a floor's line in it. Oracle: the format's specification
        // above and `atomos_hardware::asked`'s.
        let head = "machine gw01\nnaming itself\n";
        let above = "hardware-above 2147483648 148897792\n";
        let cut = HARDWARE.replace(above, "");
        for (text, line, problem) in [
            (head.to_owned(), 3, "line 1 is not `hardware-minimum`"),
            (
                format!("{head}{cut}"),
                6,
                "`hardware-above <bytes> <bytes>`",
            ),
            (
                format!("{head}{cut}hardware-kept 39 0\nhardware-phase 1 1\n{above}"),
                7,
                "each phase before the kept shares",
            ),
            (
                format!(
                    "{head}{cut}hardware-floor boot 0 memory 0 cores 0 disks none nvme 0 ports 0 \
                     capabilities none\n{above}"
                ),
                6,
                "`hardware-above <bytes> <bytes>`",
            ),
        ] {
            let Err(Unread {
                line: at,
                problem: said,
            }) = read(&text)
            else {
                panic!("{text:?} was read");
            };
            assert_eq!(at, line, "{text:?}: {said}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
        // Every kind of the record's lines reads back as written.
        let phased = Declared {
            hardware: Asked {
                phases: vec![InPhase {
                    memory: 12 << 20,
                    copies: 1,
                }],
                kept: vec![atomos_hardware::asked::Kept {
                    parts: std::num::NonZeroU64::MIN.saturating_add(38),
                    least: 0,
                }],
                ..asked()
            },
            ..declared("gw01", Vec::new())
        };
        assert_eq!(read(&phased.written()), Ok(phased));
    }

    #[test]
    fn a_file_whose_first_line_is_not_its_machine_s_is_refused_at_it() {
        // Requirement: the machine's name is the file's first line, once.
        // Technique: partition of the line's wrong forms, and boundary of
        // the name's length (63, one label). Oracle: the format's
        // specification above, and RFC 1123's label.
        for text in [
            "",
            "pool data 1 67108864 internal\n",
            "machine \n",
            "machine Gw01\n",
            "machine -gw01\n",
            "machine gw01-\n",
            "machine gw.01\n",
        ] {
            let Err(Unread { line, problem }) = read(text) else {
                panic!("{text:?} was read");
            };
            assert_eq!(line, 1, "{text:?}");
            assert!(problem.contains("`machine <name>`"), "{text:?}: {problem}");
        }
        // The right line, unended: a file cut short.
        let Err(Unread { line, problem }) = read("machine gw01") else {
            panic!("an unended line was read");
        };
        assert_eq!(
            (line, problem.as_str()),
            (1, "the line is not ended by a line feed")
        );
        let machine = "m".repeat(63);
        let rest = format!("naming itself\n{HARDWARE}boot 1\n");
        assert!(read(&format!("machine {machine}\n{rest}")).is_ok());
        assert!(read(&format!("machine {machine}m\n{rest}")).is_err());
    }

    /// A pool's name, by the one grammar of names.
    fn a_name() -> impl Strategy<Value = String> {
        "[a-z]([a-z0-9-]{0,30}[a-z0-9])?"
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_is_written_reads_back_as_it_was(
            machine in "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?",
            by_its_image in any::<bool>(),
            sessions in prop::collection::btree_set("[a-z]([a-z0-9-]{0,13}[a-z0-9])?", 0..3),
            keyed in any::<bool>(),
            cores in 1..64_u32,
            (copies, phases) in (any::<u32>(), prop::collection::vec((any::<u64>(), any::<u32>()), 0..3)),
            dimensions in prop::collection::btree_set(prop::sample::select(Dimension::ALL.to_vec()), 0..5),
            rules in prop::collection::btree_set(prop::sample::select(RULES.iter().map(Rule::id).collect::<Vec<_>>()), 0..2),
            subjects in prop::collection::btree_set(
                (prop::sample::select(RULES.iter().map(Rule::id).collect::<Vec<_>>()), "[!-~]{1,12}"),
                0..4,
            ),
            microcode in any::<bool>(),
            desktop in any::<bool>(),
            used in any::<[bool; 5]>(),
            sockets in prop::collection::btree_set("[!-~]{1,17}", 0..3),
            boot in prop::sample::select(atomos_hardware::roles::Level::ALL.to_vec()),
            external_boot in any::<bool>(),
            pools in prop::collection::btree_map(
                a_name(),
                (1..=u32::MAX, atomos_pools_model::SMALLEST..=u64::MAX, any::<bool>()),
                0..6,
            ),
        ) {
            // Requirement: the build writes and Setup reads one file, so
            // what one writes the other reads as written. Technique:
            // property -- read inverts written. Oracle: what was written.
            let level = Level { cores, ..Level::default() };
            let declared = Declared {
                naming: if by_its_image { Naming::ByItsImage } else { Naming::Itself },
                sessions: sessions.into_iter().collect(),
                keyed,
                hardware: Asked {
                    minimum: level.clone(),
                    recommended: level,
                    copies,
                    phases: phases
                        .into_iter()
                        .map(|(memory, copies)| InPhase { memory, copies })
                        .collect(),
                    ..asked()
                },
                acknowledged: Acknowledged { dimensions, rules, subjects },
                configuration: Configuration {
                    microcode,
                    desktop,
                    uses: Uses {
                        wireless: used[0],
                        display: used[1],
                        sound: used[2],
                        camera: used[3],
                        bluetooth: used[4],
                    },
                    sockets: sockets.into_iter().collect(),
                },
                boot,
                external_boot,
                ..declared(
                    &machine,
                    pools
                        .into_iter()
                        .map(|(name, (disks, least, external))| pool(&name, disks, least, external))
                        .collect(),
                )
            };
            prop_assert_eq!(read(&declared.written()), Ok(declared));
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(text in ".{0,200}") {
            // Requirement: a reader of a file holds to any input (§7).
            // Technique: property over arbitrary text. Oracle: it returns.
            let _ = read(&text);
        }
    }
}
