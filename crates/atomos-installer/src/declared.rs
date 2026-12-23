// SPDX-License-Identifier: Apache-2.0

//! What an image declares its installation is held to and lays out
//! (roadmap M8.29): the machine it is of and who names it, the networks its
//! settings may carry as PPPoE sessions alone, whether a manifest proves
//! its version, what its configuration asks of the machine's hardware and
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
//! updates
//! sealed
//! hardware-minimum boot <bytes> memory <bytes> cores <count> disks <bytes,...> nvme <bytes> ports <count> capabilities <word,...>
//! hardware-recommended boot <bytes> memory <bytes> cores <count> disks <bytes,...> nvme <bytes> ports <count> capabilities <word,...>
//! hardware-floor boot <bytes> memory <bytes> cores <count> disks <bytes,...> nvme <bytes> ports <count> capabilities <word,...>
//! acknowledged <dimension>
//! pool <name> <disks> <least> <internal|external>
//! ```
//!
//! - the machine's `<name>`: the configuration's, which names the
//!   installation's disks and what is said of it where its settings name no
//!   machine -- a class's device's -- one label of lower-case letters,
//!   digits and hyphens, neither first nor last a hyphen, at most 63 long;
//! - `naming`: who names the machine (`atomos_settings::Naming`) -- a
//!   single machine its settings, `itself`; a class's device its image,
//!   `by-its-image`, and its settings name nothing;
//! - a `session` line for each network the configuration addresses by
//!   PPPoE, in its order, none twice: the networks a socket may carry
//!   tagged with no network untagged beside them (Q-121), which only the
//!   image says;
//! - `updates` where the machine takes updates: its version is installed
//!   only with the manifest that proves it (decision 0078), signed by an
//!   administrator the image lists;
//! - `sealed` where the machine's vault is opened by its TPM, which atomos
//!   Setup alone seals there as it installs the machine (decision 0258)
//!   and does not seal yet (roadmap M8.30): no installation writes its
//!   disks until it does, as no command of the build PC does;
//! - the two lines of what the configuration asks of the machine's
//!   hardware, as a manifest carries them
//!   ([`atomos_hardware::requirements`]) -- every part's need but the boot
//!   image's, which follows from the UKI the image is installed with
//!   ([`atomos_hardware::requirements::with_the_boot_image`]);
//! - `hardware-floor`, what the configuration holds the machine to at
//!   least whatever its parts ask, in a level's words
//!   ([`atomos_hardware::requirements::floor`]): raised to once the boot
//!   image's share is added, never added to (Q-513) -- every word nought
//!   and every list `none` where it is held to none;
//! - an `acknowledged` line for each dimension in which the configuration
//!   acknowledges a machine below the recommended level, by its word
//!   ([`atomos_hardware::judged::Dimension::word`]), in the order of
//!   [`atomos_hardware::judged::Dimension::ALL`], none twice;
//! - a `pool` line for each pool, in the order the configuration declares
//!   them: its `<name>`, by the one grammar of the configuration's names --
//!   lower-case letters, digits and hyphens, a letter first and no hyphen
//!   last -- and at most [`atomos_pools::LONGEST_POOL`] long; `<disks>`, how
//!   many disks the machine creates it on, from one, in decimal without a
//!   leading nought; `<least>`, the fewest bytes a member's partition may
//!   have, in decimal -- on the state pool, room for what it reserves
//!   (Q-287) -- never under [`atomos_pools::SMALLEST`]; and `internal` where
//!   every member is on a disk fixed in the machine, `external` where the
//!   pool's configuration says `external: true`.
//!
//! Anything else -- another word, a field more or fewer, a line out of its
//! order or twice where it is once, a pool or a network twice, a line not
//! ended -- is refused, naming its line: a file that does not read installs
//! nothing.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_hardware::judged::Dimension;
use atomos_hardware::requirements::{Level, Requirements};
use atomos_settings::Naming;

/// Where every image carries what it declares, under its root.
pub const FILE: &str = "/usr/lib/atomos/installation";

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
    /// Whether the machine takes updates, and its version is installed
    /// only with the manifest that proves it.
    pub updates: bool,
    /// Whether the machine's vault is opened by its TPM, sealed there by
    /// atomos Setup alone.
    pub sealed: bool,
    /// What the configuration asks of the machine's hardware, the boot
    /// image's share aside.
    pub hardware: Requirements,
    /// What the configuration holds the machine to at least, whatever its
    /// parts ask: raised to once the boot image's share is added.
    pub floor: Level,
    /// The dimensions in which the configuration acknowledges a machine
    /// below the recommended level.
    pub acknowledged: BTreeSet<Dimension>,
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
        if self.updates {
            out.push_str("updates\n");
        }
        if self.sealed {
            out.push_str("sealed\n");
        }
        out.push_str(&self.hardware.lines());
        out.push_str(&self.floor.floor_line());
        for dimension in &self.acknowledged {
            let _ = writeln!(out, "acknowledged {}", dimension.word());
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
    let updates = lines.peek() == Some("updates");
    if updates {
        lines.next()?;
    }
    let sealed = lines.peek() == Some("sealed");
    if sealed {
        lines.next()?;
    }
    let hardware = hardware(&mut lines)?;
    let floor = lines.expected("`hardware-floor ...`").and_then(|line| {
        atomos_hardware::requirements::floor(line).ok_or_else(|| {
            lines.refused(
                "not `hardware-floor boot <bytes> memory <bytes> cores <count> disks \
                 <bytes,...> nvme <bytes> ports <count> capabilities <word,...>`, each in its one \
                 way of being written",
            )
        })
    })?;
    let mut acknowledged = BTreeSet::new();
    while let Some(word) = lines
        .peek()
        .and_then(|line| line.strip_prefix("acknowledged "))
    {
        lines.next()?;
        let dimension = Dimension::named(word).ok_or_else(|| {
            lines.refused(
                "not `acknowledged <dimension>`: memory, processors, capabilities, disks or ports",
            )
        })?;
        if acknowledged.last().is_some_and(|last| *last >= dimension) {
            return Err(lines.refused(
                "the dimensions acknowledged are each once, in the order memory, processors, \
                 capabilities, disks, ports",
            ));
        }
        acknowledged.insert(dimension);
    }
    let pools = pools(&mut lines)?;
    Ok(Declared {
        machine,
        naming,
        sessions,
        updates,
        sealed,
        hardware,
        floor,
        acknowledged,
        pools,
    })
}

/// The two lines of the hardware the configuration asks for.
///
/// # Errors
///
/// Either line missing or not as a manifest writes it, naming it.
fn hardware(lines: &mut Lines<'_>) -> Result<Requirements, Unread> {
    let minimum = lines.expected("`hardware-minimum ...`")?;
    let first = lines.line;
    let recommended = lines.expected("`hardware-recommended ...`")?;
    atomos_hardware::requirements::read(&format!("{minimum}\n{recommended}\n")).map_err(|error| {
        let line = match &error {
            atomos_hardware::requirements::Error::Line { line, .. } => first - 1 + line,
            _ => first + 1,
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
            .filter(|least| *least >= atomos_pools::SMALLEST)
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
    name.len() <= atomos_pools::LONGEST_POOL && by_the_grammar(name)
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
    use std::collections::BTreeSet;

    use atomos_hardware::judged::Dimension;
    use atomos_hardware::requirements::{Level, Requirements};
    use atomos_settings::Naming;
    use proptest::prelude::*;

    use super::{Declared, Pool, Unread, read};

    /// The hardware's two lines of [`asked`], and the line of no floor.
    pub(crate) const HARDWARE: &str = "hardware-minimum boot 0 memory 0 cores 1 disks \
                                       20000000000 nvme 0 ports 0 capabilities \
                                       none\nhardware-recommended boot 0 memory 0 cores 1 disks \
                                       20000000000 nvme 0 ports 0 capabilities \
                                       none\nhardware-floor boot 0 memory 0 cores 0 disks none \
                                       nvme 0 ports 0 capabilities none\n";

    /// What a bare configuration asks, the boot image's share aside: a
    /// processor and a boot disk.
    pub(crate) fn asked() -> Requirements {
        let level = Level {
            cores: 1,
            disks: vec![20_000_000_000],
            ..Level::default()
        };
        Requirements::new(&level, &level)
    }

    /// A single machine `machine` that takes no updates, acknowledges
    /// nothing and asks what [`asked`] asks, of `pools`.
    pub(crate) fn declared(machine: &str, pools: Vec<Pool>) -> Declared {
        Declared {
            machine: machine.to_owned(),
            naming: Naming::Itself,
            sessions: Vec::new(),
            updates: false,
            sealed: false,
            hardware: asked(),
            floor: Level::default(),
            acknowledged: BTreeSet::new(),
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
            updates: true,
            sealed: true,
            acknowledged: [Dimension::Ports, Dimension::Memory].into(),
            ..declared(
                "gw01",
                vec![
                    pool("state", 2, 21_474_836_480, false),
                    pool("backup", 1, 536_870_912, true),
                ],
            )
        };
        let text = format!(
            "machine gw01\nnaming by-its-image\nsession wan\nsession wan2\nupdates\nsealed\n{HARDWARE}\
             acknowledged memory\nacknowledged ports\npool state 2 21474836480 internal\npool \
             backup 1 536870912 external\n"
        );
        assert_eq!(declared.written(), text);
        assert_eq!(read(&text), Ok(declared.clone()));
        assert_eq!(declared.pool("backup"), Some(&declared.pools[1]));
        assert_eq!(declared.pool("nothing"), None);
        // A single machine without a pool, a session, updates or an
        // acknowledgement: its name, its naming and the hardware alone.
        let alone = super::tests::declared("box", Vec::new());
        let text = format!("machine box\nnaming itself\n{HARDWARE}");
        assert_eq!(alone.written(), text);
        assert_eq!(read(&text), Ok(alone));
    }

    #[test]
    fn a_line_not_as_the_file_is_written_is_refused_naming_it() {
        // Requirement: a file that does not read installs nothing. Technique:
        // partition of each field's wrong forms, and boundary of the least
        // (64 MiB) and of the pool's name's length (32). Oracle: the
        // format's specification above.
        let head = format!("machine gw01\nnaming itself\n{HARDWARE}");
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
            assert_eq!(line, 6, "{text:?}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
        let twice = read(&format!("{good}pool data 1 67108864 internal\n"));
        assert!(
            matches!(&twice, Err(Unread { line: 7, problem }) if problem.contains("declared twice")),
            "{twice:?}"
        );
        let longest = "a".repeat(32);
        assert!(read(&format!("{head}pool {longest} 1 67108864 internal\n")).is_ok());
        assert!(read(&format!("{head}pool {longest}a 1 67108864 internal\n")).is_err());
        let said = read(&format!("{head}pool data\n"))
            .expect_err("short")
            .to_string();
        assert!(
            said.starts_with("/usr/lib/atomos/installation, line 6: "),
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
                format!("machine gw01\nnaming itself\nupdates\nupdates\n{HARDWARE}"),
                4,
                "line 1 of the requirements",
            ),
            (
                format!("machine gw01\nnaming itself\nsealed\nupdates\n{HARDWARE}"),
                4,
                "line 1 of the requirements",
            ),
            (
                format!("machine gw01\nnaming itself\nsealed\nsealed\n{HARDWARE}"),
                4,
                "line 1 of the requirements",
            ),
            (
                format!("machine gw01\nnaming itself\n{minimum}\n"),
                4,
                "the file ends where `hardware-recommended",
            ),
            (
                format!("machine gw01\nnaming itself\n{minimum}\n{minimum}\n"),
                4,
                "line 2 of the requirements",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{}\n{}\n",
                    minimum.replace("cores 1", "cores 2"),
                    HARDWARE.lines().nth(1).expect("the recommended line")
                ),
                4,
                "the recommended requirements ask less than the minimum",
            ),
            (
                format!("machine gw01\nnaming itself\n{HARDWARE}acknowledged speed\n"),
                6,
                "not `acknowledged <dimension>`",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged ports\nacknowledged \
                     memory\n"
                ),
                7,
                "each once, in the order",
            ),
            (
                format!(
                    "machine gw01\nnaming itself\n{HARDWARE}acknowledged ports\nacknowledged \
                     ports\n"
                ),
                7,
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

    #[test]
    fn the_floor_s_line_is_refused_missing_or_not_as_a_level_is_written() {
        // Requirement: Q-513, the floor the machine is held to read in its
        // one place and form, or nothing installed. Technique: partition --
        // the line missing, another line in its place, a level's line under
        // another key, a level that does not read. Oracle: the format's
        // specification above.
        let minimum = HARDWARE.lines().next().unwrap_or_default();
        let recommended = HARDWARE.lines().nth(1).unwrap_or_default();
        let head = format!("machine gw01\nnaming itself\n{minimum}\n{recommended}\n");
        for (text, problem) in [
            (head.clone(), "the file ends where `hardware-floor"),
            (
                format!("{head}acknowledged memory\n"),
                "not `hardware-floor",
            ),
            (format!("{head}{minimum}\n"), "not `hardware-floor"),
            (
                format!(
                    "{head}hardware-floor boot 1 memory 0 cores 0 disks none nvme 0 ports 0 \
                     capabilities none\n"
                ),
                "not `hardware-floor",
            ),
        ] {
            let Err(Unread {
                line,
                problem: said,
            }) = read(&text)
            else {
                panic!("{text:?} was read");
            };
            assert_eq!(line, 5, "{text:?}: {said}");
            assert!(said.contains(problem), "{text:?}: {said}");
        }
        let floor = Level {
            memory: 16 << 30,
            nvme: 256_000_000_000,
            ..Level::default()
        };
        let floored = Declared {
            floor: floor.clone(),
            ..declared("gw01", Vec::new())
        };
        assert_eq!(read(&floored.written()).map(|read| read.floor), Ok(floor));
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
        let rest = format!("naming itself\n{HARDWARE}");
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
            updates in any::<bool>(),
            sealed in any::<bool>(),
            cores in 1..64_u32,
            (floor_memory, floor_nvme) in (any::<u64>(), any::<u64>()),
            acknowledged in prop::collection::btree_set(prop::sample::select(Dimension::ALL.to_vec()), 0..5),
            pools in prop::collection::btree_map(
                a_name(),
                (1..=u32::MAX, atomos_pools::SMALLEST..=u64::MAX, any::<bool>()),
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
                updates,
                sealed,
                hardware: Requirements::new(&level, &level),
                floor: Level { memory: floor_memory, nvme: floor_nvme, ..Level::default() },
                acknowledged,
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
