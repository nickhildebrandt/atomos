// SPDX-License-Identifier: Apache-2.0

//! A plan's text, its one way of being written, and its reader (decision
//! 0359): what is signed with the version, what the executor of a
//! Management Server takes the plan's steps from (M16.7), and what a
//! person resuming a halted rollout continues (Q-385).
//!
//! Lines of a key and its values, one machine three lines; every value in
//! one spelling alone, so that a plan read is written again byte for byte:
//!
//! ```text
//! atomos wave plan
//! version 20261225t0600z
//! change patch
//! profile normal
//! deadline restart_within
//! arrival 3600
//! halts fell-back claim-fails unseen missed-arrival late-restart unplanned-version
//! wave 1 canary window 86400
//! machine desk-1 runs 20261201t0000z image desks site berlin cluster - roles desktop presence in-use plane no
//! vendor LENOVO
//! product 21HM0042GE
//! ```
//!
//! then the further waves, a line `already` and the machines that run the
//! version, and for each reason a machine is left for a later plan, in
//! their order, a line `left newer`, `left absent`, `left uncovered` or
//! `left quorum` and those it leaves, each where it names one.
//!
//! What a plan derives, its reader holds it to as [`crate::plan::plan`]
//! derives it: the arrival is the one arrival, a wave's window the
//! profile's for the change, or the longest for a firmware wave, and there
//! is a wave at least.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::fleet::{Change, Member, Model};
use crate::plan::{Left, LeftOut, Stage, Wave, WavePlan, model_text};
use crate::profile::{ARRIVAL, Profile};
use crate::rollout::Kind;

/// The first line of every plan: the format's name.
pub const FIRST_LINE: &str = "atomos wave plan";

atomos_error::error! {
    /// Why a plan's text does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Not text.
        #[error("the plan is not text")]
        Text,
        /// A line that is not the one expected there.
        #[error("line {line} of the plan is not {expected}")]
        Line {
            /// Its number, from one.
            line: usize,
            /// What was expected there.
            expected: &'static str,
        },
    }
}

impl WavePlan {
    /// Its text, in its one way of being written.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{FIRST_LINE}\nversion {}\nchange {}\nprofile {}\ndeadline {}\narrival {}\nhalts {}\n",
            self.version,
            self.change.word(),
            self.profile.word(),
            self.profile.deadline().word(),
            self.arrival,
            Kind::WORDS.join(" "),
        );
        for (index, wave) in self.waves.iter().enumerate() {
            let stage = match &wave.stage {
                Stage::Canary => "canary".to_owned(),
                Stage::Site(site) => format!("site {site}"),
                Stage::Plane => "plane".to_owned(),
            };
            let _ = writeln!(text, "wave {} {stage} window {}", index + 1, wave.window);
            for member in &wave.machines {
                written(&mut text, member);
            }
        }
        if !self.already.is_empty() {
            let _ = writeln!(text, "already");
            for member in &self.already {
                written(&mut text, member);
            }
        }
        let mut heading = None;
        for left in &self.left {
            if heading != Some(left.why) {
                let _ = writeln!(text, "left {}", left.why.word());
                heading = Some(left.why);
            }
            written(&mut text, &left.member);
        }
        text
    }
}

/// `member`'s three lines, onto `text`.
fn written(text: &mut String, member: &Member) {
    let roles = if member.roles.is_empty() {
        "-".to_owned()
    } else {
        member.roles.iter().cloned().collect::<Vec<_>>().join(",")
    };
    let _ = writeln!(
        text,
        "machine {} runs {} image {} site {} cluster {} roles {roles} presence {} plane {}\n\
         vendor {}\nproduct {}",
        member.machine,
        member.runs,
        member.image,
        member.site,
        member.cluster.as_deref().unwrap_or("-"),
        member.presence.word(),
        if member.plane { "yes" } else { "no" },
        member.model.vendor,
        member.model.product,
    );
}

/// The lines of a plan, read one after the other.
pub(crate) struct Lines<'a> {
    /// Every line, each with its newline.
    pub(crate) lines: Vec<&'a str>,
    /// The number of the next, from one.
    pub(crate) next: usize,
}

impl<'a> Lines<'a> {
    /// The next line, whole, if there is one.
    pub(crate) fn peek(&self) -> Option<&'a str> {
        self.lines
            .get(self.next - 1)
            .and_then(|line| line.strip_suffix('\n'))
    }

    /// The refusal of the next line as not `expected`.
    pub(crate) fn refused(&self, expected: &'static str) -> Error {
        Error::Line {
            line: self.next,
            expected,
        }
    }

    /// The next line's words after `key`, taken: refused as not `expected`
    /// where it does not begin with `key` and a space.
    pub(crate) fn after(&mut self, key: &str, expected: &'static str) -> Result<&'a str, Error> {
        let rest = self
            .peek()
            .and_then(|line| line.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or_else(|| self.refused(expected))?;
        self.next += 1;
        Ok(rest)
    }

    /// The next line, whole, taken: refused as not `expected` where there
    /// is none.
    pub(crate) fn take(&mut self, expected: &'static str) -> Result<&'a str, Error> {
        let line = self.peek().ok_or_else(|| self.refused(expected))?;
        self.next += 1;
        Ok(line)
    }

    /// Whether the next line is `line` alone: taken where it is.
    pub(crate) fn exactly(&mut self, line: &str) -> bool {
        let is = self.peek() == Some(line);
        if is {
            self.next += 1;
        }
        is
    }
}

/// A count of seconds in its one spelling, without a sign or leading zero.
pub(crate) fn seconds(text: &str) -> Option<u64> {
    text.parse::<u64>()
        .ok()
        .filter(|value| value.to_string() == text)
}

/// A name a project gives, by the project's one name rule, DNS's (decision
/// 0271).
pub(crate) fn name(text: &str) -> Option<String> {
    atomos_dns::name::is_name(text, atomos_dns::name::LONGEST_LABEL).then(|| text.to_owned())
}

/// A version.
pub(crate) fn version(text: &str) -> Option<String> {
    atomos_update_interface::is_version(text).then(|| text.to_owned())
}

/// A machine's three lines.
fn member(lines: &mut Lines<'_>) -> Result<Member, Error> {
    const EXPECTED: &str = "a machine, `machine <name> runs <version> image <image> site \
                            <site> cluster <cluster or -> roles <roles or -> presence \
                            <presence> plane <yes or no>`";
    let refused = lines.refused(EXPECTED);
    let words: Vec<&str> = lines.after("machine", EXPECTED)?.split(' ').collect();
    let [
        machine,
        "runs",
        runs,
        "image",
        image,
        "site",
        site,
        "cluster",
        cluster,
        "roles",
        roles,
        "presence",
        presence,
        "plane",
        plane,
    ] = words.as_slice()
    else {
        return Err(refused);
    };
    let cluster = match *cluster {
        "-" => None,
        cluster => Some(name(cluster).ok_or_else(|| refused.clone())?),
    };
    let roles = match *roles {
        "-" => BTreeSet::new(),
        roles => {
            let listed: Vec<String> = roles
                .split(',')
                .map(|role| name(role).ok_or_else(|| refused.clone()))
                .collect::<Result<_, _>>()?;
            let set: BTreeSet<String> = listed.iter().cloned().collect();
            // In order, each once: the one spelling of a set.
            if set.iter().ne(listed.iter()) {
                return Err(refused);
            }
            set
        }
    };
    let plane = match *plane {
        "yes" => true,
        "no" => false,
        _ => return Err(refused),
    };
    let member = Member {
        machine: name(machine).ok_or_else(|| refused.clone())?,
        runs: version(runs).ok_or_else(|| refused.clone())?,
        image: name(image).ok_or_else(|| refused.clone())?,
        site: name(site).ok_or_else(|| refused.clone())?,
        cluster,
        roles,
        presence: presence.parse().map_err(|_| refused.clone())?,
        plane,
        model: Model {
            vendor: String::new(),
            product: String::new(),
        },
    };
    let model_line = |lines: &mut Lines<'_>, key: &str, expected: &'static str| {
        let refused = lines.refused(expected);
        lines
            .after(key, expected)
            .ok()
            .filter(|text| model_text(text))
            .map(str::to_owned)
            .ok_or(refused)
    };
    let vendor = model_line(lines, "vendor", "the model's vendor, `vendor <text>`")?;
    let product = model_line(lines, "product", "the model's product, `product <text>`")?;
    Ok(Member {
        model: Model { vendor, product },
        ..member
    })
}

/// The machines under a heading: one at least, each named once in the
/// whole plan.
fn members(lines: &mut Lines<'_>, named: &mut BTreeSet<String>) -> Result<Vec<Member>, Error> {
    let mut members = Vec::new();
    while lines
        .peek()
        .is_some_and(|line| line.starts_with("machine "))
        || members.is_empty()
    {
        let refused = lines.refused("a machine named once in the plan");
        let member = member(lines)?;
        if !named.insert(member.machine.clone()) {
            return Err(refused);
        }
        members.push(member);
    }
    Ok(members)
}

/// The wave the line numbered `number` heads, without its machines.
fn wave(
    lines: &mut Lines<'_>,
    number: usize,
    windows: [u64; 2],
) -> Result<Option<(Stage, u64)>, Error> {
    const EXPECTED: &str = "the next wave, `wave <number> canary|site <site>|plane window \
                            <seconds>`, its window the profile's for the change or for firmware";
    if !lines.peek().is_some_and(|line| line.starts_with("wave ")) {
        return Ok(None);
    }
    let refused = lines.refused(EXPECTED);
    let words: Vec<&str> = lines.after("wave", EXPECTED)?.split(' ').collect();
    let (counted, stage, window) = match words.as_slice() {
        [counted, "canary", "window", window] => (counted, Stage::Canary, window),
        [counted, "plane", "window", window] => (counted, Stage::Plane, window),
        [counted, "site", site, "window", window] => (
            counted,
            Stage::Site(name(site).ok_or_else(|| refused.clone())?),
            window,
        ),
        _ => return Err(refused),
    };
    if seconds(counted) != u64::try_from(number).ok() {
        return Err(refused);
    }
    let window = seconds(window)
        .filter(|window| windows.contains(window))
        .ok_or(refused)?;
    Ok(Some((stage, window)))
}

/// The plan `bytes` hold.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written, in order, and nothing after them: a plan read is written again
/// byte for byte by [`WavePlan::text`].
pub fn read(bytes: &[u8]) -> Result<WavePlan, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let mut lines = Lines {
        lines: text.split_inclusive('\n').collect(),
        next: 1,
    };
    if !lines.exactly(FIRST_LINE) {
        return Err(lines.refused("the format's name, `atomos wave plan`"));
    }
    let refused = lines.refused("the version, `version <moment>`");
    let version =
        version(lines.after("version", "the version, `version <moment>`")?).ok_or(refused)?;
    let refused = lines.refused("what it changes, `change patch` or `change release`");
    let change: Change = lines
        .after("change", "what it changes")?
        .parse()
        .map_err(|_| refused)?;
    let refused = lines.refused("the profile, `profile normal` or `profile emergency`");
    let profile: Profile = lines
        .after("profile", "the profile")?
        .parse()
        .map_err(|_| refused)?;
    if !lines.exactly(&format!("deadline {}", profile.deadline().word())) {
        return Err(lines.refused("the deadline the profile signs the version with"));
    }
    if !lines.exactly(&format!("arrival {ARRIVAL}")) {
        return Err(lines.refused("the time a machine is given to arrive, `arrival 3600`"));
    }
    if !lines.exactly(&format!("halts {}", Kind::WORDS.join(" "))) {
        return Err(lines.refused("what halts a rollout, every kind of deviation"));
    }
    let mut named = BTreeSet::new();
    let mut waves = Vec::new();
    let windows = [profile.window(change, false), profile.window(change, true)];
    while let Some((stage, window)) = wave(&mut lines, waves.len() + 1, windows)? {
        let machines = members(&mut lines, &mut named)?;
        waves.push(Wave {
            stage,
            window,
            machines,
        });
    }
    if waves.is_empty() {
        return Err(lines.refused("the first wave, `wave 1 ...`: a plan pushes to a machine"));
    }
    let already = if lines.exactly("already") {
        members(&mut lines, &mut named)?
    } else {
        Vec::new()
    };
    let mut left = Vec::new();
    for why in Left::ALL {
        if lines.exactly(&format!("left {}", why.word())) {
            let members = members(&mut lines, &mut named)?;
            left.extend(members.into_iter().map(|member| LeftOut { why, member }));
        }
    }
    if lines.next <= lines.lines.len() {
        return Err(lines.refused("the plan's end"));
    }
    Ok(WavePlan {
        version,
        change,
        profile,
        arrival: ARRIVAL,
        waves,
        already,
        left,
    })
}
