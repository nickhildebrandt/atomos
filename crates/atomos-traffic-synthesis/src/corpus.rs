// SPDX-License-Identifier: Apache-2.0

//! The corpus of a rule set (brief item 4): every case of every rule the
//! generator satisfies and every evasion, each a capture and a row of the
//! manifest -- the file, the rule, the case, the verdict expected, the
//! target's policy where the verdict hangs on it, and the seed -- and each
//! rule the generator does not satisfy, by what it does not. The command
//! that writes it into a directory is `cargo xtask intrusion-rules traffic`;
//! this module hands it bytes and text alone, each capture as it is made,
//! so that no more than one rule's captures are held at once.
//!
//! Each rule's cases are drawn from a seed of its own, the corpus's seed
//! mixed with the rule's gid and sid, so that the flows of a rule that
//! tests no flowbit do not move when another rule joins the set. A rule
//! that tests one (`flowbits:isset`, `isnotset`) depends on the set: it is
//! made with the first rule of the set that sets its bit as its partner,
//! and refused, or made without its `unset` near miss, where another rule
//! that sets, unsets or toggles one of its bits would raise on its flow --
//! its flows move when a rule that sets, unsets or toggles a bit it tests
//! joins the set, and only then.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_intrusion_rules::Rule;
use atomos_syscall_process::random::Seeded;
use atomos_tsv::{Form, Unwritable};

use crate::capture::Capture;
use crate::evasion;
use crate::rule::{Unsatisfied, Verdict, synthesise_with};

/// The manifest's form: a row for each capture.
pub const MANIFEST: Form<8> = Form::new([
    "file", "gid", "sid", "rev", "case", "expected", "policy", "seed",
]);

/// The form of the list of rules not satisfied: a row for each.
pub const UNSATISFIED: Form<4> = Form::new(["gid", "sid", "word", "why"]);

/// The gid of every rule the corpus judges: Suricata's rules' own.
const GID: u32 = 1;

/// One capture's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The capture's file name in the corpus's directory.
    pub file: String,
    /// The rule's gid.
    pub gid: u32,
    /// The rule's sid.
    pub sid: u32,
    /// The rule's rev.
    pub rev: u32,
    /// The case's name among the rule's.
    pub case: String,
    /// What an engine is to do with it.
    pub expected: Verdict,
    /// The target's policy where the verdict hangs on it.
    pub policy: Option<&'static str>,
    /// The seed the case was drawn from.
    pub seed: u64,
}

/// A rule the generator does not satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The rule's gid.
    pub gid: u32,
    /// The rule's sid.
    pub sid: u32,
    /// Why.
    pub why: Unsatisfied,
}

/// A rule set's corpus: its rows, its captures handed on as they were
/// made.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Corpus {
    /// Each capture's row, the rules' in the set's order, then the
    /// evasions'.
    pub entries: Vec<Entry>,
    /// The rules not satisfied, in the set's order.
    pub refused: Vec<Refused>,
}

atomos_error::error! {
    /// Why a corpus was not made.
    #[derive(Debug)]
    pub enum Unmade<E: std::error::Error + 'static> {
        /// An evasion's flow was not written.
        Evasions(#[source] evasion::Unwritten),
        /// A capture was not kept: what keeping it failed with.
        Kept(#[source] E),
    }
}

impl<E: std::error::Error + 'static> std::fmt::Display for Unmade<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Evasions(..) => formatter.write_str("the evasions were not written"),
            Self::Kept(..) => formatter.write_str("a capture of the corpus was not kept"),
        }
    }
}

/// The corpus of `rules` and of the evasions, drawn from `seed`: each
/// capture handed to `keep` with its row as it is made, in the order of
/// the rows.
///
/// # Errors
///
/// [`Unmade::Evasions`], where an evasion's flow was not written;
/// [`Unmade::Kept`], with the first error `keep` returned, nothing made
/// after it.
pub fn corpus<E: std::error::Error + 'static>(
    rules: &[Rule],
    seed: u64,
    mut keep: impl FnMut(&Entry, &Capture) -> Result<(), E>,
) -> Result<Corpus, Unmade<E>> {
    let mut corpus = Corpus::default();
    for rule in rules {
        let own = rule_seed(seed, rule);
        match synthesise_with(rule, rules, own) {
            Ok(synthesis) => {
                for case in synthesis.cases() {
                    let entry = Entry {
                        file: format!("{}-{}-{}.pcap", rule.gid, rule.sid, case.name),
                        gid: rule.gid,
                        sid: rule.sid,
                        rev: rule.rev,
                        case: case.name.clone(),
                        expected: case.expected,
                        policy: None,
                        seed: own,
                    };
                    keep(&entry, &case.capture).map_err(Unmade::Kept)?;
                    corpus.entries.push(entry);
                }
            }
            Err(why) => corpus.refused.push(Refused {
                gid: rule.gid,
                sid: rule.sid,
                why,
            }),
        }
    }
    for evasion in evasion::catalogue(seed).map_err(Unmade::Evasions)? {
        let entry = Entry {
            file: format!("evasion-{}.pcap", evasion.name),
            gid: GID,
            sid: evasion.sid,
            rev: 1,
            case: evasion.name.clone(),
            expected: evasion.expected,
            policy: evasion.policy.map(evasion::Policy::word),
            seed,
        };
        keep(&entry, &evasion.capture).map_err(Unmade::Kept)?;
        corpus.entries.push(entry);
    }
    Ok(corpus)
}

/// The seed of `rule`'s cases in a corpus of `seed`: the first draw of a
/// stream seeded by both and the rule's gid and sid.
fn rule_seed(seed: u64, rule: &Rule) -> u64 {
    let identity = (u64::from(rule.gid) << 32) | u64::from(rule.sid);
    Seeded::new(seed ^ identity).draw()
}

impl Corpus {
    /// The manifest: its header, then a row for each capture.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a case's name that no column carries.
    pub fn manifest(&self) -> Result<String, Unwritable> {
        let mut text = String::from(
            "# The corpus of atomos's own traffic generator: each capture, the rule it\n\
             # is judged by, its case, the verdict expected, the target's policy where\n\
             # the verdict hangs on it, and its seed. @generated by\n\
             # `cargo xtask intrusion-rules traffic`. A case named unestablished\n\
             # holds for an engine that takes up no TCP flow in its middle\n\
             # (Suricata's stream.midstream off, as it ships).\n\
             #\n\
             # kind: data\n\
             # columns:\tfile\tgid\tsid\trev\tcase\texpected\tpolicy\tseed\n",
        );
        for entry in &self.entries {
            let (gid, sid, rev, seed) = (
                entry.gid.to_string(),
                entry.sid.to_string(),
                entry.rev.to_string(),
                entry.seed.to_string(),
            );
            text.push_str(&MANIFEST.write([
                &entry.file,
                &gid,
                &sid,
                &rev,
                &entry.case,
                entry.expected.word(),
                entry.policy.unwrap_or("-"),
                &seed,
            ])?);
            text.push('\n');
        }
        Ok(text)
    }

    /// The list of rules not satisfied: its header, then a row for each.
    ///
    /// # Errors
    ///
    /// [`Unwritable`]: a reason that no column carries.
    pub fn unsatisfied(&self) -> Result<String, Unwritable> {
        let mut text = String::from(
            "# The rules atomos's own traffic generator makes no flow for, and why.\n\
             # @generated by `cargo xtask intrusion-rules traffic`.\n\
             #\n\
             # kind: data\n\
             # columns:\tgid\tsid\tword\twhy\n",
        );
        for refused in &self.refused {
            let (gid, sid) = (refused.gid.to_string(), refused.sid.to_string());
            text.push_str(&UNSATISFIED.write([
                &gid,
                &sid,
                &refused.why.word(),
                &refused.why.to_string(),
            ])?);
            text.push('\n');
        }
        Ok(text)
    }

    /// The census of the corpus of `rules`, its set: how many rules were
    /// satisfied and refused, of the cases made and of the evasions; the
    /// rules satisfied and refused by the word of their protocol; and the
    /// rules refused by the word of what refused them -- each list in the
    /// order of its words.
    #[must_use]
    pub fn census(&self, rules: &[Rule]) -> String {
        let refused: BTreeSet<(u32, u32)> = self
            .refused
            .iter()
            .map(|refused| (refused.gid, refused.sid))
            .collect();
        let mut protocols = BTreeMap::<String, (usize, usize)>::new();
        for rule in rules {
            let counted = protocols.entry(rule.protocol.to_string()).or_default();
            if refused.contains(&(rule.gid, rule.sid)) {
                counted.1 += 1;
            } else {
                counted.0 += 1;
            }
        }
        let evasions = self
            .entries
            .iter()
            .filter(|entry| entry.file.starts_with("evasion-"))
            .count();
        let mut cases = BTreeMap::<&str, usize>::new();
        for entry in &self.entries {
            *cases.entry(entry.expected.word()).or_default() += 1;
        }
        let mut words = BTreeMap::<String, usize>::new();
        for refused in &self.refused {
            *words.entry(refused.why.word()).or_default() += 1;
        }
        let mut out = String::from(
            "# The corpus of a rule set: its rules satisfied and refused, its captures,\n\
             # the rules by protocol (satisfied, refused) and the rules refused by the\n\
             # word of what refused them.\n",
        );
        let _ = writeln!(
            out,
            "rules\t{}\nsatisfied\t{}\nrefused\t{}\ncaptures\t{}\nevasions\t{evasions}",
            rules.len(),
            rules.len().saturating_sub(self.refused.len()),
            self.refused.len(),
            self.entries.len(),
        );
        for (verdict, count) in cases {
            let _ = writeln!(out, "expected\t{verdict}\t{count}");
        }
        for (protocol, (satisfied, refused)) in protocols {
            let _ = writeln!(out, "protocol\t{protocol}\t{satisfied}\t{refused}");
        }
        for (word, count) in words {
            let _ = writeln!(out, "refused by\t{word}\t{count}");
        }
        out
    }

    /// How many rules were not satisfied for each word, the most first,
    /// then by the word.
    #[must_use]
    pub fn counts(&self) -> Vec<(String, usize)> {
        let mut counted = BTreeMap::<String, usize>::new();
        for refused in &self.refused {
            *counted.entry(refused.why.word()).or_default() += 1;
        }
        let mut counts: Vec<(String, usize)> = counted.into_iter().collect();
        counts.sort_by(|one, other| other.1.cmp(&one.1).then_with(|| one.0.cmp(&other.0)));
        counts
    }
}

#[cfg(test)]
mod tests {
    //! A small set's corpus and its manifest.

    use std::convert::Infallible;

    use atomos_intrusion_rules::{Classifications, Context, Rule, Variables, rules};

    use super::{Corpus, Entry, MANIFEST, UNSATISFIED, Unmade, corpus};
    use crate::capture::Capture;
    use crate::evasion;
    use crate::rule::Verdict;

    /// The rules `text` writes, read without variables or classes.
    fn set(text: &str) -> Vec<Rule> {
        let context = Context {
            variables: Variables::new(),
            classifications: Classifications::read("").expect("no classification"),
        };
        let read = rules(text, &context);
        assert_eq!(read.refusals, []);
        read.rules.into_iter().map(|carried| carried.rule).collect()
    }

    /// The corpus of `rules` from `seed`, with every capture handed on,
    /// in the order handed.
    fn made(rules: &[Rule], seed: u64) -> (Corpus, Vec<(Entry, Capture)>) {
        let mut kept = Vec::new();
        let corpus = corpus(rules, seed, |entry, capture| {
            kept.push((entry.clone(), capture.clone()));
            Ok::<(), Infallible>(())
        })
        .expect("made");
        (corpus, kept)
    }

    /// The cases of the rule `sid` in the corpus of `rules` from `seed`.
    fn cases_of(rules: &[Rule], sid: u32, seed: u64) -> Vec<(Entry, Capture)> {
        let (_, kept) = made(rules, seed);
        kept.into_iter()
            .filter(|(entry, _)| entry.sid == sid)
            .collect()
    }

    /// Verifies: REQ-IDS-38. Technique: example. Oracle: specification
    /// (the manifest's declared columns, a row for each capture; each rule
    /// satisfied or listed with its word).
    #[test]
    fn a_rule_set_s_corpus_lists_every_capture_and_every_rule_not_satisfied() {
        let set = set("\
alert tcp any any -> any 80 (msg:\"one\"; flow:to_server; content:\"one\"; sid:1000101; rev:2;)
alert tcp any any -> any any (msg:\"two\"; content:\"x\"; pcre:\"/x/\"; sid:1000102; rev:1;)
");
        let (built, kept) = made(&set, 5);
        let entries: Vec<&Entry> = kept.iter().map(|(entry, _)| entry).collect();
        assert_eq!(entries, built.entries.iter().collect::<Vec<_>>());
        assert_eq!(built.refused.len(), 1);
        assert_eq!(built.refused[0].sid, 1_000_102);
        assert_eq!(built.counts(), [("keyword pcre".to_owned(), 1)]);
        let ours: Vec<_> = built
            .entries
            .iter()
            .filter(|entry| entry.sid == 1_000_101)
            .collect();
        assert_eq!(ours[0].case, "positive");
        assert_eq!(ours[0].expected, Verdict::Alert);
        assert_eq!(ours[0].file, "1-1000101-positive.pcap");
        assert_eq!(ours[0].rev, 2);
        assert!(built.entries.iter().any(|entry| entry.policy.is_some()));
        let evasions = evasion::catalogue(5).expect("written").len();
        assert_eq!(built.entries.len(), ours.len() + evasions);
        let manifest = built.manifest().expect("written");
        MANIFEST.declared(&manifest).expect("declared");
        let rows: Vec<_> = MANIFEST
            .rows(&manifest)
            .map(|row| row.expect("a row").values)
            .collect();
        assert_eq!(rows.len(), built.entries.len());
        assert_eq!(rows[0][0], "1-1000101-positive.pcap");
        assert_eq!(rows[0][5], "alert");
        assert_eq!(rows[0][6], "-");
        let files: std::collections::BTreeSet<_> = rows.iter().map(|row| row[0]).collect();
        assert_eq!(files.len(), rows.len(), "every file named once");
        let unsatisfied = built.unsatisfied().expect("written");
        UNSATISFIED.declared(&unsatisfied).expect("declared");
        let rows: Vec<_> = UNSATISFIED
            .rows(&unsatisfied)
            .map(|row| row.expect("a row").values)
            .collect();
        assert_eq!(
            rows,
            [[
                "1",
                "1000102",
                "keyword pcre",
                "the pkt_data buffer is not made: pcre is not made by the generator"
            ]]
        );
        // A rule's cases do not move when another rule joins the set.
        assert_eq!(
            cases_of(&set[..1], 1_000_101, 5),
            cases_of(&set, 1_000_101, 5)
        );
        // The census counts the rules by protocol and by word.
        let census = built.census(&set);
        assert!(
            census.contains("\nrules\t2\nsatisfied\t1\nrefused\t1\n"),
            "{census}"
        );
        assert!(census.contains("\nprotocol\ttcp\t1\t1\n"), "{census}");
        assert!(
            census.ends_with("\nrefused by\tkeyword pcre\t1\n"),
            "{census}"
        );
        assert!(
            census.contains(&format!("\nevasions\t{evasions}\n")),
            "{census}"
        );
    }

    /// Verifies: REQ-IDS-38. Technique: partition. Oracle: specification
    /// (Suricata 8, "Flow Keywords", flowbits): a rule that tests a bit is
    /// made with the set's rule that sets it, so its cases move when a rule
    /// that unsets the bit and may raise on its flow joins the set, and not
    /// when a rule of other bits joins.
    #[test]
    fn a_tested_rule_s_cases_move_only_with_a_rule_of_its_bits() {
        let base = "\
alert tcp any 4444 -> any any (msg:\"hello\"; flow:established,to_client; content:\"HELLO\"; startswith; flowbits:set,atomos.hello; flowbits:noalert; sid:1000110; rev:1;)
alert tcp any any -> any 4444 (msg:\"beacon\"; flow:established,to_server; flowbits:isset,atomos.hello; content:\"beacon\"; sid:1000111; rev:1;)
";
        let alone = cases_of(&set(base), 1_000_111, 8);
        assert_ne!(alone.len(), 0);
        let other_bits = format!(
            "{base}alert tcp any any -> any 4444 (msg:\"other\"; flow:established,to_server; content:\"beacon\"; flowbits:unset,atomos.other; sid:1000112; rev:1;)\n"
        );
        assert_eq!(cases_of(&set(&other_bits), 1_000_111, 8), alone);
        let clearing = format!(
            "{base}alert tcp any any -> any 4444 (msg:\"clear\"; flow:established,to_server; content:\"beacon\"; flowbits:unset,atomos.hello; sid:1000113; rev:1;)\n"
        );
        let (cleared, _) = made(&set(&clearing), 8);
        assert!(cleared.entries.iter().all(|entry| entry.sid != 1_000_111));
        assert!(
            cleared
                .refused
                .iter()
                .any(|refused| refused.sid == 1_000_111),
            "{:?}",
            cleared.refused
        );
    }

    /// Verifies: REQ-IDS-38. Technique: example. Oracle: specification
    /// (the corpus hands each capture on as it is made): the first error
    /// of the one keeping them ends the corpus, nothing made after it.
    #[test]
    fn a_capture_not_kept_ends_the_corpus() {
        let set = set(
            "alert tcp any any -> any 80 (msg:\"one\"; flow:to_server; content:\"one\"; sid:1000120; rev:1;)\n",
        );
        let mut handed = 0;
        let refused = corpus(&set, 2, |_, _| {
            handed += 1;
            Err(std::io::Error::other("full"))
        })
        .expect_err("not kept");
        assert!(matches!(refused, Unmade::Kept(_)), "{refused:?}");
        assert_eq!(handed, 1);
    }
}
