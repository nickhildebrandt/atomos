// SPDX-License-Identifier: Apache-2.0

//! A CVSS score from its vector: the Common Vulnerability Scoring System's
//! versions 3.0, 3.1 and 4.0, as FIRST specifies them.
//!
//! NVD scores what it assesses itself; a record of OSV gives a vector alone
//! (`severity`, of type `CVSS_V3` or `CVSS_V4`), and a vector is what a
//! score is computed from -- so that GitHub's assessment of a crate's
//! vulnerability, given as its vector, rates the finding as a CVSS score does
//! (decision 0287).
//!
//! - **Version 3.x** gives its base score: the specification's formulae of
//!   the eight base metrics (CVSS 3.1, section 7.1), rounded up as version
//!   3.1 rounds up -- by five decimals first, free of floating point's
//!   errors (its Appendix A); version 3.0's formulae are the same. Temporal
//!   and environmental metrics are read and held to their values, and
//!   change no base score.
//! - **Version 4.0** gives the score of every metric its vector gives: base,
//!   threat and environmental (section 8), by the specification's
//!   MacroVectors -- six equivalence classes, each vector of one scored as
//!   the class's score less the mean of its proportional distance from the
//!   class's most severe vectors -- as FIRST's reference implementation
//!   computes it, but in whole numbers: every quantity of it is of tenths,
//!   so the score is exact, and rounded half up as the specification
//!   rounds it. The reference computes in floating point and rounds a few
//!   scores a tenth low -- 5.65 as 5.6, its float a hair below; Red Hat's
//!   implementation, its co-author's, corrects that, and is what the scores
//!   are held to. Supplemental metrics are read, and score nothing.
//!
//! A vector names its version first (`CVSS:3.1/`), then each metric once,
//! `name:value`, in any order -- the score does not depend on it -- every
//! base metric of its version among them. Anything else is refused
//! ([`Error`]).

/// A vector's score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scored {
    /// The version of CVSS the vector is of: `3.0`, `3.1`, `4.0`.
    pub version: &'static str,
    /// Its score, in tenths: 98 is 9.8.
    pub score: u8,
}

atomos_error::error! {
    /// Why a vector gives no score.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It does not begin with a version of CVSS scored here.
        #[error("`{0}` is no CVSS vector of version 3.0, 3.1 or 4.0")]
        Version(String),
        /// A part of it is no metric of its version.
        #[error("the vector names `{0}`, which is no metric of its version")]
        Metric(String),
        /// A metric's value is none of the metric's.
        #[error("the vector gives {metric} the value `{value}`, which is none of its values")]
        Value {
            /// The metric.
            metric: &'static str,
            /// The value given.
            value: String,
        },
        /// A metric is given twice.
        #[error("the vector gives {0} twice")]
        Repeated(&'static str),
        /// A base metric is not given.
        #[error("the vector gives no {0}, which every vector of its version gives")]
        Missing(&'static str),
    }
}

/// The score of `vector`.
///
/// # Errors
///
/// [`Error`], for a vector of no version scored here, or one that is not of
/// its version's metrics and values.
pub fn scored(vector: &str) -> Result<Scored, Error> {
    let (version, metrics) = vector
        .split_once('/')
        .ok_or_else(|| Error::Version(vector.to_owned()))?;
    match version {
        "CVSS:3.0" => Ok(Scored {
            version: "3.0",
            score: three(&Given::of(metrics, &THREE, THREE_BASE)?),
        }),
        "CVSS:3.1" => Ok(Scored {
            version: "3.1",
            score: three(&Given::of(metrics, &THREE, THREE_BASE)?),
        }),
        "CVSS:4.0" => Ok(Scored {
            version: "4.0",
            score: Given::of(metrics, &FOUR, FOUR_BASE)?.four(),
        }),
        _ => Err(Error::Version(version.to_owned())),
    }
}

/// A version's metrics, each with its values, its base metrics first.
type Metrics = [(&'static str, &'static [&'static str])];

/// The metrics of version 3.x: base, temporal, environmental.
const THREE: [(&str, &[&str]); 22] = [
    ("AV", &["N", "A", "L", "P"]),
    ("AC", &["L", "H"]),
    ("PR", &["N", "L", "H"]),
    ("UI", &["N", "R"]),
    ("S", &["U", "C"]),
    ("C", &["H", "L", "N"]),
    ("I", &["H", "L", "N"]),
    ("A", &["H", "L", "N"]),
    ("E", &["X", "U", "P", "F", "H"]),
    ("RL", &["X", "O", "T", "W", "U"]),
    ("RC", &["X", "U", "R", "C"]),
    ("CR", &["X", "L", "M", "H"]),
    ("IR", &["X", "L", "M", "H"]),
    ("AR", &["X", "L", "M", "H"]),
    ("MAV", &["X", "N", "A", "L", "P"]),
    ("MAC", &["X", "L", "H"]),
    ("MPR", &["X", "N", "L", "H"]),
    ("MUI", &["X", "N", "R"]),
    ("MS", &["X", "U", "C"]),
    ("MC", &["X", "N", "L", "H"]),
    ("MI", &["X", "N", "L", "H"]),
    ("MA", &["X", "N", "L", "H"]),
];

/// How many of [`THREE`]'s metrics are base metrics.
const THREE_BASE: usize = 8;

/// The metrics of version 4.0: base, threat, environmental, supplemental.
const FOUR: [(&str, &[&str]); 32] = [
    ("AV", &["N", "A", "L", "P"]),
    ("AC", &["L", "H"]),
    ("AT", &["N", "P"]),
    ("PR", &["N", "L", "H"]),
    ("UI", &["N", "P", "A"]),
    ("VC", &["H", "L", "N"]),
    ("VI", &["H", "L", "N"]),
    ("VA", &["H", "L", "N"]),
    ("SC", &["H", "L", "N"]),
    ("SI", &["H", "L", "N"]),
    ("SA", &["H", "L", "N"]),
    ("E", &["X", "A", "P", "U"]),
    ("CR", &["X", "H", "M", "L"]),
    ("IR", &["X", "H", "M", "L"]),
    ("AR", &["X", "H", "M", "L"]),
    ("MAV", &["X", "N", "A", "L", "P"]),
    ("MAC", &["X", "L", "H"]),
    ("MAT", &["X", "N", "P"]),
    ("MPR", &["X", "N", "L", "H"]),
    ("MUI", &["X", "N", "P", "A"]),
    ("MVC", &["X", "H", "L", "N"]),
    ("MVI", &["X", "H", "L", "N"]),
    ("MVA", &["X", "H", "L", "N"]),
    ("MSC", &["X", "H", "L", "N"]),
    ("MSI", &["X", "S", "H", "L", "N"]),
    ("MSA", &["X", "S", "H", "L", "N"]),
    ("S", &["X", "N", "P"]),
    ("AU", &["X", "N", "Y"]),
    ("R", &["X", "A", "U", "I"]),
    ("V", &["X", "D", "C"]),
    ("RE", &["X", "L", "M", "H"]),
    ("U", &["X", "Clear", "Green", "Amber", "Red"]),
];

/// How many of [`FOUR`]'s metrics are base metrics.
const FOUR_BASE: usize = 11;

/// The metrics a vector gives, each by its value: `X`, not defined, where
/// it gives none.
struct Given {
    metrics: &'static Metrics,
    values: Vec<Option<&'static str>>,
}

impl Given {
    /// The metrics `text` gives -- `name:value` parts, `/` between --
    /// of `metrics`, the first `base` of which every vector gives.
    fn of(text: &str, metrics: &'static Metrics, base: usize) -> Result<Self, Error> {
        let mut values = vec![None; metrics.len()];
        for part in text.split('/') {
            let (name, value) = part
                .split_once(':')
                .ok_or_else(|| Error::Metric(part.to_owned()))?;
            let (at, &(metric, allowed)) = metrics
                .iter()
                .enumerate()
                .find(|(_, (metric, _))| *metric == name)
                .ok_or_else(|| Error::Metric(name.to_owned()))?;
            let value = allowed
                .iter()
                .find(|allowed| **allowed == value)
                .ok_or_else(|| Error::Value {
                    metric,
                    value: value.to_owned(),
                })?;
            if values
                .get_mut(at)
                .and_then(|slot| slot.replace(*value))
                .is_some()
            {
                return Err(Error::Repeated(metric));
            }
        }
        match metrics
            .iter()
            .zip(&values)
            .take(base)
            .find(|(_, value)| value.is_none())
        {
            Some((&(metric, _), _)) => Err(Error::Missing(metric)),
            None => Ok(Self { metrics, values }),
        }
    }

    /// The value it gives `metric`: `X` where it gives none.
    fn selected(&self, metric: &str) -> &'static str {
        self.metrics
            .iter()
            .zip(&self.values)
            .find(|((name, _), _)| *name == metric)
            .and_then(|(_, value)| *value)
            .unwrap_or("X")
    }
}

/// The base score of version 3.x's `given`, in tenths.
fn three(given: &Given) -> u8 {
    let value = |metric| given.selected(metric);
    let changed = value("S") == "C";
    let impact_of = |metric| -> f64 {
        match value(metric) {
            "H" => 0.56,
            "L" => 0.22,
            _ => 0.0,
        }
    };
    let sub_score = 1.0 - (1.0 - impact_of("C")) * (1.0 - impact_of("I")) * (1.0 - impact_of("A"));
    let impact = if changed {
        7.52 * (sub_score - 0.029) - 3.25 * (sub_score - 0.02).powi(15)
    } else {
        6.42 * sub_score
    };
    let vector = match value("AV") {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        _ => 0.2,
    };
    let complexity = if value("AC") == "L" { 0.77 } else { 0.44 };
    let privileges = match (value("PR"), changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        (_, false) => 0.27,
        (_, true) => 0.5,
    };
    let interaction = if value("UI") == "N" { 0.85 } else { 0.62 };
    let exploitability = 8.22 * vector * complexity * privileges * interaction;
    if impact <= 0.0 {
        return 0;
    }
    let total = if changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };
    rounded_up(total.min(10.0))
}

/// `value`, from nought to ten, rounded up to its tenth as CVSS 3.1 rounds
/// up: by five decimals first, so that a floating-point error below them
/// raises nothing.
fn rounded_up(value: f64) -> u8 {
    let whole = (value * 100_000.0).round();
    let tenths = if whole % 10_000.0 == 0.0 {
        whole / 10_000.0
    } else {
        (whole / 10_000.0).floor() + 1.0
    };
    tenths_of(tenths)
}

/// `tenths`, a whole number from nought to a hundred, as one.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole number from nought to a hundred: every score is"
)]
fn tenths_of(tenths: f64) -> u8 {
    tenths.clamp(0.0, 100.0) as u8
}

/// Each base metric of version 4.0 and the environmental metric that
/// modifies it.
const MODIFIED: [(&str, &str); 11] = [
    ("AV", "MAV"),
    ("AC", "MAC"),
    ("AT", "MAT"),
    ("PR", "MPR"),
    ("UI", "MUI"),
    ("VC", "MVC"),
    ("VI", "MVI"),
    ("VA", "MVA"),
    ("SC", "MSC"),
    ("SI", "MSI"),
    ("SA", "MSA"),
];

/// The most severe vectors of each class of EQ1, by the class: AV, PR, UI.
const EQ1_HIGHEST: [&[[&str; 3]]; 3] = [
    &[["N", "N", "N"]],
    &[["A", "N", "N"], ["N", "L", "N"], ["N", "N", "P"]],
    &[["P", "N", "N"], ["A", "L", "P"]],
];

/// The most severe vectors of each class of EQ2: AC, AT.
const EQ2_HIGHEST: [&[[&str; 2]]; 2] = [&[["L", "N"]], &[["H", "N"], ["L", "P"]]];

/// The most severe vectors of each class of EQ3 and EQ6 together, by EQ3's
/// class and EQ6's: VC, VI, VA, CR, IR, AR. EQ3's class 2 is of no vector
/// of EQ6's class 0.
const EQ3_EQ6_HIGHEST: [[&[[&str; 6]]; 2]; 3] = [
    [
        &[["H", "H", "H", "H", "H", "H"]],
        &[
            ["H", "H", "L", "M", "M", "H"],
            ["H", "H", "H", "M", "M", "M"],
        ],
    ],
    [
        &[
            ["L", "H", "H", "H", "H", "H"],
            ["H", "L", "H", "H", "H", "H"],
        ],
        &[
            ["L", "H", "L", "H", "M", "H"],
            ["L", "H", "H", "H", "M", "M"],
            ["H", "L", "H", "M", "H", "M"],
            ["H", "L", "L", "M", "H", "H"],
            ["L", "L", "H", "H", "H", "M"],
        ],
    ],
    [&[], &[["L", "L", "L", "H", "H", "H"]]],
];

/// The most severe vectors of each class of EQ4: SC, SI, SA.
const EQ4_HIGHEST: [&[[&str; 3]]; 3] = [&[["H", "S", "S"]], &[["H", "H", "H"]], &[["L", "L", "L"]]];

/// The depth of each class of EQ1, EQ2 and EQ4, by the class, in steps of
/// severity: the most a vector of it is from its most severe, and one.
const EQ1_DEPTH: [i64; 3] = [1, 4, 5];
/// See [`EQ1_DEPTH`].
const EQ2_DEPTH: [i64; 2] = [1, 2];
/// See [`EQ1_DEPTH`]: of EQ3 and EQ6 together, by EQ3's class and EQ6's.
const EQ3_EQ6_DEPTH: [[i64; 2]; 3] = [[7, 6], [8, 8], [0, 10]];
/// See [`EQ1_DEPTH`].
const EQ4_DEPTH: [i64; 3] = [6, 5, 4];

/// A whole number every depth divides: proportions of depths summed
/// without a fraction.
const EVERY_DEPTH: i64 = 840;

/// The score of each MacroVector, in tenths, by its classes of EQ1 to EQ6 --
/// the specification's, as FIRST's reference implementation publishes
/// them (`cvss_lookup.js`; see the crate's `ATTRIBUTION.md`), in their
/// order.
const MACRO_VECTORS: [([u8; 6], u8); 270] = [
    (*b"000000", 100),
    (*b"000001", 99),
    (*b"000010", 98),
    (*b"000011", 95),
    (*b"000020", 95),
    (*b"000021", 92),
    (*b"000100", 100),
    (*b"000101", 96),
    (*b"000110", 93),
    (*b"000111", 87),
    (*b"000120", 91),
    (*b"000121", 81),
    (*b"000200", 93),
    (*b"000201", 90),
    (*b"000210", 89),
    (*b"000211", 80),
    (*b"000220", 81),
    (*b"000221", 68),
    (*b"001000", 98),
    (*b"001001", 95),
    (*b"001010", 95),
    (*b"001011", 92),
    (*b"001020", 90),
    (*b"001021", 84),
    (*b"001100", 93),
    (*b"001101", 92),
    (*b"001110", 89),
    (*b"001111", 81),
    (*b"001120", 81),
    (*b"001121", 65),
    (*b"001200", 88),
    (*b"001201", 80),
    (*b"001210", 78),
    (*b"001211", 70),
    (*b"001220", 69),
    (*b"001221", 48),
    (*b"002001", 92),
    (*b"002011", 82),
    (*b"002021", 72),
    (*b"002101", 79),
    (*b"002111", 69),
    (*b"002121", 50),
    (*b"002201", 69),
    (*b"002211", 55),
    (*b"002221", 27),
    (*b"010000", 99),
    (*b"010001", 97),
    (*b"010010", 95),
    (*b"010011", 92),
    (*b"010020", 92),
    (*b"010021", 85),
    (*b"010100", 95),
    (*b"010101", 91),
    (*b"010110", 90),
    (*b"010111", 83),
    (*b"010120", 84),
    (*b"010121", 71),
    (*b"010200", 92),
    (*b"010201", 81),
    (*b"010210", 82),
    (*b"010211", 71),
    (*b"010220", 72),
    (*b"010221", 53),
    (*b"011000", 95),
    (*b"011001", 93),
    (*b"011010", 92),
    (*b"011011", 85),
    (*b"011020", 85),
    (*b"011021", 73),
    (*b"011100", 92),
    (*b"011101", 82),
    (*b"011110", 80),
    (*b"011111", 72),
    (*b"011120", 70),
    (*b"011121", 59),
    (*b"011200", 84),
    (*b"011201", 70),
    (*b"011210", 71),
    (*b"011211", 52),
    (*b"011220", 50),
    (*b"011221", 30),
    (*b"012001", 86),
    (*b"012011", 75),
    (*b"012021", 52),
    (*b"012101", 71),
    (*b"012111", 52),
    (*b"012121", 29),
    (*b"012201", 63),
    (*b"012211", 29),
    (*b"012221", 17),
    (*b"100000", 98),
    (*b"100001", 95),
    (*b"100010", 94),
    (*b"100011", 87),
    (*b"100020", 91),
    (*b"100021", 81),
    (*b"100100", 94),
    (*b"100101", 89),
    (*b"100110", 86),
    (*b"100111", 74),
    (*b"100120", 77),
    (*b"100121", 64),
    (*b"100200", 87),
    (*b"100201", 75),
    (*b"100210", 74),
    (*b"100211", 63),
    (*b"100220", 63),
    (*b"100221", 49),
    (*b"101000", 94),
    (*b"101001", 89),
    (*b"101010", 88),
    (*b"101011", 77),
    (*b"101020", 76),
    (*b"101021", 67),
    (*b"101100", 86),
    (*b"101101", 76),
    (*b"101110", 74),
    (*b"101111", 58),
    (*b"101120", 59),
    (*b"101121", 50),
    (*b"101200", 72),
    (*b"101201", 57),
    (*b"101210", 57),
    (*b"101211", 52),
    (*b"101220", 52),
    (*b"101221", 25),
    (*b"102001", 83),
    (*b"102011", 70),
    (*b"102021", 54),
    (*b"102101", 65),
    (*b"102111", 58),
    (*b"102121", 26),
    (*b"102201", 53),
    (*b"102211", 21),
    (*b"102221", 13),
    (*b"110000", 95),
    (*b"110001", 90),
    (*b"110010", 88),
    (*b"110011", 76),
    (*b"110020", 76),
    (*b"110021", 70),
    (*b"110100", 90),
    (*b"110101", 77),
    (*b"110110", 75),
    (*b"110111", 62),
    (*b"110120", 61),
    (*b"110121", 53),
    (*b"110200", 77),
    (*b"110201", 66),
    (*b"110210", 68),
    (*b"110211", 59),
    (*b"110220", 52),
    (*b"110221", 30),
    (*b"111000", 89),
    (*b"111001", 78),
    (*b"111010", 76),
    (*b"111011", 67),
    (*b"111020", 62),
    (*b"111021", 58),
    (*b"111100", 74),
    (*b"111101", 59),
    (*b"111110", 57),
    (*b"111111", 57),
    (*b"111120", 47),
    (*b"111121", 23),
    (*b"111200", 61),
    (*b"111201", 52),
    (*b"111210", 57),
    (*b"111211", 29),
    (*b"111220", 24),
    (*b"111221", 16),
    (*b"112001", 71),
    (*b"112011", 59),
    (*b"112021", 30),
    (*b"112101", 58),
    (*b"112111", 26),
    (*b"112121", 15),
    (*b"112201", 23),
    (*b"112211", 13),
    (*b"112221", 6),
    (*b"200000", 93),
    (*b"200001", 87),
    (*b"200010", 86),
    (*b"200011", 72),
    (*b"200020", 75),
    (*b"200021", 58),
    (*b"200100", 86),
    (*b"200101", 74),
    (*b"200110", 74),
    (*b"200111", 61),
    (*b"200120", 56),
    (*b"200121", 34),
    (*b"200200", 70),
    (*b"200201", 54),
    (*b"200210", 52),
    (*b"200211", 40),
    (*b"200220", 40),
    (*b"200221", 22),
    (*b"201000", 85),
    (*b"201001", 75),
    (*b"201010", 74),
    (*b"201011", 55),
    (*b"201020", 62),
    (*b"201021", 51),
    (*b"201100", 72),
    (*b"201101", 57),
    (*b"201110", 55),
    (*b"201111", 41),
    (*b"201120", 46),
    (*b"201121", 19),
    (*b"201200", 53),
    (*b"201201", 36),
    (*b"201210", 34),
    (*b"201211", 19),
    (*b"201220", 19),
    (*b"201221", 8),
    (*b"202001", 64),
    (*b"202011", 51),
    (*b"202021", 20),
    (*b"202101", 47),
    (*b"202111", 21),
    (*b"202121", 11),
    (*b"202201", 24),
    (*b"202211", 9),
    (*b"202221", 4),
    (*b"210000", 88),
    (*b"210001", 75),
    (*b"210010", 73),
    (*b"210011", 53),
    (*b"210020", 60),
    (*b"210021", 50),
    (*b"210100", 73),
    (*b"210101", 55),
    (*b"210110", 59),
    (*b"210111", 40),
    (*b"210120", 41),
    (*b"210121", 20),
    (*b"210200", 54),
    (*b"210201", 43),
    (*b"210210", 45),
    (*b"210211", 22),
    (*b"210220", 20),
    (*b"210221", 11),
    (*b"211000", 75),
    (*b"211001", 55),
    (*b"211010", 58),
    (*b"211011", 45),
    (*b"211020", 40),
    (*b"211021", 21),
    (*b"211100", 61),
    (*b"211101", 51),
    (*b"211110", 48),
    (*b"211111", 18),
    (*b"211120", 20),
    (*b"211121", 9),
    (*b"211200", 46),
    (*b"211201", 18),
    (*b"211210", 17),
    (*b"211211", 7),
    (*b"211220", 8),
    (*b"211221", 2),
    (*b"212001", 53),
    (*b"212011", 24),
    (*b"212021", 14),
    (*b"212101", 24),
    (*b"212111", 12),
    (*b"212121", 5),
    (*b"212201", 10),
    (*b"212211", 3),
    (*b"212221", 1),
];

/// The score of the MacroVector of the classes `classes`, in tenths: none
/// where no vector is of them.
fn macro_vector(classes: [u8; 6]) -> Option<i64> {
    let key = classes.map(|class| b'0' + class);
    MACRO_VECTORS
        .binary_search_by(|(other, _)| other.cmp(&key))
        .ok()
        .and_then(|at| MACRO_VECTORS.get(at))
        .map(|(_, tenths)| i64::from(*tenths))
}

/// The severity of `value` of `metric` in a distance of vectors, in steps of
/// a tenth: a step for each value it is from the metric's most severe. A
/// subsequent system's confidentiality is never of safety's (`S`), and so
/// never of the first step.
fn level(metric: &str, value: &str) -> i64 {
    let values: &[&str] = match metric {
        "AV" => &["N", "A", "L", "P"],
        "PR" => &["N", "L", "H"],
        "UI" => &["N", "P", "A"],
        "AC" => &["L", "H"],
        "AT" => &["N", "P"],
        "VC" | "VI" | "VA" => &["H", "L", "N"],
        "SC" | "SI" | "SA" => &["S", "H", "L", "N"],
        _ => &["H", "M", "L"],
    };
    values
        .iter()
        .position(|other| *other == value)
        .and_then(|at| i64::try_from(at).ok())
        .unwrap_or(0)
}

/// How far a vector is from one of its class's most severe vectors, metric
/// by metric, in the reference's order: AV, PR, UI; AC, AT; VC, VI, VA, CR,
/// IR, AR; SC, SI, SA.
type Distances = [i64; 14];

/// The metrics of [`Distances`], in its order.
const DISTANCED: [&str; 14] = [
    "AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "CR", "IR", "AR", "SC", "SI", "SA",
];

impl Given {
    /// The value of `metric` a score of version 4.0 takes: the
    /// environmental metric's that modifies it, where given; the most
    /// severe of an exploit's maturity and of a requirement where none is
    /// given.
    fn effective(&self, metric: &str) -> &'static str {
        let selected = self.selected(metric);
        match (metric, selected) {
            ("E", "X") => "A",
            ("CR" | "IR" | "AR", "X") => "H",
            _ => MODIFIED
                .iter()
                .find(|(base, _)| *base == metric)
                .map(|(_, modified)| self.selected(modified))
                .filter(|modified| *modified != "X")
                .unwrap_or(selected),
        }
    }

    /// Its classes of EQ1 to EQ6, version 4.0's equivalence classes.
    fn classes(&self) -> [u8; 6] {
        let value = |metric| self.effective(metric);
        let (vector, privileges, interaction) = (value("AV"), value("PR"), value("UI"));
        let eq1 = if vector == "N" && privileges == "N" && interaction == "N" {
            0
        } else if (vector == "N" || privileges == "N" || interaction == "N") && vector != "P" {
            1
        } else {
            2
        };
        let eq2 = u8::from(!(value("AC") == "L" && value("AT") == "N"));
        let eq3 = if value("VC") == "H" && value("VI") == "H" {
            0
        } else if value("VC") == "H" || value("VI") == "H" || value("VA") == "H" {
            1
        } else {
            2
        };
        let eq4 = if value("MSI") == "S" || value("MSA") == "S" {
            0
        } else if value("SC") == "H" || value("SI") == "H" || value("SA") == "H" {
            1
        } else {
            2
        };
        let eq5 = match value("E") {
            "A" => 0,
            "P" => 1,
            _ => 2,
        };
        let eq6 = u8::from(
            !((value("CR") == "H" && value("VC") == "H")
                || (value("IR") == "H" && value("VI") == "H")
                || (value("AR") == "H" && value("VA") == "H")),
        );
        [eq1, eq2, eq3, eq4, eq5, eq6]
    }

    /// Its score of version 4.0, in tenths.
    fn four(&self) -> u8 {
        let impact = ["VC", "VI", "VA", "SC", "SI", "SA"];
        if impact.iter().all(|metric| self.effective(metric) == "N") {
            return 0;
        }
        let classes = self.classes();
        macro_vector(classes)
            .zip(self.distances(classes))
            .map_or(0, |(value, distances)| {
                Self::interpolated(value, classes, &distances)
            })
    }

    /// Its score, in tenths, where its MacroVector, of `classes`, scores
    /// `value` tenths: less the mean of its proportional `distances` from
    /// the most severe vectors of each class, over the classes a less severe
    /// MacroVector follows -- each the less severe one's difference in
    /// score, in the proportion of the distance to the class's depth --
    /// rounded half up.
    fn interpolated(value: i64, classes: [u8; 6], distances: &Distances) -> u8 {
        let [eq1, eq2, eq3, eq4, eq5, eq6] = classes;
        // The classes one class less severe at `at`.
        let lower = |at: usize| {
            let mut lower = classes;
            for (index, class) in lower.iter_mut().enumerate() {
                *class += u8::from(index == at);
            }
            lower
        };
        let eq3_eq6_lower = match (eq3, eq6) {
            (0, 0) => {
                // Two less severe ones: the higher scored.
                let left = macro_vector(lower(5));
                let right = macro_vector(lower(2));
                if left > right { left } else { right }
            }
            (0 | 1, 1) => macro_vector(lower(2)),
            (1, 0) => macro_vector(lower(5)),
            _ => macro_vector([eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1]),
        };
        let summed = |range: std::ops::Range<usize>| -> i64 {
            distances.get(range).into_iter().flatten().sum()
        };
        let depth =
            |depths: &[i64], class: u8| depths.get(usize::from(class)).copied().unwrap_or(0);
        let eq3_eq6_depth = EQ3_EQ6_DEPTH
            .get(usize::from(eq3))
            .map_or(0, |depths| depth(depths, eq6));
        let proportional = [
            (macro_vector(lower(0)), summed(0..3), depth(&EQ1_DEPTH, eq1)),
            (macro_vector(lower(1)), summed(3..5), depth(&EQ2_DEPTH, eq2)),
            (eq3_eq6_lower, summed(5..11), eq3_eq6_depth),
            (
                macro_vector(lower(3)),
                summed(11..14),
                depth(&EQ4_DEPTH, eq4),
            ),
        ];
        // The proportional differences summed, of EVERY_DEPTH's parts of a
        // tenth.
        let mut lowers = 0_i64;
        let mut summed_parts = 0_i64;
        for (score, distance, depth) in proportional {
            if let Some(score) = score {
                lowers += 1;
                summed_parts +=
                    (value - score) * distance * EVERY_DEPTH.checked_div(depth).unwrap_or(0);
            }
        }
        // EQ5's proportion is always nought: a step down counts, and moves
        // nothing.
        lowers += i64::from(macro_vector(lower(4)).is_some());
        // value - summed_parts / (EVERY_DEPTH * lowers), from nought to ten,
        // rounded half up.
        let whole = EVERY_DEPTH * lowers.max(1);
        let score = (value * whole - summed_parts).clamp(0, 100 * whole);
        u8::try_from((2 * score + whole) / (2 * whole)).unwrap_or(100)
    }

    /// Its distances from the first of its classes' most severe vectors it
    /// is no more severe than in any metric. Each class has one for every
    /// vector of it (the test
    /// `every_vector_is_no_more_severe_than_one_of_its_classes_most_severe_vectors`),
    /// so `None`, where the reference would take the last, is never said.
    fn distances(&self, [eq1, eq2, eq3, eq4, _, eq6]: [u8; 6]) -> Option<Distances> {
        let highest = |table: &'static [&'static [[&'static str; 3]]], class: u8| {
            table.get(usize::from(class)).copied().unwrap_or(&[])
        };
        let eq3_eq6: &[[&str; 6]] = EQ3_EQ6_HIGHEST
            .get(usize::from(eq3))
            .and_then(|by| by.get(usize::from(eq6)))
            .copied()
            .unwrap_or(&[]);
        let eq2_highest: &[[&str; 2]] = EQ2_HIGHEST.get(usize::from(eq2)).copied().unwrap_or(&[]);
        let mut candidates = Vec::new();
        for one in highest(&EQ1_HIGHEST, eq1) {
            for two in eq2_highest {
                for three in eq3_eq6 {
                    for four in highest(&EQ4_HIGHEST, eq4) {
                        let mut values = [""; 14];
                        for (slot, value) in values
                            .iter_mut()
                            .zip(one.iter().chain(two).chain(three).chain(four))
                        {
                            *slot = *value;
                        }
                        candidates.push(self.apart_from(&values));
                    }
                }
            }
        }
        candidates
            .iter()
            .find(|distances| distances.iter().all(|distance| *distance >= 0))
            .copied()
    }

    /// Its distance from the vector of `values`, of [`DISTANCED`]'s
    /// metrics, metric by metric.
    fn apart_from(&self, values: &[&str; 14]) -> Distances {
        let mut distances = [0; 14];
        for ((distance, metric), value) in distances.iter_mut().zip(DISTANCED).zip(values) {
            *distance = level(metric, self.effective(metric)) - level(metric, value);
        }
        distances
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, FOUR, FOUR_BASE, Given, MACRO_VECTORS, Scored, THREE, scored};

    /// Every vector of `data/cvss/scored.tsv` and the score the reference
    /// gives it (`make-scored.py`).
    fn reference() -> Vec<(String, u8)> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/cvss/scored.tsv");
        std::fs::read_to_string(path)
            .expect("the scored vectors")
            .lines()
            .map(|line| {
                let (vector, score) = line.split_once('\t').expect("a vector and its score");
                let (whole, tenth) = score.split_once('.').expect("a score of tenths");
                let tenths = whole.parse::<u8>().expect("a score") * 10
                    + tenth.parse::<u8>().expect("a tenth");
                (vector.to_owned(), tenths)
            })
            .collect()
    }

    #[test]
    fn every_vector_scores_as_the_reference_scores_it() {
        // Requirement: a vector's score is CVSS's (decision 0287).
        // Technique: differential testing against an independent
        // implementation, of every vector OSV's archive of crates.io holds
        // and of vectors drawn at random of every metric. Oracle: Red Hat's
        // `cvss` library -- FIRST's reference calculation for 4.0, the
        // specification's formulae for 3.x.
        let reference = reference();
        assert_eq!(reference.len(), 1122);
        let differing: Vec<String> = reference
            .iter()
            .filter_map(|(vector, score)| {
                let ours = scored(vector).map(|scored| scored.score);
                (ours != Ok(*score)).then(|| format!("{vector}: {ours:?}, not {score}"))
            })
            .collect();
        assert!(differing.is_empty(), "{differing:#?}");
        for version in ["CVSS:3.0", "CVSS:3.1", "CVSS:4.0"] {
            assert!(
                reference
                    .iter()
                    .filter(|(vector, _)| vector.starts_with(version))
                    .count()
                    >= 100
            );
        }
    }

    #[test]
    fn the_specification_s_examples_score_as_it_says() {
        // Requirement: as above. Technique: worked examples. Oracle: the
        // specifications' own (CVSS 3.1's examples document, CVSS 4.0's
        // MacroVectors worked by hand), and their edges: no impact at all
        // scores nought, and the least severe MacroVector, of no less
        // severe one to step to, scores its own score.
        let examples = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.1", 98),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "3.1", 100),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "3.1", 61),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "3.0", 75),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "3.1", 0),
            (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U",
                "3.1",
                98,
            ),
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                "4.0",
                93,
            ),
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
                "4.0",
                100,
            ),
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
                "4.0",
                0,
            ),
            (
                "CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:A/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:U",
                "4.0",
                1,
            ),
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
                "4.0",
                81,
            ),
        ];
        for (vector, version, score) in examples {
            assert_eq!(scored(vector), Ok(Scored { version, score }), "{vector}");
        }
    }

    #[test]
    fn a_vector_of_another_version_or_of_metrics_none_of_its_own_scores_nothing() {
        // Requirement: a vector that is not one of its version's scores
        // nothing, rather than something wrong. Technique: equivalence
        // classes of malformed vectors, one each. Oracle: the
        // specifications' metrics and values.
        let refused = [
            ("CVSS:2.0/AV:N", Error::Version("CVSS:2.0".to_owned())),
            ("AV:N/AC:L", Error::Version("AV:N".to_owned())),
            ("CVSS:3.1", Error::Version("CVSS:3.1".to_owned())),
            ("CVSS:3.1/", Error::Metric(String::new())),
            ("CVSS:3.1/AV", Error::Metric("AV".to_owned())),
            ("CVSS:3.1/AT:N", Error::Metric("AT".to_owned())),
            (
                "CVSS:4.0/AV:X",
                Error::Value {
                    metric: "AV",
                    value: "X".to_owned(),
                },
            ),
            ("CVSS:3.1/AV:N/AV:N", Error::Repeated("AV")),
            (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
                Error::Missing("A"),
            ),
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
                Error::Missing("SA"),
            ),
        ];
        for (vector, error) in refused {
            assert_eq!(scored(vector), Err(error), "{vector}");
        }
        assert_eq!(
            Error::Value {
                metric: "AV",
                value: "X".to_owned()
            }
            .to_string(),
            "the vector gives AV the value `X`, which is none of its values"
        );
        assert_eq!(
            Error::Version("CVSS:2.0".to_owned()).to_string(),
            "`CVSS:2.0` is no CVSS vector of version 3.0, 3.1 or 4.0"
        );
        assert_eq!(
            Error::Metric("AT".to_owned()).to_string(),
            "the vector names `AT`, which is no metric of its version"
        );
        assert_eq!(
            Error::Repeated("AV").to_string(),
            "the vector gives AV twice"
        );
        assert_eq!(
            Error::Missing("A").to_string(),
            "the vector gives no A, which every vector of its version gives"
        );
    }

    #[test]
    fn the_macro_vectors_are_every_class_s_once_in_order() {
        // Requirement: every MacroVector has its score, and the table is
        // searched as it is ordered. Technique: the table's invariants.
        // Oracle: the classes' ranges -- EQ1, EQ3, EQ4 and EQ5 0 to 2, EQ2
        // and EQ6 0 to 1, and EQ3's class 2 of EQ6's class 1 alone.
        let mut expected = Vec::new();
        for eq1 in b'0'..=b'2' {
            for eq2 in b'0'..=b'1' {
                for eq3 in b'0'..=b'2' {
                    for eq4 in b'0'..=b'2' {
                        for eq5 in b'0'..=b'2' {
                            for eq6 in b'0'..=b'1' {
                                if !(eq3 == b'2' && eq6 == b'0') {
                                    expected.push([eq1, eq2, eq3, eq4, eq5, eq6]);
                                }
                            }
                        }
                    }
                }
            }
        }
        let keys: Vec<[u8; 6]> = MACRO_VECTORS.iter().map(|(key, _)| *key).collect();
        assert_eq!(keys, expected);
        assert!(
            MACRO_VECTORS
                .iter()
                .all(|(_, score)| (1..=100).contains(score))
        );
    }

    #[test]
    fn every_vector_is_no_more_severe_than_one_of_its_classes_most_severe_vectors() {
        // Requirement: a vector's distances are measured from a most severe
        // vector of its classes it is in no metric more severe than, so the
        // reference's fallback to the last one is never needed. Technique:
        // exhaustive, class by class -- the classes' metrics are disjoint,
        // so each group's every combination of values, the others at their
        // most severe, covers every vector. Oracle: such a vector is found.
        let groups: [&[(&str, &[&str])]; 4] = [
            &[
                ("AV", &["N", "A", "L", "P"]),
                ("PR", &["N", "L", "H"]),
                ("UI", &["N", "P", "A"]),
            ],
            &[("AC", &["L", "H"]), ("AT", &["N", "P"])],
            &[
                ("VC", &["H", "L", "N"]),
                ("VI", &["H", "L", "N"]),
                ("VA", &["H", "L", "N"]),
                ("CR", &["H", "M", "L"]),
                ("IR", &["H", "M", "L"]),
                ("AR", &["H", "M", "L"]),
            ],
            &[
                ("SC", &["H", "L", "N"]),
                ("SI", &["H", "L", "N"]),
                ("SA", &["H", "L", "N"]),
                ("MSI", &["X", "S"]),
                ("MSA", &["X", "S"]),
            ],
        ];
        let most_severe = [
            ("AV", "N"),
            ("AC", "L"),
            ("AT", "N"),
            ("PR", "N"),
            ("UI", "N"),
            ("VC", "H"),
            ("VI", "H"),
            ("VA", "H"),
            ("SC", "H"),
            ("SI", "H"),
            ("SA", "H"),
        ];
        let mut checked = 0;
        for group in groups {
            let combinations: usize = group.iter().map(|(_, values)| values.len()).product();
            for combination in 0..combinations {
                let mut chosen = Vec::new();
                let mut rest = combination;
                for (metric, values) in group {
                    chosen.push((*metric, values[rest % values.len()]));
                    rest /= values.len();
                }
                let parts: Vec<String> = most_severe
                    .iter()
                    .filter(|(metric, _)| !chosen.iter().any(|(named, _)| named == metric))
                    .chain(&chosen)
                    .map(|(metric, value)| format!("{metric}:{value}"))
                    .collect();
                let text = parts.join("/");
                let given = Given::of(&text, &FOUR, FOUR_BASE).expect("a vector");
                assert!(
                    given.distances(given.classes()).is_some(),
                    "{text} is more severe than each of its classes' most severe vectors"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 36 + 4 + 729 + 108);
    }

    /// A vector of `version` of `metrics`, every base metric (the first
    /// `base`) and those of the rest `more` picks, each of the value `values`
    /// picks.
    fn vector(
        version: &str,
        metrics: &[(&str, &[&str])],
        base: usize,
        picks: &[(bool, usize)],
    ) -> Vec<String> {
        let mut parts = vec![version.to_owned()];
        for (at, ((metric, values), (more, value))) in metrics.iter().zip(picks).enumerate() {
            if at < base || *more {
                parts.push(format!("{metric}:{}", values[value % values.len()]));
            }
        }
        parts
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_scores_or_is_refused_and_a_score_is_one_of_cvss(text in ".{0,200}") {
            if let Ok(scored) = scored(&text) {
                prop_assert!(scored.score <= 100);
            }
        }

        #[test]
        fn any_vector_scores_from_nought_to_ten_whatever_the_order_of_its_metrics(
            picks in proptest::collection::vec((any::<bool>(), 0usize..8), 32),
            rotation in 1usize..40,
            four in any::<bool>(),
        ) {
            // Requirement: every vector of a version's metrics scores, and
            // its score is of its metrics, not of their order. Technique:
            // vectors drawn of every metric, scored as written and with
            // their metrics rotated. Oracle: the specifications' range, and
            // the score of the vector as written.
            let parts = if four {
                vector("CVSS:4.0", &FOUR, 11, &picks)
            } else {
                vector("CVSS:3.1", &THREE, 8, &picks)
            };
            let written = scored(&parts.join("/")).expect("a vector of its version");
            prop_assert!(written.score <= 100);
            let mut metrics = parts.get(1..).expect("metrics").to_vec();
            let turn = rotation % metrics.len();
            metrics.rotate_left(turn);
            let rotated = format!("{}/{}", parts[0], metrics.join("/"));
            prop_assert_eq!(scored(&rotated), Ok(written));
        }
    }
}
