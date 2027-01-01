// SPDX-License-Identifier: Apache-2.0

//! Why a sample, a probability or a comparison was refused.

atomos_error::error! {
    /// What an estimator refuses to be asked, said with its place.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// A sample of no value: no estimate of nothing.
        #[error("a sample of no value has no estimate")]
        Empty,
        /// A value that is NaN or infinite, the `index`th given, from nought.
        #[error("value {index} is not a finite number")]
        NotFinite {
            /// Its place among the values given.
            index: usize,
        },
        /// A time that is not above nought, which has no logarithm.
        #[error("time {index} is not above nought")]
        NotPositive {
            /// Its place among the values given.
            index: usize,
        },
        /// A level that is not strictly between nought and one, or a budget
        /// that is not finite.
        #[error("a level is not strictly between nought and one, or a budget is not finite")]
        OutOfRange,
    }
}

#[cfg(test)]
mod tests {
    use super::Refused;

    /// Verifies: REQ-CI-627. Technique: partition, one representative of
    /// each refusal. Oracle: specification (each names its place).
    #[test]
    fn each_refusal_says_what_and_where() {
        let said: Vec<String> = [
            Refused::Empty,
            Refused::NotFinite { index: 3 },
            Refused::NotPositive { index: 5 },
            Refused::OutOfRange,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "a sample of no value has no estimate",
                "value 3 is not a finite number",
                "time 5 is not above nought",
                "a level is not strictly between nought and one, or a budget is not finite",
            ]
        );
    }
}
