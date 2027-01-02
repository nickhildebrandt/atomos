// SPDX-License-Identifier: Apache-2.0

//! Why a literal set or a program was not built.

use regex_automata::nfa::thompson;

atomos_error::error! {
    /// Why a literal set or a program was not built.
    #[derive(Debug)]
    pub enum Error {
        /// A literal of no bytes, which would occur everywhere.
        #[error("literal {index} is empty")]
        EmptyLiteral {
            /// The literal's place in the set, counted from 0.
            index: usize,
        },
        /// More literals, or a longer sum of them, than a set's numbers hold.
        #[error("the literals are more than a set holds")]
        TooManyLiterals,
        /// The program's automaton is larger than its bound.
        #[error("the program is larger than its bound of {limit} bytes")]
        Larger {
            /// The bound, in bytes.
            limit: usize,
        },
        /// The automaton could not be built for another reason.
        #[error("the automaton could not be built")]
        Unbuilt(#[source] Box<thompson::BuildError>),
    }
}
