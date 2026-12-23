// SPDX-License-Identifier: Apache-2.0

//! A regexp compiled to the program of a Thompson automaton (Thompson,
//! "Regular expression search algorithm", 1968): each instruction a state,
//! a character or a class read to go on, a split to two states, a jump, or
//! the match. A counted repetition is written out copy by copy, which the
//! reader bounded before: every length here is at most
//! [`LARGEST_PROGRAM`](super::LARGEST_PROGRAM) and a few.

use super::class::Class;
use super::reading::Node;

/// A state of the automaton.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Instruction {
    /// Read this character, and go on to the next instruction.
    Character(char),
    /// Read a character of the class of this index, and go on to the next
    /// instruction.
    Class(usize),
    /// Go on to both these instructions, reading nothing.
    Split(usize, usize),
    /// Go on to this instruction, reading nothing.
    Jump(usize),
    /// The regexp has matched what was read.
    Match,
}

/// A regexp's program: its instructions, the first where it starts, and
/// the classes they read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Program {
    /// The instructions.
    pub(super) instructions: Vec<Instruction>,
    /// The classes the instructions read, by index.
    pub(super) classes: Vec<Class>,
}

impl Program {
    /// The program of `node`, which reads `classes`, ended by its match.
    pub(super) fn of(node: &Node, classes: Vec<Class>) -> Self {
        let mut program = Self {
            instructions: Vec::new(),
            classes,
        };
        program.emit(node);
        program.instructions.push(Instruction::Match);
        program
    }

    /// The instructions of `node`, written at the end. Each split and jump
    /// is written with its targets, which the lengths of what it spans
    /// give, so that nothing written is patched afterwards.
    fn emit(&mut self, node: &Node) {
        match node {
            Node::Character(character) => {
                self.instructions.push(Instruction::Character(*character));
            }
            Node::Class(index) => self.instructions.push(Instruction::Class(*index)),
            Node::Concatenation(nodes) => {
                for node in nodes {
                    self.emit(node);
                }
            }
            Node::Alternation(branches) => {
                let end = self.instructions.len() + length(node);
                let mut rest = branches.as_slice();
                while let [branch, others @ ..] = rest {
                    if others.is_empty() {
                        self.emit(branch);
                    } else {
                        let split = self.instructions.len();
                        let next = split + 1 + length(branch) + 1;
                        self.instructions.push(Instruction::Split(split + 1, next));
                        self.emit(branch);
                        self.instructions.push(Instruction::Jump(end));
                    }
                    rest = others;
                }
            }
            Node::Repetition { node, least, most } => {
                for _ in 0..*least {
                    self.emit(node);
                }
                let copy = length(node);
                match most {
                    None => {
                        let split = self.instructions.len();
                        self.instructions
                            .push(Instruction::Split(split + 1, split + 1 + copy + 1));
                        self.emit(node);
                        self.instructions.push(Instruction::Jump(split));
                    }
                    Some(most) => {
                        let copies = usize::try_from(most - least).unwrap_or(usize::MAX);
                        let end = self.instructions.len() + copies.saturating_mul(copy + 1);
                        for _ in 0..copies {
                            let split = self.instructions.len();
                            self.instructions.push(Instruction::Split(split + 1, end));
                            self.emit(node);
                        }
                    }
                }
            }
        }
    }
}

/// How many instructions `emit` writes for `node`.
fn length(node: &Node) -> usize {
    match node {
        Node::Character(_) | Node::Class(_) => 1,
        Node::Concatenation(nodes) => nodes.iter().map(length).sum(),
        Node::Alternation(branches) => {
            let joins = 2 * branches.len().saturating_sub(1);
            branches
                .iter()
                .map(length)
                .sum::<usize>()
                .saturating_add(joins)
        }
        Node::Repetition { node, least, most } => {
            let copy = length(node);
            let required = usize::try_from(*least)
                .unwrap_or(usize::MAX)
                .saturating_mul(copy);
            let optional = match most {
                None => copy + 2,
                Some(most) => usize::try_from(most - least)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(copy + 1),
            };
            required.saturating_add(optional)
        }
    }
}
