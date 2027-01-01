// SPDX-License-Identifier: MIT OR Apache-2.0

//! A catalogue's plural rule, the header's `Plural-Forms: nplurals=N;
//! plural=EXPRESSION;`, read and evaluated as the C library reads and
//! evaluates it (GNU gettext's and glibc's `plural.y`, `plural-exp.c` and
//! `eval-plural.h`).
//!
//! The expression is C's, on one variable `n`: the conditional `?:`, `||`,
//! `&&`, `==` and `!=`, `<`, `>`, `<=` and `>=`, `+` and `-`, `*`, `/` and
//! `%`, the negation `!`, decimal numbers and parentheses, with C's
//! precedence and associativity, evaluated in `unsigned long` arithmetic (64
//! bits on x86-64, §5). The C library reads the expression up to a `;` or
//! the end of the field, and the number of forms as the decimal digits after
//! `nplurals=`. Where either does not read, it takes the Germanic rule, two
//! forms and `n != 1`, whatever the catalogue's translations say: a
//! catalogue that ships such a header is translated wrongly in every
//! language whose rule is another, which is why it is refused here, not
//! taken over.
//!
//! A rule read is a small program ([`Rule`]): the expression's operations
//! laid out in the order they are evaluated, on a stack whose depth the
//! reading measured, the conditional and C's `||` and `&&` as jumps over
//! what they leave unevaluated -- so that evaluating it recurses nowhere and
//! allocates its stack once. Two readings are the C library's and the
//! build's:
//!
//! - [`Rule::of_header`], a catalogue's rule as the C library takes it at
//!   run time (`extract_plural`): the first `plural=` and the first
//!   `nplurals=` anywhere in the header, and the Germanic rule where either
//!   does not read -- so that a lookup in Rust chooses the form the C
//!   library chooses for every catalogue, a refused one included;
//! - [`Rule::compiled`], the build's: the header's `Plural-Forms` field
//!   alone, refused where another line of the header names `nplurals=` or
//!   `plural=` before it -- where the C library would read that line
//!   instead -- and refused where the expression gives any count from
//!   nought to [`CHECKED`] no form the language has ([`Rule::checked`]).
//!   Every catalogue that ships is held to it, so a rule whose index runs
//!   past `nplurals` or divides by nought never reaches a person.

/// Why a `Plural-Forms` field does not read as a rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The field has no `nplurals=` followed by a decimal number, or the
    /// number is nought.
    #[error("the plural rule names no number of forms (nplurals=N, N at least one)")]
    Forms,
    /// The field has no `plural=`.
    #[error("the plural rule has no expression (plural=)")]
    Missing,
    /// The expression is not one the C library reads; `at` is the offset in
    /// the expression where reading failed, counted from nought in bytes.
    #[error("the plural rule's expression does not read at byte {at}")]
    Syntax {
        /// Where the expression stops reading.
        at: usize,
    },
    /// The expression nests deeper than [`DEEPEST`] levels or holds more
    /// than [`LONGEST`] operands and operations: no language's rule comes
    /// near either, and the C library's parser, whose stack is bounded too,
    /// refuses an expression nested deep enough; `at` is where the bound
    /// was passed.
    #[error("the plural rule's expression nests or runs beyond what is read, at byte {at}")]
    Unbounded {
        /// Where the bound was passed.
        at: usize,
    },
    /// The expression gives a count an index past the language's forms:
    /// the C library would show the first form, the singular, for it.
    #[error(
        "the plural rule gives the count {count} the form {form}, and the language has {forms} forms"
    )]
    Beyond {
        /// The first count, from nought, that is given it.
        count: u64,
        /// The index it is given, counted from nought.
        form: u64,
        /// How many forms the language has (`nplurals`).
        forms: usize,
    },
    /// The expression divides by nought for a count, which raises `SIGFPE`
    /// in the C library.
    #[error("the plural rule divides by nought for the count {count}")]
    Undefined {
        /// The first count, from nought, that it does so for.
        count: u64,
    },
    /// A line of the header before its `Plural-Forms` field, or a header
    /// without that field, names `nplurals=` or `plural=`: the C library
    /// reads the first of each anywhere in the header (`msgfmt -c` refuses
    /// such a header too).
    #[error("the header's line {line:?} names the plural rule before its Plural-Forms field")]
    Elsewhere {
        /// The line, as the header writes it.
        line: String,
    },
    /// The header has no `Plural-Forms` field.
    #[error("the header has no Plural-Forms field")]
    Absent,
    /// The C library reads the header's rule otherwise than its field
    /// says: a character it ends the expression at, or reads as none -- a
    /// carriage return after it, say -- where the field's line ends.
    #[error("the C library reads the Plural-Forms field {field:?} otherwise than it is written")]
    Misread {
        /// The field's value.
        field: String,
    },
}

/// The counts, from nought, a rule is evaluated for before it is taken
/// ([`Rule::checked`]): a million, past which no language's rule GNOME's
/// teams write gives a count a form it gives none below it -- their rules
/// look at the last two or three digits.
pub const CHECKED: u64 = 1_000_000;

/// How deep an expression may nest -- parentheses, `?:` and `!` -- before
/// it is refused; Arabic's rule, the deepest GNOME's teams write, nests
/// six.
pub const DEEPEST: usize = 64;

/// How many operands and operations an expression may hold before it is
/// refused; Arabic's rule holds some thirty.
pub const LONGEST: usize = 512;

/// A plural rule: how many forms a language has, and which one a number
/// takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    forms: usize,
    program: Program,
}

/// An expression laid out for evaluation: its instructions in order, and
/// the deepest its stack of values grows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Program {
    instructions: Vec<Instruction>,
    depth: usize,
}

/// One step of a [`Program`]; a jump names the instruction it goes on at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instruction {
    /// Pushes the count, `n`.
    Number,
    /// Pushes a constant.
    Constant(u64),
    /// Replaces the top value by its negation, `!`.
    Not,
    /// Replaces the two top values by the operator applied to them, the
    /// lower its left operand.
    Binary(Operator),
    /// Where the top value's truth is `decides`, replaces it by that truth
    /// and goes on at the instruction named, past the right side and its
    /// operator: `||`'s left side true, or `&&`'s false, leaves the right
    /// side unevaluated, as C does. Otherwise the value stays, the left
    /// operand of the operator after the right side.
    Decided {
        /// The truth that decides.
        decides: bool,
        /// Where to go on.
        to: usize,
    },
    /// Takes the top value and goes on at the instruction named where it is
    /// nought: a conditional's way to its `otherwise`.
    Unless(usize),
    /// Goes on at the instruction named.
    Jump(usize),
}

impl Program {
    /// `expression`'s program.
    fn of(expression: &Expression) -> Self {
        let mut program = Self {
            instructions: Vec::new(),
            depth: 0,
        };
        program.lay(expression, 0);
        program
    }

    /// Lays `expression` out after what is laid, with `stacked` values
    /// below it, and notes how deep the stack grows.
    fn lay(&mut self, expression: &Expression, stacked: usize) {
        self.depth = self.depth.max(stacked + 1);
        match expression {
            Expression::Number => self.instructions.push(Instruction::Number),
            Expression::Constant(value) => self.instructions.push(Instruction::Constant(*value)),
            Expression::Not(operand) => {
                self.lay(operand, stacked);
                self.instructions.push(Instruction::Not);
            }
            Expression::Binary(operator, left, right) => {
                self.lay(left, stacked);
                let decided = self.instructions.len();
                let shortened = matches!(operator, Operator::Or | Operator::And);
                if shortened {
                    self.instructions.push(Instruction::Jump(0));
                }
                self.lay(right, stacked + 1);
                self.instructions.push(Instruction::Binary(*operator));
                if shortened {
                    self.instructions[decided] = Instruction::Decided {
                        decides: *operator == Operator::Or,
                        to: self.instructions.len(),
                    };
                }
            }
            Expression::Conditional(condition, then, otherwise) => {
                self.lay(condition, stacked);
                let unless = self.instructions.len();
                self.instructions.push(Instruction::Jump(0));
                self.lay(then, stacked);
                let past = self.instructions.len();
                self.instructions.push(Instruction::Jump(0));
                self.instructions[unless] = Instruction::Unless(self.instructions.len());
                self.lay(otherwise, stacked);
                self.instructions[past] = Instruction::Jump(self.instructions.len());
            }
        }
    }

    /// The program's value for `n`, on `stack`, which it empties first;
    /// `None` where it divides by nought. Every jump goes forward, so the
    /// program ends after as many steps as it has instructions at most.
    fn run(&self, n: u64, stack: &mut Vec<u64>) -> Option<u64> {
        stack.clear();
        let mut at = 0;
        while let Some(instruction) = self.instructions.get(at) {
            at += 1;
            match *instruction {
                Instruction::Number => stack.push(n),
                Instruction::Constant(value) => stack.push(value),
                Instruction::Not => {
                    let operand = stack.pop()?;
                    stack.push(u64::from(operand == 0));
                }
                Instruction::Binary(operator) => {
                    let right = stack.pop()?;
                    let left = stack.pop()?;
                    stack.push(operator.applied(left, right)?);
                }
                Instruction::Decided { decides, to } => {
                    let value = stack.last_mut()?;
                    if (*value != 0) == decides {
                        *value = u64::from(decides);
                        at = to;
                    }
                }
                Instruction::Unless(to) => {
                    if stack.pop()? == 0 {
                        at = to;
                    }
                }
                Instruction::Jump(to) => at = to,
            }
        }
        stack.pop()
    }
}

/// The expression of a rule, as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expression {
    /// The variable `n`.
    Number,
    /// A decimal constant.
    Constant(u64),
    /// `!`.
    Not(Box<Expression>),
    /// A binary operator.
    Binary(Operator, Box<Expression>, Box<Expression>),
    /// `condition ? then : otherwise`.
    Conditional(Box<Expression>, Box<Expression>, Box<Expression>),
}

/// A binary operator of the expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Or,
    And,
    Equal,
    Unequal,
    Less,
    Greater,
    LessOrEqual,
    GreaterOrEqual,
    Plus,
    Minus,
    Times,
    Divided,
    Remainder,
}

impl Operator {
    /// The operators of one level of precedence and their spelling, from
    /// the loosest to the tightest binding, below the conditional.
    const LEVELS: [&'static [(&'static str, Operator)]; 6] = [
        &[("||", Operator::Or)],
        &[("&&", Operator::And)],
        &[("==", Operator::Equal), ("!=", Operator::Unequal)],
        &[
            ("<=", Operator::LessOrEqual),
            (">=", Operator::GreaterOrEqual),
            ("<", Operator::Less),
            (">", Operator::Greater),
        ],
        &[("+", Operator::Plus), ("-", Operator::Minus)],
        &[
            ("*", Operator::Times),
            ("/", Operator::Divided),
            ("%", Operator::Remainder),
        ],
    ];

    /// The operator applied, as C applies it to `unsigned long`; `None`
    /// where it divides by nought, which raises `SIGFPE` in the C library.
    fn applied(self, left: u64, right: u64) -> Option<u64> {
        Some(match self {
            Operator::Or => u64::from(left != 0 || right != 0),
            Operator::And => u64::from(left != 0 && right != 0),
            Operator::Equal => u64::from(left == right),
            Operator::Unequal => u64::from(left != right),
            Operator::Less => u64::from(left < right),
            Operator::Greater => u64::from(left > right),
            Operator::LessOrEqual => u64::from(left <= right),
            Operator::GreaterOrEqual => u64::from(left >= right),
            Operator::Plus => left.wrapping_add(right),
            Operator::Minus => left.wrapping_sub(right),
            Operator::Times => left.wrapping_mul(right),
            Operator::Divided => left.checked_div(right)?,
            Operator::Remainder => left.checked_rem(right)?,
        })
    }
}

impl Rule {
    /// The rule a `Plural-Forms` field's value says.
    ///
    /// # Errors
    ///
    /// [`Error`], where the C library would not read it and would
    /// take the Germanic rule instead.
    pub fn read(field: &str) -> Result<Self, Error> {
        let forms = forms(field)?;
        let at = field.find("plural=").ok_or(Error::Missing)?;
        let program = expression(&field[at + "plural=".len()..])?;
        Ok(Self { forms, program })
    }

    /// The rule the C library takes for a catalogue whose header -- the
    /// translation of its empty message -- is `header` (`extract_plural` of
    /// `plural-exp.c`): the decimal number after the first `nplurals=`
    /// anywhere in it, blanks before it skipped, and the expression after
    /// the first `plural=`, read up to a `;` or the line's end; and the
    /// Germanic rule, two forms and `n != 1`, where the header names either
    /// not, the number is no number or the expression does not read. A
    /// number of nought is taken, as the C library takes it: every count is
    /// then given the first form.
    #[must_use]
    pub fn of_header(header: &str) -> Self {
        let taken = || {
            let number = &header[header.find("nplurals=")? + "nplurals=".len()..];
            let digits = number.trim_start_matches(c_space);
            let length = digits.bytes().take_while(u8::is_ascii_digit).count();
            if length == 0 {
                return None;
            }
            // `strtoul` gives its largest value for a number past it.
            let forms = digits[..length].parse::<usize>().unwrap_or(usize::MAX);
            let source = &header[header.find("plural=")? + "plural=".len()..];
            Some(Self {
                forms,
                program: expression(source).ok()?,
            })
        };
        taken().unwrap_or_else(Self::germanic)
    }

    /// The Germanic rule, two forms and `n != 1`, which the C library takes
    /// for a catalogue that says none, and English uses.
    #[must_use]
    pub fn germanic() -> Self {
        Self {
            forms: 2,
            program: Program::of(&Expression::Binary(
                Operator::Unequal,
                Box::new(Expression::Number),
                Box::new(Expression::Constant(1)),
            )),
        }
    }

    /// The rule of a catalogue whose header is `header`, as the build takes
    /// it: its `Plural-Forms` field, read ([`Rule::read`]) and checked
    /// ([`Rule::checked`]), where no line before it names `nplurals=` or
    /// `plural=` -- so that the rule the build checked is the one the C
    /// library and [`Rule::of_header`] read.
    ///
    /// # Errors
    ///
    /// [`Error::Absent`] for a header without the field,
    /// [`Error::Elsewhere`] naming the first line that names the rule
    /// before it, the field's own error where it does not read or gives a
    /// count no form, and [`Error::Misread`] where the C library would read
    /// the header's rule otherwise all the same.
    pub fn compiled(header: &str) -> Result<Self, Error> {
        for line in header.lines() {
            if let Some(field) = line
                .split_once(':')
                .filter(|(name, _)| name.trim() == "Plural-Forms")
                .map(|(_, field)| field.trim())
            {
                let rule = Self::read(field)?;
                rule.checked()?;
                if Self::of_header(header) != rule {
                    return Err(Error::Misread {
                        field: field.to_owned(),
                    });
                }
                return Ok(rule);
            }
            if line.contains("plural=") || line.contains("nplurals=") {
                return Err(Error::Elsewhere {
                    line: line.to_owned(),
                });
            }
        }
        Err(Error::Absent)
    }

    /// That the rule gives every count from nought to [`CHECKED`] a form
    /// the language has.
    ///
    /// # Errors
    ///
    /// [`Error::Beyond`] for the first count given an index past the
    /// language's forms, and [`Error::Undefined`] for the first it divides
    /// by nought for.
    pub fn checked(&self) -> Result<(), Error> {
        let mut stack = Vec::with_capacity(self.program.depth);
        for count in 0..=CHECKED {
            match self.program.run(count, &mut stack) {
                None => return Err(Error::Undefined { count }),
                Some(form) if usize::try_from(form).is_ok_and(|form| form < self.forms) => {}
                Some(form) => {
                    return Err(Error::Beyond {
                        count,
                        form,
                        forms: self.forms,
                    });
                }
            }
        }
        Ok(())
    }

    /// How many forms the language has (`nplurals`).
    #[must_use]
    pub fn forms(&self) -> usize {
        self.forms
    }

    /// The form the expression gives `count`, as evaluated; `None` where it
    /// divides by nought or gives no index the platform holds. The C
    /// library takes the first form for an index of `forms()` or more.
    #[must_use]
    pub fn form(&self, count: u64) -> Option<usize> {
        let mut stack = Vec::with_capacity(self.program.depth);
        usize::try_from(self.program.run(count, &mut stack)?).ok()
    }

    /// The form of a translation the C library shows for `count`
    /// (`plural_lookup` of `dcigettext.c`): the one the expression gives,
    /// and the first where it gives one past the language's forms or
    /// divides by nought -- where the C library raises `SIGFPE` instead,
    /// which [`Rule::compiled`] keeps from every catalogue that ships.
    #[must_use]
    pub fn chosen(&self, count: u64) -> usize {
        self.form(count)
            .filter(|form| *form < self.forms)
            .unwrap_or(0)
    }
}

/// Whether `character` is a blank C's `isspace` takes in the C locale: a
/// space, a tab, a line feed, a vertical tab, a form feed or a carriage
/// return -- the vertical tab among them, which Rust's ASCII blanks leave
/// out.
const fn c_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// The program of the expression `source` begins with, which ends at its
/// end, a `;` or a line's end, as the C library's lexer ends it.
fn expression(source: &str) -> Result<Program, Error> {
    let mut reader = Reader {
        source,
        at: 0,
        depth: 0,
        nodes: 0,
    };
    let expression = reader.conditional()?;
    reader.skip_space();
    if !reader.rest().is_empty() && !reader.rest().starts_with([';', '\n']) {
        return Err(Error::Syntax { at: reader.at });
    }
    Ok(Program::of(&expression))
}

/// The number of forms a `Plural-Forms` field's value names
/// (`nplurals=`), read as the C library reads it, whether or not its
/// expression reads.
///
/// # Errors
///
/// [`Error::Forms`], where the field names no number, or nought.
pub fn forms(field: &str) -> Result<usize, Error> {
    field
        .find("nplurals=")
        .map(|at| &field[at + "nplurals=".len()..])
        .map(|rest| {
            rest.trim_start_matches(c_space)
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse::<usize>().ok())
        .filter(|forms| *forms > 0)
        .ok_or(Error::Forms)
}

/// A reader of an expression, by recursive descent over C's grammar,
/// bounded by [`DEEPEST`] and [`LONGEST`] so that neither reading nor
/// evaluating nor dropping what was read runs out of stack.
struct Reader<'a> {
    source: &'a str,
    at: usize,
    depth: usize,
    nodes: usize,
}

impl Reader<'_> {
    fn rest(&self) -> &str {
        &self.source[self.at..]
    }

    /// Past the blanks the C library's lexer skips, spaces and tabs.
    fn skip_space(&mut self) {
        let rest = self.rest();
        self.at += rest.len() - rest.trim_start_matches([' ', '\t']).len();
    }

    /// Whether `token` comes next; past it where it does.
    fn took(&mut self, token: &str) -> bool {
        self.skip_space();
        if self.rest().starts_with(token) {
            self.at += token.len();
            true
        } else {
            false
        }
    }

    fn failed<T>(&self) -> Result<T, Error> {
        Err(Error::Syntax { at: self.at })
    }

    /// One level deeper, refused past [`DEEPEST`].
    fn deeper(&mut self) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(Error::Unbounded { at: self.at });
        }
        Ok(())
    }

    /// `expression`, counted against [`LONGEST`].
    fn counted(&mut self, expression: Expression) -> Result<Expression, Error> {
        self.nodes += 1;
        if self.nodes > LONGEST {
            return Err(Error::Unbounded { at: self.at });
        }
        Ok(expression)
    }

    /// `or ? conditional : conditional`, right-associative, or an `or`.
    fn conditional(&mut self) -> Result<Expression, Error> {
        self.deeper()?;
        let read = self.conditional_within();
        self.depth -= 1;
        read
    }

    /// [`Reader::conditional`], one level deeper.
    fn conditional_within(&mut self) -> Result<Expression, Error> {
        let condition = self.level(0)?;
        if !self.took("?") {
            return Ok(condition);
        }
        let then = self.conditional()?;
        if !self.took(":") {
            return self.failed();
        }
        let otherwise = self.conditional()?;
        self.counted(Expression::Conditional(
            Box::new(condition),
            Box::new(then),
            Box::new(otherwise),
        ))
    }

    /// The left-associative operators of `Operator::LEVELS[level]` over
    /// the next level's operands.
    fn level(&mut self, level: usize) -> Result<Expression, Error> {
        let Some(operators) = Operator::LEVELS.get(level) else {
            return self.unary();
        };
        let mut left = self.level(level + 1)?;
        'operands: loop {
            for (spelling, operator) in *operators {
                // `<` is no `<=`, and `!` alone no `!=`: the longer spelling
                // is tried first, and `=` alone is no operator.
                if self.took(spelling) {
                    let right = self.level(level + 1)?;
                    left = self.counted(Expression::Binary(
                        *operator,
                        Box::new(left),
                        Box::new(right),
                    ))?;
                    continue 'operands;
                }
            }
            return Ok(left);
        }
    }

    /// `!` before an operand, right-associative, or an operand.
    fn unary(&mut self) -> Result<Expression, Error> {
        self.skip_space();
        if self.rest().starts_with('!') && !self.rest().starts_with("!=") {
            self.at += 1;
            self.deeper()?;
            let operand = self.unary();
            self.depth -= 1;
            return self.counted(Expression::Not(Box::new(operand?)));
        }
        self.operand()
    }

    /// `n`, a decimal number, or a parenthesised expression.
    fn operand(&mut self) -> Result<Expression, Error> {
        if self.took("(") {
            let inner = self.conditional()?;
            return if self.took(")") {
                Ok(inner)
            } else {
                self.failed()
            };
        }
        if self.took("n") {
            return self.counted(Expression::Number);
        }
        let digits: String = self
            .rest()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if digits.is_empty() {
            return self.failed();
        }
        // The C library's lexer reads a number into `unsigned long`,
        // wrapping as C's multiplication does.
        let value = digits.bytes().fold(0_u64, |value, digit| {
            value.wrapping_mul(10).wrapping_add(u64::from(digit - b'0'))
        });
        self.at += digits.len();
        self.counted(Expression::Constant(value))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{CHECKED, Error, Expression, Reader, Rule};

    /// The rules the catalogues of the tree write, each once as written
    /// (`grep '^"Plural-Forms:' crates/*/po/*.po`, 2026-12-31): the
    /// seventeen spellings of their languages' rules.
    const TREE_S_RULES: [&str; 17] = [
        "nplurals=2; plural=(n != 1);",
        "nplurals=2; plural=(n > 1);",
        "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);",
        "nplurals=4; plural=(n%100==1 ? 1 : n%100==2 ? 2 : n%100==3 || n%100==4 ? 3 : 0);",
        "nplurals=3; plural=(n==1) ? 1 : (n>=2 && n<=4) ? 2 : 0;",
        "nplurals=3; plural=(n==1) ? 0 : (n>=2 && n<=4) ? 1 : 2;",
        "nplurals=3; plural=(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);",
        "nplurals=3; plural=(n==1 ? 0 : (n==0 || (n%100 > 0 && n%100 < 20)) ? 1 : 2);",
        "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && (n%100<10 || n%100>=20) ? 1 : 2);",
        "nplurals=3; plural=(n%10==0 || (n%100>=11 && n%100<=19) ? 2 : n%10==1 && n%100!=11 ? 0 : 1);",
        "nplurals=2; plural=(n!=1);",
        "nplurals=2; plural=(n != 1)",
        "nplurals=4; plural=n==1 ? 3 : n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2;",
        "nplurals=3; plural=n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2;",
        "nplurals=2; plural=(n > 1)",
        "nplurals=4; plural=n==1 ? 3 : n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2",
        "nplurals=2; plural=n != 1;",
    ];

    /// An expression of the plural grammar, written: `n` and numbers,
    /// nested by every operator, `!` and the conditional.
    fn written() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            Just("n".to_owned()),
            (0_u64..120).prop_map(|value| value.to_string())
        ];
        leaf.prop_recursive(4, 24, 3, |inner| {
            prop_oneof![
                inner.clone().prop_map(|operand| format!("!({operand})")),
                (
                    inner.clone(),
                    proptest::sample::select(vec![
                        "||", "&&", "==", "!=", "<", ">", "<=", ">=", "+", "-", "*", "/", "%",
                    ]),
                    inner.clone(),
                )
                    .prop_map(|(left, operator, right)| format!("({left} {operator} {right})")),
                (inner.clone(), inner.clone(), inner).prop_map(|(condition, then, otherwise)| {
                    format!("({condition} ? {then} : {otherwise})")
                }),
            ]
        })
    }

    /// The expression `source` holds, read as a tree.
    fn tree(source: &str) -> Option<Expression> {
        let mut reader = Reader {
            source,
            at: 0,
            depth: 0,
            nodes: 0,
        };
        reader.conditional().ok()
    }

    /// `expression`'s value for `n`, evaluated by recursion over the tree,
    /// as C's semantics say it: the oracle of the laid-out program.
    fn evaluated(expression: &Expression, n: u64) -> Option<u64> {
        match expression {
            Expression::Number => Some(n),
            Expression::Constant(value) => Some(*value),
            Expression::Not(operand) => Some(u64::from(evaluated(operand, n)? == 0)),
            Expression::Binary(super::Operator::Or, left, right) => Some(u64::from(
                evaluated(left, n)? != 0 || evaluated(right, n)? != 0,
            )),
            Expression::Binary(super::Operator::And, left, right) => Some(u64::from(
                evaluated(left, n)? != 0 && evaluated(right, n)? != 0,
            )),
            Expression::Binary(operator, left, right) => {
                operator.applied(evaluated(left, n)?, evaluated(right, n)?)
            }
            Expression::Conditional(condition, then, otherwise) => {
                if evaluated(condition, n)? == 0 {
                    evaluated(otherwise, n)
                } else {
                    evaluated(then, n)
                }
            }
        }
    }

    fn rule(field: &str) -> Rule {
        Rule::read(field).unwrap_or_else(|error| panic!("{field}: {}", atomos_error::said(&error)))
    }

    fn forms(rule: &Rule, numbers: &[u64]) -> Vec<Option<usize>> {
        numbers.iter().map(|number| rule.form(*number)).collect()
    }

    /// Verifies: R9.5. Technique: equivalence partitioning -- a rule of each
    /// shape GNOME's teams write (Germanic, French, East Slavic, Arabic, one
    /// form). Oracle: CLDR 48's samples for the language.
    #[test]
    fn the_rules_gnome_s_teams_write_give_the_forms_cldr_names() {
        // Oracle: the languages' rules as CLDR states them, read by hand
        // for the numbers given (unicode.org's plural rules chart).
        let germanic = rule("nplurals=2; plural=(n != 1);");
        assert_eq!(germanic.forms(), 2);
        assert_eq!(
            forms(&germanic, &[0, 1, 2, 11, 100]),
            [Some(1), Some(0), Some(1), Some(1), Some(1)]
        );
        let french = rule("nplurals=2; plural=(n > 1);");
        assert_eq!(forms(&french, &[0, 1, 2]), [Some(0), Some(0), Some(1)]);
        let east_slavic = rule(
            "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);",
        );
        assert_eq!(
            forms(
                &east_slavic,
                &[1, 21, 11, 2, 4, 22, 12, 14, 5, 0, 111, 101, 25]
            ),
            [
                Some(0),
                Some(0),
                Some(2),
                Some(1),
                Some(1),
                Some(1),
                Some(2),
                Some(2),
                Some(2),
                Some(2),
                Some(2),
                Some(0),
                Some(2)
            ]
        );
        // West Slavic (Czech, Slovak), parenthesised as their teams write it.
        let west_slavic = rule("nplurals=3; plural=(n==1) ? 0 : (n>=2 && n<=4) ? 1 : 2;");
        assert_eq!(
            forms(&west_slavic, &[1, 2, 4, 5, 0]),
            [Some(0), Some(1), Some(1), Some(2), Some(2)]
        );
        let arabic = rule(
            "nplurals=6; plural=n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5;",
        );
        assert_eq!(
            forms(&arabic, &[0, 1, 2, 3, 10, 103, 11, 99, 100, 102]),
            [
                Some(0),
                Some(1),
                Some(2),
                Some(3),
                Some(3),
                Some(3),
                Some(4),
                Some(4),
                Some(5),
                Some(5)
            ]
        );
        let one = rule("nplurals=1; plural=0;");
        assert_eq!(forms(&one, &[0, 1, 2]), [Some(0), Some(0), Some(0)]);
    }

    /// Verifies: R9.5. Technique: decision table -- each pair of operator
    /// levels. Oracle: C's precedence and associativity, as glibc's plural.y
    /// parses them.
    #[test]
    fn the_operators_bind_and_associate_as_c_s_do() {
        // Partition by operator; each case's value is C's.
        let cases: [(&str, u64, u64); 17] = [
            ("1 + 2 * 3", 0, 7),
            ("(1 + 2) * 3", 0, 9),
            ("7 - 2 - 1", 0, 4),
            ("8 / 2 / 2", 0, 2),
            ("n % 3", 7, 1),
            ("!n", 0, 1),
            ("!!n", 5, 1),
            ("n < 2 == 1", 1, 1),
            ("n == 1 || n == 2 && 0", 1, 1),
            ("n ? 1 ? 2 : 3 : 4", 1, 2),
            ("n ? 2 : n ? 3 : 4", 0, 4),
            ("0 - 1", 0, u64::MAX),
            ("n<=1", 1, 1),
            ("n>=1\t", 0, 0),
            // Wrapping as `unsigned long` does.
            ("n + 1", u64::MAX, 0),
            ("n * 2", u64::MAX, u64::MAX - 1),
            ("n - 4", 3, u64::MAX),
        ];
        for (expression, n, value) in cases {
            let read = rule(&format!("nplurals=1; plural={expression};"));
            let mut stack = Vec::new();
            assert_eq!(
                read.program.run(n, &mut stack),
                Some(value),
                "{expression} for {n}"
            );
        }
    }

    /// Verifies: R9.5. Technique: boundary value analysis -- a divisor of
    /// nought, reached and short-circuited. Oracle: C's evaluation order (glibc
    /// would raise SIGFPE).
    #[test]
    fn a_division_by_nought_has_no_form_unless_it_is_never_reached() {
        let divides = rule("nplurals=2; plural=1 / (n - 1);");
        assert_eq!(divides.form(1), None);
        assert_eq!(divides.form(2), Some(1));
        let remainder = rule("nplurals=2; plural=n % 0;");
        assert_eq!(remainder.form(3), None);
        let guarded = rule("nplurals=2; plural=n == 1 || 1 / (n - 1);");
        assert_eq!(guarded.form(1), Some(1));
        let shortcut = rule("nplurals=2; plural=n != 1 && 1 / (n - 1);");
        assert_eq!(shortcut.form(1), Some(0));
        assert_eq!(rule("nplurals=2; plural=n / (n - n);").form(3), None);
        // The conditional evaluates only the arm its test chooses.
        let otherwise = rule("nplurals=3; plural=n==0 ? 0 : 10/n;");
        assert_eq!(otherwise.form(0), Some(0));
        assert_eq!(otherwise.form(5), Some(2));
        assert_eq!(rule("nplurals=8; plural=n!=0 ? 10%n : 7;").form(0), Some(7));
        assert_eq!(rule("nplurals=2; plural=n==0 ? 10/n : 0;").form(0), None);
        assert_eq!(rule("nplurals=2; plural=n==0 && 10/n>1;").form(0), None);
        assert_eq!(rule("nplurals=2; plural=n==0 || 10/n>1;").form(20), Some(0));
    }

    /// Verifies: R9.5. Technique: error guessing -- the mangled and missing
    /// fields of shipped catalogues. Oracle: glibc's plural-exp.c, which falls
    /// back to the Germanic rule for each but a count of nought -- which it
    /// takes, every count then given the first form, a rule of no language
    /// and refused here.
    #[test]
    fn a_field_the_c_library_would_not_read_is_refused() {
        // The mangled rule of four catalogues taken over (System Monitor's
        // be, lt, ru, sr): "<=4 && (n%100<10 || n%100>" lost.
        let cases: [(&str, Error); 16] = [
            (
                "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10=20) ? 1 : 2);",
                Error::Syntax { at: 43 },
            ),
            ("plural=(n != 1);", Error::Forms),
            ("nplurals=0; plural=0;", Error::Forms),
            ("nplurals=two; plural=0;", Error::Forms),
            // The C library looks for `nplurals=` written together.
            ("nplurals = 2; plural=0;", Error::Forms),
            ("nplurals=2;", Error::Missing),
            ("nplurals=2; plural=(n != 1;", Error::Syntax { at: 7 }),
            ("nplurals=2; plural=n ? 1;", Error::Syntax { at: 5 }),
            ("nplurals=2; plural=n x;", Error::Syntax { at: 2 }),
            ("nplurals=2; plural=n + ;", Error::Syntax { at: 4 }),
            ("nplurals=2; plural=;", Error::Syntax { at: 0 }),
            ("nplurals=2; plural=x;", Error::Syntax { at: 0 }),
            ("nplurals=2; plural=n);", Error::Syntax { at: 1 }),
            ("nplurals=2; plural=n 1;", Error::Syntax { at: 2 }),
            ("nplurals=2; plural=n !=;", Error::Syntax { at: 4 }),
            // An arm never evaluated is read for its grammar all the same.
            (
                "nplurals=2; plural=n==0 ? 0 : (10/;",
                Error::Syntax { at: 15 },
            ),
        ];
        for (field, error) in cases {
            assert_eq!(Rule::read(field), Err(error), "{field}");
        }
    }

    /// Verifies: R9.5. Technique: boundary value analysis -- nesting and
    /// length at their bounds and one past them. Oracle: the bounds,
    /// `DEEPEST` and `LONGEST`; reading, evaluating and dropping return.
    #[test]
    fn an_expression_nested_or_long_past_its_bound_is_refused() {
        use super::{DEEPEST, LONGEST};
        let nested = |depth: usize| {
            format!(
                "nplurals=2; plural={}n{};",
                "(".repeat(depth - 1),
                ")".repeat(depth - 1)
            )
        };
        assert_eq!(rule(&nested(DEEPEST)).form(1), Some(1));
        assert!(matches!(
            Rule::read(&nested(DEEPEST + 1)),
            Err(Error::Unbounded { .. })
        ));
        assert!(matches!(
            Rule::read(&format!("nplurals=2; plural={}n;", "!".repeat(100_000))),
            Err(Error::Unbounded { .. })
        ));
        // `n` and then `+n` repeated: one operand, and two nodes a term.
        let long = |terms: usize| format!("nplurals=2; plural=n{};", "+n".repeat(terms));
        assert_eq!(
            rule(&long((LONGEST - 1) / 2)).form(1),
            Some((LONGEST - 1) / 2 + 1)
        );
        assert!(matches!(
            Rule::read(&long(LONGEST / 2)),
            Err(Error::Unbounded { .. })
        ));
    }

    /// Verifies: R9.5. Technique: boundary value analysis -- text after the
    /// expression's semicolon. Oracle: glibc's plural-exp.c, which reads up to
    /// it.
    #[test]
    fn the_expression_ends_at_a_semicolon_as_the_c_library_s_does() {
        // GNOME Text Editor's Basque catalogue writes "(n != 1);9".
        let read = rule("nplurals=2; plural=(n != 1);9");
        assert_eq!(read.form(1), Some(0));
        let spaced = rule("nplurals= 2; plural= n>1 ");
        assert_eq!(spaced.forms(), 2);
        assert_eq!(spaced.form(2), Some(1));
    }

    /// Verifies: R9.5. Technique: boundary value analysis -- the first
    /// count past the forms, the first divisor of nought, and the last count
    /// checked. Oracle: the rules' arithmetic, by hand.
    #[test]
    fn a_rule_is_taken_only_where_every_count_checked_has_a_form() {
        assert_eq!(rule("nplurals=2; plural=(n != 1);").checked(), Ok(()));
        assert_eq!(
            rule("nplurals=2; plural=n;").checked(),
            Err(Error::Beyond {
                count: 2,
                form: 2,
                forms: 2
            })
        );
        assert_eq!(
            rule("nplurals=2; plural=n % (n - 7) > 1;").checked(),
            Err(Error::Undefined { count: 7 })
        );
        // The last count checked is the bound itself, and the one past it is
        // not checked.
        let at_bound = rule(&format!("nplurals=2; plural=n == {CHECKED} ? 2 : 0;"));
        assert_eq!(
            at_bound.checked(),
            Err(Error::Beyond {
                count: CHECKED,
                form: 2,
                forms: 2
            })
        );
        let past = rule(&format!("nplurals=2; plural=n > {CHECKED} ? 2 : 0;"));
        assert_eq!(past.checked(), Ok(()));
        // Past the bound the C library shows the first form, as here.
        assert_eq!(past.chosen(CHECKED + 1), 0);
        assert_eq!(rule("nplurals=2; plural=1 / (n - 1);").chosen(1), 0);
        assert_eq!(rule("nplurals=3; plural=n;").chosen(2), 2);
    }

    /// Verifies: R9.5. Technique: decision table -- the field alone, a line
    /// before it naming each half of the rule, after it, and none. Oracle:
    /// glibc's `extract_plural`, which reads the first of each anywhere in
    /// the header (norms-r14, measured against glibc 2.41: run2 e1).
    #[test]
    fn the_build_takes_the_plural_forms_field_only_where_the_c_library_reads_it() {
        let field = "Plural-Forms: nplurals=2; plural=(n != 1);";
        let ok = format!("Language: de\n{field}\n");
        assert_eq!(Rule::compiled(&ok).map(|rule| rule.forms()), Ok(2));
        let noted = format!("X-Note: nplurals=1; plural=0;\n{field}\n");
        assert_eq!(
            Rule::compiled(&noted),
            Err(Error::Elsewhere {
                line: "X-Note: nplurals=1; plural=0;".to_owned()
            })
        );
        // The C library reads the note's rule: one form.
        assert_eq!(Rule::of_header(&noted).forms(), 1);
        assert_eq!(
            Rule::compiled(&format!("X-A: plural=n\n{field}\n")),
            Err(Error::Elsewhere {
                line: "X-A: plural=n".to_owned()
            })
        );
        // A line after the field changes nothing either reads.
        let after = format!("{field}\nX-Note: nplurals=1; plural=0;\n");
        assert_eq!(Rule::compiled(&after).map(|rule| rule.forms()), Ok(2));
        assert_eq!(Rule::of_header(&after).forms(), 2);
        assert_eq!(Rule::compiled("Language: de\n"), Err(Error::Absent));
        // A carriage return the C library's lexer reads as no token: it
        // takes the Germanic rule, and the build refuses the field.
        assert_eq!(
            Rule::compiled("Plural-Forms: nplurals=2; plural=n > 1\r\n"),
            Err(Error::Misread {
                field: "nplurals=2; plural=n > 1".to_owned()
            })
        );
        assert_eq!(
            Rule::compiled("Plural-Forms: nplurals=2; plural=n;\n"),
            Err(Error::Beyond {
                count: 2,
                form: 2,
                forms: 2
            })
        );
        assert_eq!(
            Rule::compiled("Plural-Forms: nplurals=2;\n"),
            Err(Error::Missing)
        );
    }

    /// Verifies: R9.5. Technique: error guessing -- headers the C library
    /// falls back on. Oracle: glibc's `extract_plural` and `plural.y`'s
    /// lexer, read (glibc 2.41).
    #[test]
    fn the_run_time_reads_the_header_as_the_c_library_does() {
        let germanic = Rule::germanic();
        assert_eq!(germanic.forms(), 2);
        assert_eq!(germanic.chosen(1), 0);
        assert_eq!(germanic.chosen(0), 1);
        for header in [
            "",
            "Language: de\n",
            "Plural-Forms: plural=n;\n",
            "Plural-Forms: nplurals=3;\n",
            "Plural-Forms: nplurals=x; plural=n;\n",
            "Plural-Forms: nplurals=3; plural=n +;\n",
        ] {
            assert_eq!(Rule::of_header(header), germanic, "{header:?}");
        }
        // The blanks `isspace` skips, a vertical tab among them; the line's
        // end ends the expression as a semicolon does.
        let spaced = Rule::of_header("Plural-Forms: nplurals=\u{b}\t3; plural=n%3\nX: 1\n");
        assert_eq!((spaced.forms(), spaced.chosen(2)), (3, 2));
        // A number of nought is taken: every count gets the first form.
        let none = Rule::of_header("Plural-Forms: nplurals=0; plural=n;\n");
        assert_eq!((none.forms(), none.chosen(5)), (0, 0));
        let huge = Rule::of_header("Plural-Forms: nplurals=99999999999999999999999; plural=n;\n");
        assert_eq!((huge.forms(), huge.chosen(7)), (usize::MAX, 7));
    }

    /// Verifies: R9.5. Technique: exhaustive over the tree's rules and the
    /// counts checked. Oracle: the bound, `nplurals`.
    #[test]
    fn every_rule_the_tree_s_catalogues_write_is_checked_in_range() {
        for field in TREE_S_RULES {
            assert_eq!(rule(field).checked(), Ok(()), "{field}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R9.5. Technique: property-based -- every rule the
        /// tree's catalogues write and any count. Oracle: the bound,
        /// `nplurals`: past the counts checked too, no rule a catalogue
        /// ships gives a count a form its language lacks.
        #[test]
        fn the_tree_s_rules_give_any_count_a_form_their_language_has(
            which in 0..TREE_S_RULES.len(),
            count in any::<u64>()
        ) {
            let read = rule(TREE_S_RULES[which]);
            let form = read.form(count);
            prop_assert!(form.is_some_and(|form| form < read.forms()));
        }

        /// Verifies: R9.5. Technique: property-based -- any expression of
        /// the grammar's characters and any count. Oracle: the tree read,
        /// evaluated by recursion as C's semantics say it.
        #[test]
        fn the_laid_out_program_evaluates_as_the_expression_s_tree(
            source in "[n0-9 ()!?:<>=&|%*/+-]{1,40}",
            count in prop_oneof![0_u64..1000, any::<u64>()]
        ) {
            if let (Some(expression), Ok(read)) =
                (tree(&source), Rule::read(&format!("nplurals=9; plural={source}")))
            {
                let mut stack = Vec::new();
                prop_assert_eq!(read.program.run(count, &mut stack), evaluated(&expression, count));
            }
        }

        /// Verifies: R9.5. Technique: property-based -- any expression the
        /// grammar writes, of every operator nested four deep, and any
        /// count. Oracle: the tree read, evaluated by recursion as C's
        /// semantics say it.
        #[test]
        fn the_laid_out_program_evaluates_any_expression_of_the_grammar_as_its_tree(
            source in written(),
            count in prop_oneof![0_u64..1000, any::<u64>()]
        ) {
            prop_assume!(source.len() <= super::LONGEST);
            let expression = tree(&source);
            prop_assert!(expression.is_some(), "{}", source);
            let read = Rule::read(&format!("nplurals=9; plural={source}"));
            prop_assert!(read.is_ok(), "{}: {:?}", source, read);
            if let (Some(expression), Ok(read)) = (expression, read) {
                let mut stack = Vec::new();
                prop_assert_eq!(read.program.run(count, &mut stack), evaluated(&expression, count));
            }
        }

        /// Verifies: R9.5. Technique: property-based -- any field text and
        /// count. Oracle: the parser's contract, a rule or an error, never a
        /// panic.
        #[test]
        fn any_field_reads_or_is_refused_and_a_rule_read_evaluates_everywhere(
            field in "nplurals=[0-9]{1,2}; plural=[n0-9 ()!?:<>=&|%*/+-]{0,40};?",
            count in any::<u64>()
        ) {
            if let Ok(read) = Rule::read(&field) {
                prop_assert!(read.forms() > 0);
                let _ = read.form(count);
            }
        }
    }
}
