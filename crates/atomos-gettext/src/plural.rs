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

atomos_error::error! {
    /// Why a `Plural-Forms` field does not read as a rule.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
    }
}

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
    expression: Expression,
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
        let source = &field[at + "plural=".len()..];
        let mut reader = Reader {
            source,
            at: 0,
            depth: 0,
            nodes: 0,
        };
        let expression = reader.conditional()?;
        reader.skip_space();
        if !reader.rest().is_empty() && !reader.rest().starts_with(';') {
            return Err(Error::Syntax { at: reader.at });
        }
        Ok(Self { forms, expression })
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
        usize::try_from(evaluated(&self.expression, count)?).ok()
    }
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
            rest.trim_start_matches(|blank: char| blank.is_ascii_whitespace())
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|digits| digits.parse::<usize>().ok())
        .filter(|forms| *forms > 0)
        .ok_or(Error::Forms)
}

/// `expression`'s value for `n`.
fn evaluated(expression: &Expression, n: u64) -> Option<u64> {
    match expression {
        Expression::Number => Some(n),
        Expression::Constant(value) => Some(*value),
        Expression::Not(operand) => Some(u64::from(evaluated(operand, n)? == 0)),
        Expression::Binary(operator, left, right) => {
            let left = evaluated(left, n)?;
            // C's `||` and `&&` evaluate their right side only where the left
            // does not decide: a division by nought there is never reached.
            match (operator, left != 0) {
                (Operator::Or, true) => return Some(1),
                (Operator::And, false) => return Some(0),
                _ => {}
            }
            operator.applied(left, evaluated(right, n)?)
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

    use super::{Error, Rule};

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
            assert_eq!(
                super::evaluated(&read.expression, n),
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

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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
