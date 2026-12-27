// SPDX-License-Identifier: Apache-2.0

//! The plural form a catalogue's language uses for a count: the C
//! expression its header's `Plural-Forms` gives after `plural=`, evaluated
//! as GNU gettext's own grammar reads it (`intl/plural.y`) -- `n` the
//! count, unsigned arithmetic, `? :`, `||`, `&&`, `==`, `!=`, `<`, `>`,
//! `<=`, `>=`, `+`, `-`, `*`, `/`, `%`, `!` and parentheses -- and
//! evaluated as GNU's `plural_eval` evaluates it: only the arm of `? :`
//! the test chooses, and the right side of `||` and `&&` only where the
//! left does not decide, so that `n==0 ? 0 : 10/n` is 0 for nought. An
//! expression it cannot read, a division by nought it evaluates, or one of
//! more levels than [`DEPTH`] is no form, and the caller says the English
//! one.

/// How many levels an expression may have, the whole expression the
/// first, each `? :` and parenthesis and `!` within one more: the
/// languages' expressions have a few; more is a slip or an attack on the
/// stack.
const DEPTH: usize = 64;

/// The form `expression` chooses for `count`; none where it cannot be
/// read or evaluated.
pub(crate) fn form(expression: &str, count: u64) -> Option<u64> {
    let mut reader = Reader {
        rest: expression.as_bytes(),
        count,
        depth: 0,
        live: true,
    };
    let value = reader.condition()?;
    reader.blank();
    reader.rest.is_empty().then_some(value)
}

/// An expression read and evaluated at once, by precedence.
struct Reader<'a> {
    /// What is left to read.
    rest: &'a [u8],
    /// The count `n` stands for.
    count: u64,
    /// How deep the reading is nested now.
    depth: usize,
    /// Whether what is read now is evaluated: false in a part GNU's
    /// evaluator skips, which is read for its grammar alone.
    live: bool,
}

impl Reader<'_> {
    /// Past the white space before the next token.
    fn blank(&mut self) {
        while let [b' ' | b'\t' | b'\n' | b'\r', rest @ ..] = self.rest {
            self.rest = rest;
        }
    }

    /// Whether `token` comes next, read past it where it does.
    fn eat(&mut self, token: &str) -> bool {
        self.blank();
        match self.rest.strip_prefix(token.as_bytes()) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// One level deeper, or none past [`DEPTH`].
    fn deeper(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= DEPTH).then_some(())
    }

    /// What `read` reads, evaluated only where `live` and what is read
    /// around it are.
    fn guarded(&mut self, live: bool, read: impl FnOnce(&mut Self) -> Option<u64>) -> Option<u64> {
        let around = self.live;
        self.live = around && live;
        let value = read(self);
        self.live = around;
        value
    }

    /// A quotient or a remainder: none for a division by nought where it is
    /// evaluated, nought where it is only read.
    fn divided(&self, value: Option<u64>) -> Option<u64> {
        if self.live { value } else { value.or(Some(0)) }
    }

    /// `or ? condition : condition`, or `or` alone.
    fn condition(&mut self) -> Option<u64> {
        self.deeper()?;
        let test = self.or()?;
        let value = if self.eat("?") {
            let yes = self.guarded(test != 0, Self::condition)?;
            if !self.eat(":") {
                return None;
            }
            let no = self.guarded(test == 0, Self::condition)?;
            if test == 0 { no } else { yes }
        } else {
            test
        };
        self.depth -= 1;
        Some(value)
    }

    /// `and || and ...`.
    fn or(&mut self) -> Option<u64> {
        let mut value = self.and()?;
        while self.eat("||") {
            let right = self.guarded(value == 0, Self::and)?;
            value = u64::from(value != 0 || right != 0);
        }
        Some(value)
    }

    /// `equality && equality ...`.
    fn and(&mut self) -> Option<u64> {
        let mut value = self.equality()?;
        while self.eat("&&") {
            let right = self.guarded(value != 0, Self::equality)?;
            value = u64::from(value != 0 && right != 0);
        }
        Some(value)
    }

    /// `relation == relation`, `!=`, left to right.
    fn equality(&mut self) -> Option<u64> {
        let mut value = self.relation()?;
        loop {
            if self.eat("==") {
                value = u64::from(value == self.relation()?);
            } else if self.eat("!=") {
                value = u64::from(value != self.relation()?);
            } else {
                return Some(value);
            }
        }
    }

    /// `sum < sum`, `>`, `<=`, `>=`, left to right.
    fn relation(&mut self) -> Option<u64> {
        let mut value = self.sum()?;
        loop {
            if self.eat("<=") {
                value = u64::from(value <= self.sum()?);
            } else if self.eat(">=") {
                value = u64::from(value >= self.sum()?);
            } else if self.eat("<") {
                value = u64::from(value < self.sum()?);
            } else if self.eat(">") {
                value = u64::from(value > self.sum()?);
            } else {
                return Some(value);
            }
        }
    }

    /// `product + product`, `-`, unsigned and wrapping as C's.
    fn sum(&mut self) -> Option<u64> {
        let mut value = self.product()?;
        loop {
            if self.eat("+") {
                value = value.wrapping_add(self.product()?);
            } else if self.eat("-") {
                value = value.wrapping_sub(self.product()?);
            } else {
                return Some(value);
            }
        }
    }

    /// `unary * unary`, `/`, `%`; a division by nought evaluated is none.
    fn product(&mut self) -> Option<u64> {
        let mut value = self.unary()?;
        loop {
            if self.eat("*") {
                value = value.wrapping_mul(self.unary()?);
            } else if self.eat("/") {
                let divisor = self.unary()?;
                value = self.divided(value.checked_div(divisor))?;
            } else if self.eat("%") {
                let divisor = self.unary()?;
                value = self.divided(value.checked_rem(divisor))?;
            } else {
                return Some(value);
            }
        }
    }

    /// `! unary`, or a primary.
    fn unary(&mut self) -> Option<u64> {
        if self.eat("!") {
            self.deeper()?;
            let value = u64::from(self.unary()? == 0);
            self.depth -= 1;
            Some(value)
        } else {
            self.primary()
        }
    }

    /// `n`, a number, or `( condition )`.
    fn primary(&mut self) -> Option<u64> {
        if self.eat("(") {
            let value = self.condition()?;
            return self.eat(")").then_some(value);
        }
        if self.eat("n") {
            return Some(self.count);
        }
        let digits = self
            .rest
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        let (number, rest) = self.rest.split_at(digits);
        self.rest = rest;
        std::str::from_utf8(number).ok()?.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{DEPTH, form};

    /// The forms each expression gives the counts, as the GNU gettext
    /// manual's section "Plural forms" lists the languages' rules.
    #[test]
    fn each_language_s_rule_chooses_the_manual_s_form() {
        let cases: [(&str, &[(u64, u64)]); 6] = [
            ("0", &[(0, 0), (1, 0), (5, 0)]),
            ("(n != 1)", &[(0, 1), (1, 0), (2, 1), (100, 1)]),
            ("(n > 1)", &[(0, 0), (1, 0), (2, 1)]),
            (
                "(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2)",
                &[
                    (1, 0),
                    (2, 1),
                    (5, 2),
                    (11, 2),
                    (12, 2),
                    (21, 0),
                    (22, 1),
                    (25, 2),
                    (111, 2),
                ],
            ),
            (
                "(n==1) ? 0 : (n>=2 && n<=4) ? 1 : 2",
                &[(1, 0), (2, 1), (4, 1), (5, 2), (0, 2)],
            ),
            (
                "n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5",
                &[
                    (0, 0),
                    (1, 1),
                    (2, 2),
                    (3, 3),
                    (10, 3),
                    (11, 4),
                    (99, 4),
                    (100, 5),
                    (102, 5),
                ],
            ),
        ];
        for (expression, counts) in cases {
            for (count, expected) in counts {
                assert_eq!(
                    form(expression, *count),
                    Some(*expected),
                    "{expression} at {count}"
                );
            }
        }
    }

    #[test]
    fn sums_and_products_bind_and_wrap_as_c_s_unsigned_long() {
        // `*` before `+`, both left to right, wrapping as unsigned long
        // does where GNU's evaluator computes in it.
        assert_eq!(form("2+3*4", 0), Some(14));
        assert_eq!(form("n*2+1", 3), Some(7));
        assert_eq!(form("n+1", u64::MAX), Some(0));
        assert_eq!(form("n*2", u64::MAX), Some(u64::MAX - 1));
        assert_eq!(form("n-4", 3), Some(u64::MAX));
    }

    #[test]
    fn what_cannot_be_read_or_evaluated_is_no_form() {
        for expression in [
            "",
            "n !=",
            "(n",
            "n)",
            "n ? 1",
            "x",
            "n % 0",
            "n / (n - n)",
            "n 1",
        ] {
            assert_eq!(form(expression, 3), None, "{expression}");
        }
        // The whole expression is the first level, each parenthesis and
        // each `!` one more: DEPTH levels are read, one more is not.
        let nested = |levels: usize| format!("{}n{}", "(".repeat(levels), ")".repeat(levels));
        assert_eq!(form(&nested(DEPTH - 1), 3), Some(3));
        assert_eq!(form(&nested(DEPTH), 3), None);
        let negated = |levels: usize| format!("{}n", "!".repeat(levels));
        assert_eq!(
            form(&negated(DEPTH - 1), 3),
            Some(u64::from((DEPTH - 1) % 2 == 0))
        );
        assert_eq!(form(&negated(DEPTH), 3), None);
    }

    #[test]
    fn a_part_gnu_does_not_evaluate_divides_by_nought_unharmed() {
        // GNU's plural_eval evaluates the arm of `? :` the test chooses,
        // and the right of `||` and `&&` only where the left does not
        // decide: a division by nought there is never reached.
        assert_eq!(form("n==0 ? 0 : 10/n", 0), Some(0));
        assert_eq!(form("n==0 ? 0 : 10/n", 5), Some(2));
        assert_eq!(form("n!=0 ? 10%n : 7", 0), Some(7));
        assert_eq!(form("n!=0 && 10/n>1", 0), Some(0));
        assert_eq!(form("n==0 || 10/n>1", 0), Some(1));
        assert_eq!(form("n==0 || 10/n>1", 20), Some(0));
        // Where it is reached, it is no form.
        assert_eq!(form("n==0 ? 10/n : 0", 0), None);
        assert_eq!(form("n==0 && 10/n>1", 0), None);
        // A skipped part is read for its grammar all the same.
        assert_eq!(form("n==0 ? 0 : (10/", 0), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any text a header may hold is read to a form or to none, never
        /// to a panic.
        #[test]
        fn any_expression_is_read_without_a_panic(
            expression in "[n0-9 ()?:|&=!<>+*/%-]{0,64}",
            count in any::<u64>(),
        ) {
            let _ = form(&expression, count);
        }
    }
}
