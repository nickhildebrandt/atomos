// SPDX-License-Identifier: Apache-2.0

//! A writer of every serialisation RFC 8949 allows a value of definite
//! length, as a "variant encoder" writes it (section 4.1): each argument in
//! any width that holds it, each float in any width that holds it exactly,
//! a map's pairs in any order -- each choice taken from a list of bytes a
//! property test draws. It is written from RFC 8949 section 3 alone, apart
//! from the crate's writer, which it uses for nothing but the narrowest
//! width of a float: that the crate's writer chose it well is the float
//! tests' to show.

use atomos_cbor::{Form, Value, write};

/// Choices, taken in turn and from the start again when they run out.
pub(crate) struct Variant<'a> {
    /// The choices.
    choices: &'a [u8],
    /// How many have been taken.
    taken: usize,
}

/// `value` written with the choices `choices` makes.
pub(crate) fn encoded(value: &Value, choices: &[u8]) -> Vec<u8> {
    let mut variant = Variant { choices, taken: 0 };
    let mut out = Vec::new();
    variant.put(value, &mut out);
    out
}

impl Variant<'_> {
    /// The next choice among `count`.
    fn choose(&mut self, count: usize) -> usize {
        let choice = match self.choices {
            [] => 0,
            choices => usize::from(choices[self.taken % choices.len()]),
        };
        self.taken += 1;
        choice % count
    }

    /// Writes a head of `major` whose argument is `argument`, in a width
    /// chosen among those that hold it.
    fn head(&mut self, out: &mut Vec<u8>, major: u8, argument: u64) {
        let widths: Vec<(u8, usize)> = [(24, 1), (25, 2), (26, 4), (27, 8)]
            .into_iter()
            .filter(|&(_, bytes)| bytes == 8 || argument >> (8 * bytes) == 0)
            .collect();
        let inline = argument < 24;
        let choice = self.choose(widths.len() + usize::from(inline));
        match widths.get(choice) {
            Some(&(information, bytes)) => {
                out.push(major << 5 | information);
                out.extend_from_slice(&argument.to_be_bytes()[8 - bytes..]);
            }
            None => out.push(major << 5 | u8::try_from(argument).expect("below 24")),
        }
    }

    /// Writes `value`.
    fn put(&mut self, value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Integer(integer) => {
                let value = integer.value();
                let (major, argument) = if value < 0 {
                    (1, -1 - value)
                } else {
                    (0, value)
                };
                self.head(out, major, u64::try_from(argument).expect("64 bits"));
            }
            Value::Bytes(bytes) => {
                self.head(out, 2, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Value::Text(text) => {
                self.head(out, 3, text.len() as u64);
                out.extend_from_slice(text.as_bytes());
            }
            Value::Array(items) => {
                self.head(out, 4, items.len() as u64);
                for item in items {
                    self.put(item, out);
                }
            }
            Value::Map(map) => {
                let mut pairs: Vec<&(Value, Value)> = map.iter().collect();
                let mut shuffled = Vec::with_capacity(pairs.len());
                while !pairs.is_empty() {
                    let choice = self.choose(pairs.len());
                    shuffled.push(pairs.remove(choice));
                }
                self.head(out, 5, shuffled.len() as u64);
                for (key, value) in shuffled {
                    self.put(key, out);
                    self.put(value, out);
                }
            }
            Value::Tag(number, content) => {
                self.head(out, 6, *number);
                self.put(content, out);
            }
            Value::Float(float) => self.float(float.value(), out),
            simple => out.extend(write(simple, Form::Deterministic).expect("a simple value")),
        }
    }

    /// Writes `value` in a width chosen among those that hold it exactly:
    /// the narrowest and every wider one, a NaN in its narrowest alone.
    fn float(&mut self, value: f64, out: &mut Vec<u8>) {
        let narrowest =
            write(&Value::from(value), Form::Deterministic).expect("a float has a writing");
        let wider: &[u8] = match narrowest.first() {
            _ if value.is_nan() => &[],
            Some(0xf9) => &[0xfa, 0xfb],
            Some(0xfa) => &[0xfb],
            _ => &[],
        };
        match wider.get(self.choose(wider.len() + 1)) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the value is a single's, exactly"
            )]
            Some(0xfa) => {
                out.push(0xfa);
                out.extend_from_slice(&(value as f32).to_bits().to_be_bytes());
            }
            Some(_) => {
                out.push(0xfb);
                out.extend_from_slice(&value.to_bits().to_be_bytes());
            }
            None => out.extend(narrowest),
        }
    }
}
