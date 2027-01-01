// SPDX-License-Identifier: Apache-2.0

//! A result of libpq's as atomos-libpq reads it (decision 0422 section 7,
//! the result reader's bounds; §7: every parser boundary -- what a result
//! holds is the server's answer, whatever any role wrote into the rows):
//! a result made of the input's columns and rows by libpq's own
//! `PQsetvalue()`, then read at every place inside it and at the places
//! just past it.
//!
//! Whatever the shape and the bytes are, the reader answers each value
//! inside the result as it was made -- its bytes whole, a null as none --
//! and nothing at a row or a column past the result's, never a read past
//! it; each column's name, type and format as made, none past the last.
//!
//! Checksums: none.

use atomos_libpq::{Answer, Column, Status};

/// The most columns and rows a result is made of: enough to place a value
/// in every corner and beside each, few enough to stay fast.
const MOST: usize = 6;

/// The input's bytes taken one by one; none once it is spent.
struct Taken<'a>(&'a [u8]);

impl<'a> Taken<'a> {
    /// The next byte, or 0.
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    /// The next `count` bytes, or as many as are left.
    fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

/// One run: a result made of the input, and read inside and past it.
fn exercise(data: &[u8]) {
    let mut taken = Taken(data);
    let columns: Vec<Column> = (0..usize::from(taken.byte()) % (MOST + 1))
        .map(|at| {
            let kind = u32::from(taken.byte());
            Column {
                name: format!("c{at}"),
                kind,
                binary: kind % 2 == 1,
            }
        })
        .collect();
    // A row is made of a value for each column: with no column, no row.
    let height = usize::from(taken.byte()) % (MOST + 1) * usize::from(!columns.is_empty());
    let rows: Vec<Vec<Option<&[u8]>>> = (0..height)
        .map(|_| {
            (0..columns.len())
                .map(|_| match taken.byte() {
                    0 => None,
                    length => Some(taken.bytes(usize::from(length) - 1)),
                })
                .collect()
        })
        .collect();
    let answer = Answer::made(Status::TuplesOk, &columns, &rows)
        .unwrap_or_else(|refused| panic!("a result of {} columns: {refused}", columns.len()));
    assert_eq!(answer.status(), Status::TuplesOk);
    assert_eq!(
        (answer.rows(), answer.columns()),
        (rows.len(), columns.len())
    );
    for (at, column) in columns.iter().enumerate() {
        assert_eq!(answer.column_name(at), Some(column.name.as_str()));
        assert_eq!(answer.column_type(at), Some(column.kind));
        assert_eq!(answer.column_binary(at), Some(column.binary));
    }
    for past in [columns.len(), columns.len() + 1, usize::MAX] {
        assert_eq!(
            (
                answer.column_name(past),
                answer.column_type(past),
                answer.column_binary(past)
            ),
            (None, None, None)
        );
    }
    let places = |count: usize| (0..count).chain([count, count + 1, usize::MAX]);
    for row in places(rows.len()) {
        for column in places(columns.len()) {
            let made = rows.get(row).and_then(|values| values.get(column));
            assert_eq!(
                answer.value(row, column),
                made.copied(),
                "({row}, {column})"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
