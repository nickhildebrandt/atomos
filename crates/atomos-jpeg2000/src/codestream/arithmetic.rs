// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::arithmetic_decoder` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the names and the position kept as a `usize` are
// atomos's own.

//! The MQ arithmetic decoder of T.800 Annex C, the same as JBIG2's of T.88
//! Annex E; its INITDEC, BYTEIN and DECODE follow T.88 Annex G's software
//! conventions. Data that end early read as 0xFF, as C.3.4 says.

/// Qe, NMPS, NLPS and SWITCH of each probability state (T.800 Table C.2).
#[derive(Debug, Clone, Copy)]
struct State {
    qe: u32,
    next_more_probable: u8,
    next_less_probable: u8,
    switch: bool,
}

/// The states of T.800 Table C.2, in its order.
#[rustfmt::skip]
const STATES: [(u32, u8, u8, bool); 47] = [
    (0x5601, 1, 1, true), (0x3401, 2, 6, false), (0x1801, 3, 9, false),
    (0x0AC1, 4, 12, false), (0x0521, 5, 29, false), (0x0221, 38, 33, false),
    (0x5601, 7, 6, true), (0x5401, 8, 14, false), (0x4801, 9, 14, false),
    (0x3801, 10, 14, false), (0x3001, 11, 17, false), (0x2401, 12, 18, false),
    (0x1C01, 13, 20, false), (0x1601, 29, 21, false), (0x5601, 15, 14, true),
    (0x5401, 16, 14, false), (0x5101, 17, 15, false), (0x4801, 18, 16, false),
    (0x3801, 19, 17, false), (0x3401, 20, 18, false), (0x3001, 21, 19, false),
    (0x2801, 22, 19, false), (0x2401, 23, 20, false), (0x2201, 24, 21, false),
    (0x1C01, 25, 22, false), (0x1801, 26, 23, false), (0x1601, 27, 24, false),
    (0x1401, 28, 25, false), (0x1201, 29, 26, false), (0x1101, 30, 27, false),
    (0x0AC1, 31, 28, false), (0x09C1, 32, 29, false), (0x08A1, 33, 30, false),
    (0x0521, 34, 31, false), (0x0441, 35, 32, false), (0x02A1, 36, 33, false),
    (0x0221, 37, 34, false), (0x0141, 38, 35, false), (0x0111, 39, 36, false),
    (0x0085, 40, 37, false), (0x0049, 41, 38, false), (0x0025, 42, 39, false),
    (0x0015, 43, 40, false), (0x0009, 44, 41, false), (0x0005, 45, 42, false),
    (0x0001, 45, 43, false), (0x5601, 46, 46, false),
];

/// The table as states.
const TABLE: [State; 47] = {
    let mut table = [State {
        qe: 0,
        next_more_probable: 0,
        next_less_probable: 0,
        switch: false,
    }; 47];
    let mut index = 0;
    while index < 47 {
        let (qe, next_more_probable, next_less_probable, switch) = STATES[index];
        table[index] = State {
            qe,
            next_more_probable,
            next_less_probable,
            switch,
        };
        index += 1;
    }
    table
};

/// An MQ decoder over a code-block's bytes.
#[derive(Debug)]
pub(crate) struct ArithmeticDecoder<'a> {
    data: &'a [u8],
    /// The C register.
    code: u32,
    /// The A register.
    interval: u32,
    /// The position of the current byte.
    position: usize,
    /// CT: the bits left before the next BYTEIN.
    shift_count: u32,
}

impl<'a> ArithmeticDecoder<'a> {
    /// A decoder at the start of `data` (INITDEC, T.88 Figure G.1).
    pub(crate) fn new(data: &'a [u8]) -> Self {
        let mut decoder = ArithmeticDecoder {
            data,
            code: 0,
            interval: 0,
            position: 0,
            shift_count: 0,
        };
        decoder.code = (u32::from(decoder.current_byte()) ^ 0xFF) << 16;
        decoder.read_byte();
        decoder.code <<= 7;
        decoder.shift_count -= 7;
        decoder.interval = 0x8000;
        decoder
    }

    /// The next decision in `context` (DECODE, T.88 Figure G.2).
    pub(crate) fn read_bit(&mut self, context: &mut Context) -> u32 {
        let state = TABLE[context.index()];
        self.interval -= state.qe;
        if (self.code >> 16) < self.interval && self.interval & 0x8000 != 0 {
            return context.more_probable();
        }
        let less_probable = u32::from((self.code >> 16) >= self.interval);
        let mask = less_probable.wrapping_neg();
        self.code -= (self.interval << 16) & mask;
        let exchange = u32::from(self.interval < state.qe);
        self.interval = (self.interval & !mask) | (state.qe & mask);
        let decision = context.more_probable() ^ exchange ^ less_probable;
        let switched = exchange ^ less_probable;
        if switched & u32::from(state.switch) != 0 {
            context.flip_more_probable();
        }
        context.set_index(if switched == 1 {
            state.next_less_probable
        } else {
            state.next_more_probable
        });
        self.renormalise();
        decision
    }

    /// BYTEIN (T.88 Figure G.3): a 0xFF followed by more than 0x8F is a
    /// marker, past which ones are read.
    fn read_byte(&mut self) {
        if self.current_byte() == 0xFF {
            if self.next_byte() > 0x8F {
                self.shift_count = 8;
            } else {
                self.position += 1;
                self.code = self
                    .code
                    .wrapping_add(0xFE00)
                    .wrapping_sub(u32::from(self.current_byte()) << 9);
                self.shift_count = 7;
            }
        } else {
            self.position += 1;
            self.code = self
                .code
                .wrapping_add(0xFF00)
                .wrapping_sub(u32::from(self.current_byte()) << 8);
            self.shift_count = 8;
        }
    }

    /// RENORMD (T.88 Figure G.4), shifting as many bits at once as both
    /// registers allow.
    fn renormalise(&mut self) {
        while self.interval & 0x8000 == 0 {
            if self.shift_count == 0 {
                self.read_byte();
            }
            let needed = self.interval.leading_zeros() - 16;
            let batch = needed.min(self.shift_count);
            self.interval <<= batch;
            self.code <<= batch;
            self.shift_count -= batch;
        }
    }

    fn current_byte(&self) -> u8 {
        self.data.get(self.position).copied().unwrap_or(0xFF)
    }

    fn next_byte(&self) -> u8 {
        self.data
            .get(self.position.saturating_add(1))
            .copied()
            .unwrap_or(0xFF)
    }
}

/// A context: its probability state's index and its more probable
/// symbol, in the top bit.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Context(u8);

impl Context {
    /// The context at state `index` with 0 the more probable symbol.
    pub(crate) fn reset_to(&mut self, index: u8) {
        self.0 = index;
    }

    fn index(self) -> usize {
        usize::from(self.0 & 0x7F).min(46)
    }

    fn more_probable(self) -> u32 {
        u32::from(self.0 >> 7)
    }

    fn set_index(&mut self, index: u8) {
        self.0 = (self.0 & 0x80) | index;
    }

    fn flip_more_probable(&mut self) {
        self.0 ^= 0x80;
    }
}
