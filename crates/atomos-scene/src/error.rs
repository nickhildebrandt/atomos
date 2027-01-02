// SPDX-License-Identifier: Apache-2.0

//! Why a value is no part of a scene, and why bytes are no scene.

use crate::Node;

atomos_error::error! {
    /// Bytes that are no scene: the rule broken, and the byte it was found at.
    #[error("{fault} at byte {at}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// Where: the byte the broken rule was found at, or the first byte of
        /// the fragment that breaks it.
        pub at: usize,
        /// What.
        pub fault: Fault,
    }
}

impl Error {
    /// `fault`, found at `at`.
    #[must_use]
    pub const fn new(at: usize, fault: Fault) -> Self {
        Self { at, fault }
    }
}

atomos_error::error! {
    /// A rule of the scene broken: by a value made, or by bytes read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// A logical length that is no finite number, a length below nought,
        /// or an edge or a place beyond the 32 bits that hold it.
        #[error("a length or a place no 32-bit device coordinate holds")]
        Unrepresentable,
        /// A transform with a coefficient that is no finite number, or that
        /// lies beyond what its 32 bits of fixed point hold.
        #[error("a transform's coefficient no 32-bit fixed-point number holds")]
        TransformUnrepresentable,
        /// An area whose right edge lies left of its left, or whose bottom
        /// lies above its top.
        #[error("an area whose edges are reversed")]
        Unordered,
        /// Corners' radii that overlap along a side, which a scene holds
        /// scaled down.
        #[error("radii too large for their sides")]
        RadiiUnfitted,
        /// A colour channel above its alpha, which no premultiplied colour
        /// has.
        #[error("a colour channel above its alpha")]
        NotPremultiplied,
        /// A border whose opposite sides together are wider than its outline.
        #[error("a border wider than its outline")]
        BorderWiderThanArea,
        /// An item nested deeper than the bound.
        #[error("items nested deeper than {}", crate::MOST_DEPTH)]
        TooDeep,
        /// More fragments than the bound.
        #[error("more than {} fragments", crate::MOST_FRAGMENTS)]
        TooManyFragments,
        /// More items than the bound.
        #[error("more than {} items", crate::MOST_ITEMS)]
        TooManyItems,
        /// More masks than the bound.
        #[error("more than {} masks", crate::MOST_MASKS)]
        TooManyMasks,
        /// A node drawn a second time: twice by one fragment, or by a fragment
        /// while another draws it.
        #[error("node {} drawn twice", .0.0)]
        DrawnTwice(Node),
        /// A node drawn by itself, or by a node it draws.
        #[error("node {} drawn within its own fragment", .0.0)]
        Cycle(Node),
        /// A node drawn that has no fragment.
        #[error("node {} drawn without a fragment", .0.0)]
        NoFragment(Node),
        /// The root drawn by a fragment: it is drawn first, by none.
        #[error("the root drawn by a fragment")]
        RootDrawn,
        /// A node removed whose fragment another fragment draws.
        #[error("node {} removed while it is drawn", .0.0)]
        StillDrawn(Node),
        /// Two layers of one key.
        #[error("layer {0} held twice")]
        LayerTwice(u32),
        /// Bytes that end inside a value.
        #[error("a scene cut short")]
        CutShort,
        /// A number written in more bytes than it takes.
        #[error("a number written longer than it is")]
        Overlong,
        /// A number past what its field holds.
        #[error("a number past its field")]
        Overflow,
        /// A byte that names no kind of what stands there.
        #[error("tag {0}, which names nothing there")]
        UnknownTag(u8),
        /// A scale outside 1 to 4, which no monitor is drawn at (decision
        /// 0341).
        #[error("a scale outside 1 to 4")]
        ScaleOutOfRange,
        /// A node's fragment written twice.
        #[error("node {}'s fragment written twice", .0.0)]
        FragmentTwice(Node),
        /// Fragments written in an order other than the scene's own.
        #[error("fragments out of their order")]
        OutOfOrder,
        /// Bytes after the scene.
        #[error("bytes after the scene")]
        TrailingBytes,
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Fault};
    use crate::Node;

    /// Verifies: REQ-SCENE-8, REQ-SCENE-10. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_says_its_rule_and_a_reading_s_its_byte() {
        let said = [
            (
                Fault::Unrepresentable,
                "a length or a place no 32-bit device coordinate holds",
            ),
            (
                Fault::TransformUnrepresentable,
                "a transform's coefficient no 32-bit fixed-point number holds",
            ),
            (Fault::Unordered, "an area whose edges are reversed"),
            (Fault::RadiiUnfitted, "radii too large for their sides"),
            (Fault::NotPremultiplied, "a colour channel above its alpha"),
            (
                Fault::BorderWiderThanArea,
                "a border wider than its outline",
            ),
            (Fault::TooDeep, "items nested deeper than 256"),
            (Fault::TooManyFragments, "more than 131072 fragments"),
            (Fault::TooManyItems, "more than 1048576 items"),
            (Fault::TooManyMasks, "more than 1048576 masks"),
            (Fault::DrawnTwice(Node(3)), "node 3 drawn twice"),
            (
                Fault::Cycle(Node(4)),
                "node 4 drawn within its own fragment",
            ),
            (
                Fault::NoFragment(Node(5)),
                "node 5 drawn without a fragment",
            ),
            (Fault::RootDrawn, "the root drawn by a fragment"),
            (
                Fault::StillDrawn(Node(6)),
                "node 6 removed while it is drawn",
            ),
            (Fault::LayerTwice(7), "layer 7 held twice"),
            (Fault::CutShort, "a scene cut short"),
            (Fault::Overlong, "a number written longer than it is"),
            (Fault::Overflow, "a number past its field"),
            (Fault::UnknownTag(11), "tag 11, which names nothing there"),
            (Fault::ScaleOutOfRange, "a scale outside 1 to 4"),
            (
                Fault::FragmentTwice(Node(8)),
                "node 8's fragment written twice",
            ),
            (Fault::OutOfOrder, "fragments out of their order"),
            (Fault::TrailingBytes, "bytes after the scene"),
        ];
        for (fault, text) in said {
            assert_eq!(fault.to_string(), text);
        }
        assert_eq!(
            Error::new(9, Fault::CutShort).to_string(),
            "a scene cut short at byte 9"
        );
    }
}
