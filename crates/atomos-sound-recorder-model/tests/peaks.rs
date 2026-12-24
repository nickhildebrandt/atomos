// SPDX-License-Identifier: GPL-3.0-or-later

//! The peaks and their cache file: the amplitude of a level, the file
//! written and read back, and every way bytes are refused.

use atomos_sound_recorder_model::peaks::{self, Cache, Error, LONGEST, MAGIC, Origin, amplitude};
use atomos_testkit::floats;
use proptest::prelude::*;

/// A cache of three peaks from a file of 1000 bytes.
fn three() -> Cache {
    let origin = Origin {
        size: 1000,
        modified: -5,
    };
    Cache::new(origin, &[0.0, 0.5, 1.0])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_level_s_decibels_are_an_amplitude() {
    assert!((amplitude(0.0) - 1.0).abs() < f32::EPSILON);
    assert!(
        (amplitude(6.0) - 1.0).abs() < f32::EPSILON,
        "above full scale is full"
    );
    assert!((amplitude(-20.0) - 0.1).abs() < 1e-6);
    assert_eq!(amplitude(f64::NEG_INFINITY).to_bits(), 0.0_f32.to_bits());
    assert_eq!(amplitude(f64::NAN).to_bits(), 0.0_f32.to_bits());
}

#[test]
fn a_cache_is_written_and_read_back() {
    let cache = three();
    let bytes = cache.bytes();
    // The format's name, and after it the recording's size: no number of a
    // form between them (Q-535).
    assert_eq!(&bytes[..16], b"atomos-waveform\n");
    assert_eq!(&bytes[..16], &MAGIC);
    assert_eq!(&bytes[16..24], &1000_u64.to_le_bytes());
    assert_eq!(bytes.len(), 16 + 8 + 8 + 4 + 3);
    assert_eq!(&bytes[36..], &[0, 128, 255]);
    let again =
        peaks::read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(again, cache);
    assert_eq!(
        again.origin(),
        Origin {
            size: 1000,
            modified: -5
        }
    );
    let read = again.peaks();
    assert_eq!(read.len(), 3);
    assert!((read[1] - 128.0 / 255.0).abs() < f32::EPSILON);
}

#[test]
fn a_peak_out_of_range_is_clamped() {
    let cache = Cache::new(Origin::default(), &[-1.0, 2.0, f32::NAN])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(&cache.bytes()[36..], &[0, 255, 0]);
}

#[test]
fn every_malformed_file_is_refused_with_its_reason() {
    let bytes = three().bytes();
    assert_eq!(peaks::read(&[]), Err(Error::Truncated));
    assert_eq!(peaks::read(&bytes[..16]), Err(Error::Truncated));
    assert_eq!(peaks::read(&bytes[..20]), Err(Error::Truncated));
    assert_eq!(peaks::read(&bytes[..30]), Err(Error::Truncated));
    assert_eq!(peaks::read(&bytes[..35]), Err(Error::Truncated));
    assert_eq!(peaks::read(&bytes[..38]), Err(Error::Truncated));
    let mut longer = bytes.clone();
    longer.push(7);
    assert_eq!(peaks::read(&longer), Err(Error::Trailing));
    let mut magic = bytes.clone();
    magic[0] = b'A';
    assert_eq!(peaks::read(&magic), Err(Error::Magic));
    let mut counted = bytes;
    counted[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(peaks::read(&counted), Err(Error::Long(u32::MAX as usize)));
    let said: Vec<String> = [
        Error::Magic,
        Error::Truncated,
        Error::Trailing,
        Error::Long(5),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "the file is no waveform cache: it does not begin with \"atomos-waveform\"",
            "the waveform cache ends early",
            "the waveform cache goes on after its peaks",
            "the waveform cache counts 5 peaks, more than 1048576",
        ]
    );
}

#[test]
fn a_cache_holds_at_most_its_longest() {
    let longest = vec![0.25; LONGEST];
    let cache = Cache::new(Origin::default(), &longest)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        peaks::read(&cache.bytes()).map(|read| read.peaks().len()),
        Ok(LONGEST)
    );
    assert_eq!(
        Cache::new(Origin::default(), &vec![0.25; LONGEST + 1]),
        Err(Error::Long(LONGEST + 1))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_cache_reads_back_as_written(
        size in any::<u64>(),
        modified in any::<i64>(),
        peaks in proptest::collection::vec(floats::within(0.0_f32..=1.0), 0..200),
    ) {
        let cache = Cache::new(Origin { size, modified }, &peaks)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let read = peaks::read(&cache.bytes());
        prop_assert_eq!(read.as_ref(), Ok(&cache));
        for (written, back) in peaks.iter().zip(cache.peaks()) {
            prop_assert!((written - back).abs() <= 0.5 / 255.0 + f32::EPSILON);
        }
    }

    #[test]
    fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(cache) = peaks::read(&bytes) {
            prop_assert_eq!(cache.bytes(), bytes);
        }
    }

    #[test]
    fn an_amplitude_is_within_its_range(decibels in any::<f64>()) {
        let amplitude = amplitude(decibels);
        prop_assert!((0.0..=1.0).contains(&amplitude));
    }
}
