// SPDX-License-Identifier: Apache-2.0

//! The form of MET Norway's symbols, the codes its weather icons are named
//! by (`metno/weathericons`, `weather/legend.csv`): words of lowercase
//! ASCII letters joined by single underscores -- `cloudy`, and a code with
//! its height of the sun, `clearsky_day`, `partlycloudy_night`,
//! `fair_polartwilight` -- at most [`LONGEST`] bytes.
//!
//! **The interface checks a symbol's form, and no list of conditions.**
//! Which codes there are, and what each is drawn as, is the Weather's
//! model's: a code MET adds reaches it as MET sends it, and the model shows
//! it as it shows a code it does not know, rather than the service refusing
//! the whole forecast for one period's symbol. The service and the Weather
//! both hold a symbol to this one form. A symbol of another form -- a
//! capital, a space, a sign -- is no code of MET's, and refuses the answer
//! as any value of another form does.

/// The longest symbol taken, in bytes: MET's longest,
/// `lightssleetshowersandthunder_polartwilight`, is 42.
pub const LONGEST: usize = 64;

/// Whether `symbol` is of a symbol's form: at most [`LONGEST`] bytes of
/// words of lowercase ASCII letters, joined by single underscores.
#[must_use]
pub fn well_formed(symbol: &str) -> bool {
    symbol.len() <= LONGEST
        && symbol
            .split('_')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::{LONGEST, well_formed};

    /// Technique: oracle, MET's own legend. Oracle: MET Norway's list of
    /// its symbols, every code and each height of the sun.
    #[test]
    fn every_code_of_met_s_legend_is_well_formed_with_each_of_its_variants() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/symbols/legends.json"
        );
        let text = std::fs::read_to_string(path).expect("MET's legend");
        let legend: atomos_json::Map<String, atomos_json::Value> =
            atomos_json::from_str(&text).expect("an object");
        let mut checked = 0;
        for (code, entry) in legend.iter().filter(|(code, _)| *code != "_source") {
            assert!(well_formed(code), "{code}");
            for variant in entry["variants"].as_array().into_iter().flatten() {
                let symbol = format!("{code}_{}", variant.as_str().expect("a variant"));
                assert!(well_formed(&symbol), "{symbol}");
                checked += 1;
            }
            checked += 1;
        }
        // 41 codes, 21 of them with three heights of the sun.
        assert_eq!(checked, 41 + 21 * 3);
    }

    /// Technique: partition and boundary value, the longest code and one
    /// past it. Oracle: specification, the form of MET's codes.
    #[test]
    fn a_symbol_of_another_form_is_refused_and_a_code_met_adds_taken() {
        for symbol in ["cloudy", "clearsky_day", "a", "sandstorm_night", "x_y_z"] {
            assert!(well_formed(symbol), "{symbol}");
        }
        let longest = "a".repeat(LONGEST);
        assert!(well_formed(&longest));
        for symbol in [
            "",
            "_day",
            "clearsky_",
            "clearsky__day",
            "Cloudy",
            "rain ",
            "rain-showers",
            "rain2",
            "regn\u{e6}",
            &"a".repeat(LONGEST + 1),
        ] {
            assert!(!well_formed(symbol), "{symbol:?}");
        }
    }
}
