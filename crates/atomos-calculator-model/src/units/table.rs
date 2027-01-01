// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/unit.vala`; ported to Rust, each rounded factor an exact
//! definition.
//!
//! The table of lib/unit.vala's `UnitManager.get_default`: every category
//! and every unit in upstream's order, with upstream's identifiers, names
//! and symbol lists byte for byte, and each conversion an exact affine map.
//!
//! Where upstream wrote a rounded factor, the unit's exact definition stands
//! here, and a comment above the unit gives upstream's value and the
//! definition (the porting specification, 13 #21). The currencies are left
//! out with the rest of the exchange rates (12.4).

use atomos_gettext::Message;
use atomos_multiprecision::Rational;

use super::{Category, Conversion, PiExponent, SYMBOLS_CONTEXT, Unit};

/// A category of upstream's identifier and name.
fn category(identifier: &'static str, name: &'static str, units: Vec<Unit>) -> Category {
    Category {
        identifier,
        name: Message::new(name),
        units,
    }
}

/// A unit of upstream's identifier, name and comma-separated symbols; an
/// empty list is no symbols, and no message.
fn unit(
    identifier: &'static str,
    name: &'static str,
    symbols: &'static str,
    conversion: Conversion,
) -> Unit {
    let symbols = (!symbols.is_empty()).then(|| Message::in_context(SYMBOLS_CONTEXT, symbols));
    Unit {
        identifier,
        name: Message::new(name),
        symbols,
        conversion,
    }
}

/// `numerator / denominator`, exactly.
fn fraction(numerator: u128, denominator: u128) -> Rational {
    Rational::fraction(numerator, denominator)
}

/// The base unit itself.
fn identity() -> Conversion {
    times(1)
}

/// `factor` base units, an integer.
fn times(factor: u128) -> Conversion {
    ratio(factor, 1)
}

/// `digits / 10^places` base units: a decimal fraction as it is written.
fn decimal(digits: u128, places: u32) -> Conversion {
    ratio(digits, 10u128.pow(places))
}

/// `numerator / denominator` base units.
fn ratio(numerator: u128, denominator: u128) -> Conversion {
    Conversion {
        offset: Rational::new(),
        factor: fraction(numerator, denominator),
        pi: PiExponent::Zero,
    }
}

/// `pi / denominator` base units: an angle.
fn pi_over(denominator: u128) -> Conversion {
    Conversion {
        offset: Rational::new(),
        factor: fraction(1, denominator),
        pi: PiExponent::One,
    }
}

/// `numerator / pi` base units: the parsec.
fn over_pi(numerator: u128) -> Conversion {
    Conversion {
        offset: Rational::new(),
        factor: fraction(numerator, 1),
        pi: PiExponent::MinusOne,
    }
}

/// `(value + offset) * factor` base units: a temperature scale whose zero
/// is not the base unit's.
fn shifted(offset: Rational, factor: Rational) -> Conversion {
    Conversion {
        offset,
        factor,
        pi: PiExponent::Zero,
    }
}

/// Every category, in upstream's order, the currencies left out.
pub(super) fn categories() -> Vec<Category> {
    vec![
        category("angle", "Angle", angle()),
        category("length", "Length", length()),
        category("area", "Area", area()),
        category("volume", "Volume", volume()),
        category("weight", "Mass", weight()),
        category("speed", "Speed", speed()),
        category("duration", "Duration", duration()),
        category("frequency", "Frequency", frequency()),
        category("temperature", "Temperature", temperature()),
        category("energy", "Energy", energy()),
        category("pressure", "Pressure", pressure()),
        category("digitalstorage", "Digital Storage", digitalstorage()),
        category("numberbase", "Number Base", numberbase()),
    ]
}

/// The units of the category `angle`, in upstream's order.
fn angle() -> Vec<Unit> {
    vec![
        unit(
            "degree",
            "Degrees (Decimal)",
            "degree,degrees,deg",
            pi_over(180),
        ),
        unit(
            "dms",
            "Degrees (D\u{b0}M\u{2032}S\u{2033})",
            "",
            pi_over(180),
        ),
        unit("radian", "Radians", "radian,radians,rad", identity()),
        unit("gradian", "Gradians", "gradian,gradians,grad", pi_over(200)),
    ]
}

/// The units of the category `length`, in upstream's order.
fn length() -> Vec<Unit> {
    vec![
        // Upstream: 30857000000000000; exactly 648000/pi astronomical units (IAU 2015 B2).
        unit(
            "parsec",
            "Parsecs",
            "parsec,parsecs,pc",
            over_pi(648_000 * 149_597_870_700),
        ),
        unit(
            "lightyear",
            "Light Years",
            "lightyear,lightyears,ly",
            times(9_460_730_472_580_800),
        ),
        unit(
            "astronomical-unit",
            "Astronomical Units",
            "au",
            times(149_597_870_700),
        ),
        // Upstream: 1/22.49718785151856; exactly 1.75 inches (EIA-310).
        unit("rack-unit", "Rack Units", "U", decimal(4445, 5)),
        unit("nautical-mile", "Nautical Miles", "nmi", times(1852)),
        unit("mile", "Miles", "mile,miles,mi", decimal(1_609_344, 3)),
        unit(
            "kilometer",
            "Kilometers",
            "kilometer,kilometers,km,kms",
            times(1000),
        ),
        unit("cable", "Cables", "cable,cables,cb", decimal(219_456, 3)),
        unit(
            "fathom",
            "Fathoms",
            "fathom,fathoms,ftm",
            decimal(18_288, 4),
        ),
        unit("meter", "Meters", "meter,meters,m", identity()),
        unit("yard", "Yards", "yard,yards,yd", decimal(9144, 4)),
        unit("foot", "Feet", "foot,feet,ft", decimal(3048, 4)),
        unit("inch", "Inches", "inch,inches,in", decimal(254, 4)),
        unit(
            "centimeter",
            "Centimeters",
            "centimeter,centimeters,cm,cms",
            decimal(1, 2),
        ),
        unit(
            "millimeter",
            "Millimeters",
            "millimeter,millimeters,mm",
            decimal(1, 3),
        ),
        unit(
            "micrometer",
            "Micrometers",
            "micrometer,micrometers,um",
            decimal(1, 6),
        ),
        unit(
            "nanometer",
            "Nanometers",
            "nanometer,nanometers,nm",
            decimal(1, 9),
        ),
        // Upstream: 0.000352777778; exactly 1/72 inch.
        unit(
            "point",
            "Desktop Publishing Points",
            "point,pt,points,pts",
            ratio(254, 720_000),
        ),
    ]
}

/// The units of the category `area`, in upstream's order.
fn area() -> Vec<Unit> {
    vec![
        unit("hectare", "Hectares", "hectare,hectares,ha", times(10_000)),
        unit("acre", "Acres", "acre,acres", decimal(40_468_564_224, 7)),
        unit(
            "square-mile",
            "Square Miles",
            "mi\u{b2}",
            decimal(2_589_988_110_336, 6),
        ),
        // Upstream: 1/10.763910417; exactly 0.3048 squared.
        unit(
            "square-foot",
            "Square Feet",
            "ft\u{b2}",
            decimal(9_290_304, 8),
        ),
        unit(
            "square-kilometer",
            "Square Kilometers",
            "km\u{b2}",
            times(1_000_000),
        ),
        unit("square-meter", "Square Meters", "m\u{b2}", identity()),
        unit(
            "square-centimeter",
            "Square Centimeters",
            "cm\u{b2}",
            decimal(1, 4),
        ),
        unit(
            "square-millimeter",
            "Square Millimeters",
            "mm\u{b2}",
            decimal(1, 6),
        ),
    ]
}

/// The units of the category `volume`, in upstream's order.
fn volume() -> Vec<Unit> {
    vec![
        unit("cubic-meter", "Cubic Meters", "m\u{b3}", times(1000)),
        unit(
            "imperial-gallon",
            "British Gallons",
            "imp_gallon,imp_gallons,imp_gal",
            decimal(454_609, 5),
        ),
        // Upstream: 3.785412; exactly 231 cubic inches.
        unit(
            "gallon",
            "US Gallons",
            "gallon,gallons,gal",
            decimal(3_785_411_784, 9),
        ),
        unit("litre", "Liters", "litre,litres,liter,liters,L", identity()),
        // Upstream: 0.9463529; exactly a quarter US gallon.
        unit(
            "quart",
            "US Quarts",
            "quart,quarts,qt",
            decimal(946_352_946, 9),
        ),
        unit(
            "imperial-pint",
            "British Pints",
            "imp_pint,imp_pints,imp_pt",
            decimal(56_826_125, 8),
        ),
        // Upstream: 0.4731765; exactly an eighth US gallon.
        unit("pint", "US Pints", "pint,pints,pt", decimal(473_176_473, 9)),
        unit("cup", "Metric Cups", "cup,cups,cp", decimal(25, 2)),
        unit(
            "millilitre",
            "Milliliters",
            "millilitre,millilitres,milliliter,milliliters,mL,cm\u{b3}",
            decimal(1, 3),
        ),
        unit(
            "microlitre",
            "Microliters",
            "mm\u{b3},\u{3bc}L,uL",
            decimal(1, 6),
        ),
    ]
}

/// The units of the category `weight`, in upstream's order.
fn weight() -> Vec<Unit> {
    vec![
        unit("tonne", "Tonnes", "tonne,tonnes", times(1000)),
        unit(
            "kilograms",
            "Kilograms",
            "kilogram,kilograms,kilogramme,kilogrammes,kg,kgs",
            identity(),
        ),
        unit(
            "pound",
            "Pounds",
            "pound,pounds,lb,lbs",
            decimal(45_359_237, 8),
        ),
        // Upstream: 0.02834952; exactly 1/16 pound.
        unit(
            "ounce",
            "Ounces",
            "ounce,ounces,oz",
            decimal(28_349_523_125, 12),
        ),
        unit(
            "troy-ounce",
            "Troy Ounces",
            "Troy ounce,Troy ounces,ozt",
            decimal(311_034_768, 10),
        ),
        unit(
            "gram",
            "Grams",
            "gram,grams,gramme,grammes,g",
            decimal(1, 3),
        ),
        unit(
            "milligram",
            "Milligrams",
            "milligram,milligrams,milligramme,milligrammes,mg",
            decimal(1, 6),
        ),
        unit(
            "microgram",
            "Micrograms",
            "microgram,micrograms,microgramme,microgrammes,\u{3bc}g,ug",
            decimal(1, 9),
        ),
        // Upstream: 6.350293; exactly 14 pounds.
        unit("stone", "Stone", "stone,st,stones", decimal(635_029_318, 8)),
    ]
}

/// The units of the category `speed`, in upstream's order.
fn speed() -> Vec<Unit> {
    vec![
        unit(
            "kilometers-hour",
            "Kilometers per Hour",
            "kilometers per hour,kmph,kmh,kph",
            ratio(1000, 3600),
        ),
        // Upstream: 1/2.23693629; exactly 1609.344/3600.
        unit(
            "miles-hour",
            "Miles per Hour",
            "milesph,miles per hour,mi/h,miph,mph",
            decimal(44_704, 5),
        ),
        unit(
            "meters-second",
            "Meters per Second",
            "meters per second,mps",
            identity(),
        ),
        // Upstream: 1/3.28084; exactly 0.3048.
        unit(
            "feet-second",
            "Feet per Second",
            "fps,feet per second,feetps",
            decimal(3048, 4),
        ),
        // Upstream: 1/1.94384449; exactly 1852/3600.
        unit("knot", "Knots", "kt,kn,nd,knot,knots", ratio(1852, 3600)),
    ]
}

/// The units of the category `duration`, in upstream's order.
fn duration() -> Vec<Unit> {
    vec![
        unit(
            "century",
            "Centuries",
            "century,centuries",
            times(3_155_760_000),
        ),
        unit("decade", "Decades", "decade,decades", times(315_576_000)),
        unit("year", "Years", "year,years", times(31_557_600)),
        unit("month", "Months", "month,months", times(2_629_800)),
        unit("week", "Weeks", "week,weeks", times(604_800)),
        unit("day", "Days", "day,days", times(86_400)),
        unit("hour", "Hours", "hour,hours", times(3600)),
        unit("minute", "Minutes", "minute,minutes", times(60)),
        unit("second", "Seconds", "second,seconds,s", identity()),
        unit(
            "millisecond",
            "Milliseconds",
            "millisecond,milliseconds,ms",
            decimal(1, 3),
        ),
        unit(
            "microsecond",
            "Microseconds",
            "microsecond,microseconds,us,\u{3bc}s",
            decimal(1, 6),
        ),
        unit(
            "nanosecond",
            "Nanoseconds",
            "nanosecond,nanoseconds,ns",
            decimal(1, 9),
        ),
    ]
}

/// The units of the category `frequency`, in upstream's order.
fn frequency() -> Vec<Unit> {
    vec![
        unit("hertz", "Hertz", "hertz,Hz", identity()),
        unit("kilohertz", "Kilohertz", "kilohertz,kHz", times(1000)),
        unit("megahertz", "Megahertz", "megahertz,MHz", times(1_000_000)),
        unit(
            "gigahertz",
            "Gigahertz",
            "gigahertz,GHz",
            times(1_000_000_000),
        ),
        unit(
            "terahertz",
            "Terahertz",
            "terahertz,THz",
            times(1_000_000_000_000),
        ),
    ]
}

/// The units of the category `temperature`, in upstream's order.
fn temperature() -> Vec<Unit> {
    vec![
        unit(
            "degree-celsius",
            "Celsius",
            "degC,\u{b0}C,\u{2da}C,C,c,Celsius,celsius",
            shifted(fraction(27_315, 100), fraction(1, 1)),
        ),
        unit(
            "degree-fahrenheit",
            "Fahrenheit",
            "degF,\u{b0}F,\u{2da}F,F,f,Fahrenheit,fahrenheit",
            shifted(fraction(45_967, 100), fraction(5, 9)),
        ),
        unit("degree-kelvin", "Kelvin", "k,K,Kelvin,kelvin", identity()),
        unit(
            "degree-rankine",
            "Rankine",
            "degR,\u{b0}R,\u{2da}R,\u{b0}Ra,\u{2da}Ra,r,R,Rankine,rankine",
            ratio(5, 9),
        ),
    ]
}

/// The units of the category `energy`, in upstream's order.
fn energy() -> Vec<Unit> {
    vec![
        unit("joule", "Joules", "Joule,J,joule,joules", identity()),
        unit(
            "kilojoule",
            "Kilojoules",
            "KJ,kilojoules,kilojoule",
            times(1000),
        ),
        unit(
            "megajoule",
            "Megajoules",
            "MJ,megajoules,megajoule",
            times(1_000_000),
        ),
        unit(
            "kilowatthour",
            "Kilowatt-Hours",
            "kwh,kWh,kilowatt-hour,kilowatthour",
            times(3_600_000),
        ),
        // Upstream: 1054.350264489; exactly the thermochemical unit, 4.184 x 453.59237 x 5/9.
        unit(
            "btu",
            "British Thermal Units",
            "btu,BTU",
            ratio(23_722_880_951, 22_500_000),
        ),
        unit(
            "calorie",
            "Calories",
            "calories,calorie,cal",
            decimal(4184, 3),
        ),
        unit(
            "kilocalorie",
            "Kilocalories",
            "kilocalories,kilocalorie,kcal",
            times(4184),
        ),
        unit("erg", "Ergs", "ergs,erg", decimal(1, 7)),
        unit(
            "ev",
            "Electron Volts",
            "electronvolt,electronvolts,ev",
            decimal(1_602_176_634, 28),
        ),
        unit(
            "ftlb",
            "Foot-Pounds",
            "foot-pound,foot-pounds,ft-lb,ft-lbs",
            decimal(13_558_179_483_314_004, 16),
        ),
    ]
}

/// The units of the category `pressure`, in upstream's order.
fn pressure() -> Vec<Unit> {
    vec![
        unit("pascal", "Pascals", "Pascal,pascal,Pa", identity()),
        unit(
            "kilopascal",
            "Kilopascals",
            "Kilopascal,kilopascal,kPa",
            times(1000),
        ),
        unit(
            "hectopascal",
            "Hectopascals",
            "Hectopascal,hectopascal,hPa",
            times(100),
        ),
        unit("bar", "Bars", "Bar,bar", times(100_000)),
        unit(
            "atm",
            "Standard Atmospheres",
            "Standard Atmosphere,Standard atmosphere,standard atmosphere,Atm,atm",
            times(101_325),
        ),
        unit(
            "mmhg",
            "Millimeters of Mercury",
            "Millimeter of Mercury,millimeter of mercury,mmHg",
            decimal(133_322_387_415, 9),
        ),
        // Upstream: 3386.38; exactly 25.4 conventional millimetres of mercury.
        unit(
            "inhg",
            "Inches of Mercury",
            "Inch of Mercury,inch of mercury,inHg",
            decimal(3_386_388_640_341, 9),
        ),
        // Upstream: 6894.759; exactly 0.45359237 x 9.80665 / 0.0254^2.
        unit(
            "psi",
            "Pounds per Square Inch",
            "Pound per Square Inch,pound per square inch,psi",
            ratio(8_896_443_230_521, 1_290_320_000),
        ),
    ]
}

/// The units of the category `digitalstorage`, in upstream's order.
#[expect(clippy::too_many_lines, reason = "a table of 35 units, one entry each")]
fn digitalstorage() -> Vec<Unit> {
    vec![
        unit("bit", "Bits", "bit,bits,b", ratio(1, 8)),
        unit("byte", "Bytes", "byte,bytes,B", identity()),
        unit("nibble", "Nibbles", "nibble,nibbles", ratio(1, 2)),
        unit(
            "kilobit",
            "Kilobits",
            "kilobit,kilobits,kb,Kb",
            ratio(1000u128.pow(1), 8),
        ),
        unit(
            "kilobyte",
            "Kilobytes",
            "kilobyte,kilobytes,kB,KB",
            times(1000u128.pow(1)),
        ),
        unit(
            "kibibit",
            "Kibibits",
            "kibibit,kibibits,Kib",
            ratio(1024u128.pow(1), 8),
        ),
        unit(
            "kibibyte",
            "Kibibytes",
            "kibibyte,kibibytes,KiB",
            times(1024u128.pow(1)),
        ),
        unit(
            "megabit",
            "Megabits",
            "megabit,megabits,Mb",
            ratio(1000u128.pow(2), 8),
        ),
        unit(
            "megabyte",
            "Megabytes",
            "megabyte,megabytes,MB",
            times(1000u128.pow(2)),
        ),
        unit(
            "mebibit",
            "Mebibits",
            "mebibit,mebibits,Mib",
            ratio(1024u128.pow(2), 8),
        ),
        unit(
            "mebibyte",
            "Mebibytes",
            "mebibyte,mebibytes,MiB",
            times(1024u128.pow(2)),
        ),
        unit(
            "gigabit",
            "Gigabits",
            "gigabit,gigabits,Gb",
            ratio(1000u128.pow(3), 8),
        ),
        unit(
            "gigabyte",
            "Gigabytes",
            "gigabyte,gigabytes,GB",
            times(1000u128.pow(3)),
        ),
        unit(
            "gibibit",
            "Gibibits",
            "gibibit,gibibits,Gib",
            ratio(1024u128.pow(3), 8),
        ),
        unit(
            "gibibyte",
            "Gibibytes",
            "gibibyte,gibibytes,GiB",
            times(1024u128.pow(3)),
        ),
        unit(
            "terabit",
            "Terabits",
            "terabit,terabits,Tb",
            ratio(1000u128.pow(4), 8),
        ),
        unit(
            "terabyte",
            "Terabytes",
            "terabyte,terabytes,TB",
            times(1000u128.pow(4)),
        ),
        unit(
            "tebibit",
            "Tebibits",
            "tebibit,tebibits,Tib",
            ratio(1024u128.pow(4), 8),
        ),
        unit(
            "tebibyte",
            "Tebibytes",
            "tebibyte,tebibytes,TiB",
            times(1024u128.pow(4)),
        ),
        unit(
            "petabit",
            "Petabits",
            "petabit,petabits,Pb",
            ratio(1000u128.pow(5), 8),
        ),
        unit(
            "petabyte",
            "Petabytes",
            "petabyte,petabytes,PB",
            times(1000u128.pow(5)),
        ),
        unit(
            "pebibit",
            "Pebibits",
            "pebibit,pebibits,Pib",
            ratio(1024u128.pow(5), 8),
        ),
        unit(
            "pebibyte",
            "Pebibytes",
            "pebibyte,pebibytes,PiB",
            times(1024u128.pow(5)),
        ),
        unit(
            "exabit",
            "Exabits",
            "exabit,exabits,Eb",
            ratio(1000u128.pow(6), 8),
        ),
        unit(
            "exabyte",
            "Exabytes",
            "exabyte,exabytes,EB",
            times(1000u128.pow(6)),
        ),
        unit(
            "exbibit",
            "Exbibits",
            "exbibit,exbibits,Eib",
            ratio(1024u128.pow(6), 8),
        ),
        unit(
            "exbibyte",
            "Exbibytes",
            "exbibyte,exbibytes,EiB",
            times(1024u128.pow(6)),
        ),
        unit(
            "zettabit",
            "Zettabits",
            "zettabit,zettabits,Zb",
            ratio(1000u128.pow(7), 8),
        ),
        unit(
            "zettabyte",
            "Zettabytes",
            "zettabyte,zettabytes,ZB",
            times(1000u128.pow(7)),
        ),
        unit(
            "zebibit",
            "Zebibits",
            "zebibit,zebibits,Zib",
            ratio(1024u128.pow(7), 8),
        ),
        unit(
            "zebibyte",
            "Zebibytes",
            "zebibyte,zebibytes,ZiB",
            times(1024u128.pow(7)),
        ),
        unit(
            "yottabit",
            "Yottabits",
            "yottabit,yottabits,Yb",
            ratio(1000u128.pow(8), 8),
        ),
        unit(
            "yottabyte",
            "Yottabytes",
            "yottabyte,yottabytes,YB",
            times(1000u128.pow(8)),
        ),
        unit(
            "yobibit",
            "Yobibits",
            "yobibit,yobibits,Yib",
            ratio(1024u128.pow(8), 8),
        ),
        unit(
            "yobibyte",
            "Yobibytes",
            "yobibyte,yobibytes,YiB",
            times(1024u128.pow(8)),
        ),
    ]
}

/// The units of the category `numberbase`, in upstream's order.
fn numberbase() -> Vec<Unit> {
    vec![
        unit("2", "Binary", "", identity()),
        unit("8", "Octal", "", identity()),
        unit("10", "Decimal", "", identity()),
        unit("16", "Hexadecimal", "", identity()),
    ]
}
