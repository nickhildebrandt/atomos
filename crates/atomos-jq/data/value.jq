# SPDX-License-Identifier: Apache-2.0
#
# From jaq-json 2.0.3's `src/defs.jq` by Michael Faerber, under the MIT
# licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
# changed for atomos as roadmap M24.46 records.
#
# The definitions of jq's values in the jq language.

# Conversion
def totype(p; e): if p then . else fromjson | if p then . else e end end;
def tonumber : totype(isnumber ; error("cannot parse as number" ));
def toboolean: totype(isboolean; error("cannot parse as boolean"));

# Arrays
def transpose: [range([.[] | length] | max) as $i | [.[][$i]]];

# Indexing
def in(xs)    : . as $x | xs | has     ($x);
def inside(xs): . as $x | xs | contains($x);
def  index($i): indices($i)[ 0];
def rindex($i): indices($i)[-1];

# Formatting
def @json: tojson;

