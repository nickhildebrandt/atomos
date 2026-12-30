# RUN: fish=%fish %fish %s

# A function to display bytes, necessary because GNU and BSD implementations of `od` have different output.
# We used to use xxd, but it's not available everywhere. See #3797.
#
# We use the lowest common denominator format, `-b`, because it should work in all implementations.
# I wish we could use the `-t` flag but it isn't available in every OS we're likely to run on.
#
function display_bytes
    od -b | sed -e 's/  */ /g' -e 's/  *$//'
end

# Verify that our UTF-8 locale produces the expected output.
echo -n A\u00FCA | display_bytes
#CHECK: 0000000 101 303 274 101
#CHECK: 0000004

# Since the previous change was localized to a block it should no
# longer be in effect and we should be back to a UTF-8 locale.
echo -n C\u00FCC | display_bytes
#CHECK: 0000000 103 303 274 103
#CHECK: 0000004

string match \u00f6 \Xc3\Xb6
#CHECK: {{\u00f6}}

math 5 \X2b 5
#CHECK: 10

math 7 \x2b 7
#CHECK: 14

echo \xc3\xb6
# CHECK: {{\u00f6}}
echo \Xc3\Xb6
# CHECK: {{\u00f6}}
# Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the letters
# that are not ASCII -- o with diaeresis, U+00F6 -- are written as the Shell's escapes
# (`\u` and `\U` and their code points) in the command lines and as the
# same escapes within `{{` and `}}` in the checks, since atomos's
# sources are ASCII (CONTRIBUTING, section 1); what is printed and held
# is the same (GPLv2 2(a) notice).
