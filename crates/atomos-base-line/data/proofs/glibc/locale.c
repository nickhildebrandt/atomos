/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-752. Technique: partition. Oracle: specification.

   The C library's locales and character conversion in the system as the
   line lays it, found where the library looks of itself -- no LOCPATH,
   no GCONV_PATH: the C locale and C.UTF-8 (setlocale, nl_langinfo,
   MB_CUR_MAX), UTF-8 decoded and encoded (mbrtowc, wcrtomb, an invalid
   sequence refused), the wide character classes, case and widths of
   Unicode in C.UTF-8 (iswalpha, towupper, wcwidth), a locale the system
   lacks refused; and iconv between UTF-8 and ISO-8859-1, ISO-8859-15,
   UTF-16LE and EUC-JP -- the last a converter that loads a library beside
   it by $ORIGIN -- a character the target lacks refused, an encoding none
   converts refused. Each expected value is the encodings' own (ISO/IEC
   8859-1, -15, RFC 3629, RFC 2781, JIS X 0208 in EUC-JP) and Unicode's
   (its case mapping, East Asian Width), worked out by hand. The model
   read is the release's own localedata and iconvdata tests, never run
   (D-20261225-0414-8). */

/* wcwidth is X/Open's, not ISO C's. */
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <iconv.h>
#include <langinfo.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static int cases;
static int failed;

static void fails(const char *what)
{
    ++failed;
    printf("atomos proof glibc: %s\n", what);
}

static void held(int holds, const char *what)
{
    ++cases;
    if (!holds)
        fails(what);
}

static void locales(void)
{
    held(setlocale(LC_ALL, "C") != NULL, "setlocale C refused");
    held(MB_CUR_MAX == 1, "MB_CUR_MAX in the C locale is not 1");
    held(strcmp(nl_langinfo(CODESET), "ANSI_X3.4-1968") == 0,
         "the C locale's codeset is not ANSI_X3.4-1968");
    held(strcmp(localeconv()->decimal_point, ".") == 0, "the C locale's decimal point is not .");
    held(setlocale(LC_ALL, "atomos_NONE.UTF-8") == NULL, "a locale the system lacks was taken");

    const char *taken = setlocale(LC_ALL, "C.UTF-8");
    held(taken != NULL, "setlocale C.UTF-8 refused: no C.UTF-8 where the library looks");
    if (taken == NULL)
        return;
    held(strcmp(nl_langinfo(CODESET), "UTF-8") == 0, "C.UTF-8's codeset is not UTF-8");
    held(MB_CUR_MAX == 6, "MB_CUR_MAX in C.UTF-8 is not 6");

    mbstate_t state;
    wchar_t wide = 0;
    memset(&state, 0, sizeof state);
    held(mbrtowc(&wide, "\xc3\xa4", 2, &state) == 2 && wide == 0xe4,
         "U+00E4 from its two bytes in UTF-8");
    memset(&state, 0, sizeof state);
    held(mbrtowc(&wide, "\xf0\x9f\x98\x80", 4, &state) == 4 && wide == 0x1f600,
         "U+1F600 from its four bytes in UTF-8");
    memset(&state, 0, sizeof state);
    errno = 0;
    held(mbrtowc(&wide, "\xc3\x28", 2, &state) == (size_t)-1 && errno == EILSEQ,
         "an invalid sequence in UTF-8 not refused with EILSEQ");
    memset(&state, 0, sizeof state);
    errno = 0;
    held(mbrtowc(&wide, "\xc0\xaf", 2, &state) == (size_t)-1 && errno == EILSEQ,
         "an overlong encoding of / not refused with EILSEQ");
    char bytes[8];
    memset(&state, 0, sizeof state);
    held(wcrtomb(bytes, 0x20ac, &state) == 3 && memcmp(bytes, "\xe2\x82\xac", 3) == 0,
         "U+20AC to its three bytes in UTF-8");

    held(iswalpha(0x3b1) && !iswdigit(0x3b1), "U+03B1 is a letter and no digit");
    held(towupper(0xe4) == 0xc4 && towlower(0x10a0) == 0x2d00,
         "the case mappings of U+00E4 and U+10A0");
    held(wcwidth(0x4e00) == 2 && wcwidth(0x301) == 0 && wcwidth(L'a') == 1,
         "the widths of U+4E00, U+0301 and a");
    setlocale(LC_ALL, "C");
}

/* `from` in `source` converted into `target`: whether it gave `to`, all
   of it. */
static int converted(const char *target, const char *source, const char *from, size_t length,
                     const char *to, size_t expected)
{
    iconv_t conversion = iconv_open(target, source);
    if (conversion == (iconv_t)-1) {
        printf("atomos proof glibc: iconv_open %s from %s: %s\n", target, source,
               strerror(errno));
        return 0;
    }
    char out[64];
    char *in = (char *)from;
    char *at = out;
    size_t left = length;
    size_t room = sizeof out;
    size_t done = iconv(conversion, &in, &left, &at, &room);
    iconv_close(conversion);
    return done != (size_t)-1 && left == 0 && (size_t)(at - out) == expected
           && memcmp(out, to, expected) == 0;
}

static void conversions(void)
{
    held(converted("UTF-8", "ISO-8859-1", "Gr\xfc\xdf" "e", 5, "Gr\xc3\xbc\xc3\x9f" "e", 7),
         "ISO-8859-1 to UTF-8");
    held(converted("UTF-8", "ISO-8859-15", "\xa4", 1, "\xe2\x82\xac", 3),
         "ISO-8859-15's euro sign to UTF-8");
    held(converted("UTF-16LE", "UTF-8", "a\xe2\x82\xac", 4, "a\x00\xac\x20", 4),
         "UTF-8 to UTF-16LE");
    held(converted("UTF-8", "EUC-JP", "\xc6\xfc\xcb\xdc", 4, "\xe6\x97\xa5\xe6\x9c\xac", 6),
         "EUC-JP to UTF-8, by a converter that loads its table by $ORIGIN");

    iconv_t conversion = iconv_open("ISO-8859-1", "UTF-8");
    ++cases;
    if (conversion == (iconv_t)-1) {
        fails("iconv_open ISO-8859-1 from UTF-8 refused");
    } else {
        char out[8];
        char *in = (char *)"\xe2\x82\xac";
        char *at = out;
        size_t left = 3;
        size_t room = sizeof out;
        errno = 0;
        if (iconv(conversion, &in, &left, &at, &room) != (size_t)-1 || errno != EILSEQ)
            fails("the euro sign into ISO-8859-1 not refused with EILSEQ");
        iconv_close(conversion);
    }
    errno = 0;
    held(iconv_open("UTF-8", "ATOMOS-NO-SUCH-ENCODING") == (iconv_t)-1 && errno == EINVAL,
         "an encoding none converts not refused with EINVAL");
}

int main(void)
{
    locales();
    conversions();
    printf("atomos proof glibc: locales and conversion, %d cases, %d failed\n", cases, failed);
    return failed == 0 ? 0 : 1;
}
