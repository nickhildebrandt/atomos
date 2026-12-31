# Attribution

This crate is atomos's own (Apache-2.0). One file in it quotes another's
data:

- `tests/fixtures/cldr/samples.tsv`, each of 32 languages' own name and its
  weekdays' wide names, and two letters, as the Unicode Common Locale Data
  Repository 49.0.0 writes them: read from the CLDR 49 data ICU4X 2.4.0
  compiles (crates.io's `icu_locale_data` and `icu_datetime_data` 2.4.0),
  and for Tibetan and Dzongkha, which ICU4X does not compile, from
  `common/main/bo.xml` and `common/main/dz.xml` at the tag `release-49` of
  <https://github.com/unicode-org/cldr>. The file's head says how each row
  was read and the digests of the files read. The scripts test of the
  desktop draws a line of each language and holds every character of each
  to a face of the image (the desktop's rulebook, R9.7). Moving to a later
  CLDR is reading the rows anew from that release and naming it in the
  file's head and here.

## Licence

CLDR's data is licensed under the Unicode License v3 (SPDX `Unicode-3.0`).
Its notice, as the Unicode Consortium publishes it, the copyright's years
those of CLDR 49's files:

    UNICODE LICENSE V3

    COPYRIGHT AND PERMISSION NOTICE

    Copyright © 1991-2026 Unicode, Inc.

    NOTICE TO USER: Carefully read the following legal agreement. BY
    DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
    SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
    TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
    DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of data files and any associated documentation (the "Data Files") or
    software and any associated documentation (the "Software") to deal in the
    Data Files or Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, and/or sell
    copies of the Data Files or Software, and to permit persons to whom the
    Data Files or Software are furnished to do so, provided that either (a)
    this copyright and permission notice appear with all copies of the Data
    Files or Software, or (b) this copyright and permission notice appear in
    associated Documentation.

    THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
    KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
    THIRD PARTY RIGHTS.

    IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
    BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
    OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
    WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
    ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
    FILES OR SOFTWARE.

    Except as contained in this notice, the name of a copyright holder shall
    not be used in advertising or otherwise to promote the sale, use or other
    dealings in these Data Files or Software without prior written
    authorization of the copyright holder.
