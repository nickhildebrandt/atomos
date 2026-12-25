/* SPDX-License-Identifier: Apache-2.0 */

/* The toolchain's proof in C: built by the official Clang against the
   target root alone, run under the loader of that root. */

#include <stdio.h>
#include <string.h>
#include <gnu/libc-version.h>

int main(void)
{
    const char *version = gnu_get_libc_version();
    printf("atomos probe: glibc %s\n", version);
    return strcmp(version, "2.44") == 0 ? 0 : 1;
}
