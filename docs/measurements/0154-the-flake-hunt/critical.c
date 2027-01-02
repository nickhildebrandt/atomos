/* SPDX-License-Identifier: Apache-2.0 */
/* critical.c: LD_PRELOAD shim: a GLib precondition failure prints the stack first. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <stdio.h>
#include <unistd.h>

void g_return_if_fail_warning(const char *domain, const char *function, const char *expression) {
    void *frames[64];
    int n = backtrace(frames, 64);
    dprintf(2, "HUNT-STACK %s %s %s\n", domain ? domain : "-", function ? function : "-", expression ? expression : "-");
    backtrace_symbols_fd(frames, n, 2);
    dprintf(2, "HUNT-STACK-END\n");
    void (*real)(const char *, const char *, const char *) = dlsym(RTLD_NEXT, "g_return_if_fail_warning");
    if (real) real(domain, function, expression);
}
