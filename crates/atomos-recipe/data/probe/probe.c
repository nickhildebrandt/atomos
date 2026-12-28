/* SPDX-License-Identifier: Apache-2.0 */

/* The toolchain's proof in C: compiled and linked in one command by the
   official Clang against the target root alone -- its headers, the
   compiler's own among them (stddef.h), and its libraries -- as a
   configuring script's check is, and run under the loader of that root.
   glibc cancels a thread and walks a stack back through the root's
   unwinder, which it loads by its name, libgcc_s.so.1. It says whether the
   kernel holds the process to a shadow stack (x86_Thread_features), so that
   a run where the line's loader turns it on shows it: the control the
   claim on such a machine is read by. */

#include <execinfo.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <gnu/libc-version.h>

static void *sleeper(void *unused)
{
    (void)unused;
    for (;;)
        pause();
    return NULL;
}

__attribute__((noinline)) static int frames(void)
{
    void *stack[64];
    return backtrace(stack, 64);
}

/* Whether the kernel holds the process to a shadow stack: its status's
   x86_Thread_features names shstk. */
static int shadow_stack(void)
{
    char line[256];
    const char *key = "x86_Thread_features:";
    size_t length = strlen(key);
    int on = 0;
    FILE *status = fopen("/proc/self/status", "r");
    if (status == NULL)
        return 0;
    while (fgets(line, sizeof line, status) != NULL)
        if (strncmp(line, key, length) == 0)
            on = strstr(line + length, "shstk") != NULL;
    fclose(status);
    return on;
}

int main(void)
{
    const char *version = gnu_get_libc_version();
    pthread_t thread;
    void *result = NULL;
    if (pthread_create(&thread, NULL, sleeper, NULL) != 0 || pthread_cancel(thread) != 0
        || pthread_join(thread, &result) != 0)
        return 1;
    int walked = frames();
    printf("atomos probe: glibc %s, thread cancelled %d, frames %d, shadow stack %d\n",
           version, result == PTHREAD_CANCELED, walked, shadow_stack());
    return strcmp(version, "2.44") == 0 && result == PTHREAD_CANCELED && walked > 1 ? 0 : 1;
}
