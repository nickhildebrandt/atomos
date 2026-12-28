/* SPDX-License-Identifier: Apache-2.0 */

/* The probes' breakers: the C and the C++ probe run again under the root's
   loader, once with a library directory that holds the root's libraries
   but libgcc_s.so.1 and its links, once without the unwinder's files as
   well -- so that the probes are shown to rest on the root's unwinder and
   on nothing else. Without libgcc_s.so.1 glibc cannot cancel a thread or
   leave one by pthread_exit, and says so as it ends the program; without
   the unwinder the C++ probe, which names libunwind.so.1, does not start.
   Its arguments: the root's library directory, its loader, the C probe and
   the C++ probe. It ends 0 when every breaker fails as it should. */

#include <dirent.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* A directory `made` of links to every file of `libraries` but those whose
   names start with one of `left` (`count` of them). */
static int without(const char *libraries, const char *made, const char *const *left,
                   size_t count)
{
    char from[4096];
    char to[4096];
    DIR *directory = opendir(libraries);
    struct dirent *entry;
    if (directory == NULL || mkdir(made, 0755) != 0)
        return -1;
    while ((entry = readdir(directory)) != NULL) {
        int skipped = entry->d_name[0] == '.';
        for (size_t each = 0; each < count; ++each)
            skipped |= strncmp(entry->d_name, left[each], strlen(left[each])) == 0;
        if (skipped)
            continue;
        snprintf(from, sizeof from, "%s/%s", libraries, entry->d_name);
        snprintf(to, sizeof to, "%s/%s", made, entry->d_name);
        if (symlink(from, to) != 0) {
            closedir(directory);
            return -1;
        }
    }
    closedir(directory);
    return 0;
}

/* Runs `program` under `loader` with `libraries` as its only library
   directory; its output, both streams, into `said`. Its wait status, or -1
   where it could not be run. */
static int ran(const char *loader, const char *libraries, const char *program, char *said,
               size_t room)
{
    int ends[2];
    int status = -1;
    size_t held = 0;
    ssize_t got;
    pid_t child;
    if (pipe(ends) != 0)
        return -1;
    child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        dup2(ends[1], 1);
        dup2(ends[1], 2);
        close(ends[0]);
        execl(loader, loader, "--inhibit-cache", "--library-path", libraries, program,
              (char *)NULL);
        _exit(127);
    }
    close(ends[1]);
    while (held + 1 < room && (got = read(ends[0], said + held, room - 1 - held)) > 0)
        held += (size_t)got;
    said[held] = '\0';
    close(ends[0]);
    if (waitpid(child, &status, 0) != child)
        return -1;
    return status;
}

/* Whether a run failed -- ended by a signal or with a status other than 0
   -- and said `expected`. */
static int broke(int status, const char *said, const char *expected)
{
    int failed = status != -1 && !(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return failed && strstr(said, expected) != NULL;
}

int main(int count, char **arguments)
{
    static const char *const libgcc[] = {"libgcc_s.so"};
    static const char *const unwinder[] = {"libgcc_s.so", "libunwind.so"};
    const char *unwinderless = "/build/without-unwinder";
    const char *libgccless = "/build/without-libgcc_s";
    char said[8192];
    int held = 1;
    if (count != 5)
        return 2;
    if (without(arguments[1], libgccless, libgcc, 1) != 0
        || without(arguments[1], unwinderless, unwinder, 2) != 0)
        return 2;
    struct {
        const char *libraries;
        const char *program;
        const char *expected;
    } breakers[] = {
        {libgccless, arguments[3], "libgcc_s.so.1 must be installed"},
        {libgccless, arguments[4], "libgcc_s.so.1 must be installed"},
        {unwinderless, arguments[3], "libgcc_s.so.1 must be installed"},
        {unwinderless, arguments[4], "libunwind.so.1"},
    };
    for (size_t each = 0; each < sizeof breakers / sizeof breakers[0]; ++each) {
        int status = ran(arguments[2], breakers[each].libraries, breakers[each].program, said,
                         sizeof said);
        int as_it_should = broke(status, said, breakers[each].expected);
        printf("atomos probe breaker: %s from %s %s\n", breakers[each].program,
               breakers[each].libraries, as_it_should ? "fails as it should" : "DOES NOT FAIL");
        held &= as_it_should;
    }
    return held ? 0 : 1;
}
