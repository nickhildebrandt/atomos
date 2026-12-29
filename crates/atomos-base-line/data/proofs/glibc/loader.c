/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-754. Technique: partition. Oracle: specification, observation.

   The dynamic loader of the line's C library, in the system as the line
   lays it (ld.so(8), glibc's manual, "Tunables"): the program's
   interpreter is the psABI's /lib64/ld-linux-x86-64.so.2; the libraries it
   needs and those it opens by their names are found in the line's one
   library directory, /usr/lib, where the loader looks of itself;
   dlopen and dlsym of a library and its symbol; a library the system
   lacks refused with its name said; and the tunables read from
   GLIBC_TUNABLES as the loader reads them for every program, read back by
   the loader's own --list-tunables -- each one set, several at once,
   an unknown one passed over, a value beyond a tunable's range ignored.
   The model read is the release's own elf tests (tst-tunables,
   tst-dlopen*), never run (D-20261225-0414-8). */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/wait.h>
#include <unistd.h>

static int cases;
static int failed;

static void held(int holds, const char *what)
{
    ++cases;
    if (!holds) {
        ++failed;
        printf("atomos proof glibc: %s\n", what);
    }
}

static const char LOADER[] = "/lib64/ld-linux-x86-64.so.2";

/* The program's own interpreter, from its program headers. */
static const char *interpreter(void)
{
    const ElfW(Phdr) *headers = (const ElfW(Phdr) *)getauxval(AT_PHDR);
    size_t count = (size_t)getauxval(AT_PHNUM);
    ElfW(Addr) bias = 0;
    for (size_t each = 0; each < count; ++each)
        if (headers[each].p_type == PT_PHDR)
            bias = (ElfW(Addr))headers - headers[each].p_vaddr;
    for (size_t each = 0; each < count; ++each)
        if (headers[each].p_type == PT_INTERP)
            return (const char *)(bias + headers[each].p_vaddr);
    return "";
}

static char libc_path[256];
static char loader_path[256];

static int each_object(struct dl_phdr_info *object, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    const char *name = object->dlpi_name;
    const char *base = strrchr(name, '/');
    base = base == NULL ? name : base + 1;
    if (strcmp(base, "libc.so.6") == 0)
        snprintf(libc_path, sizeof libc_path, "%s", name);
    if (strcmp(base, "ld-linux-x86-64.so.2") == 0)
        snprintf(loader_path, sizeof loader_path, "%s", name);
    return 0;
}

/* Where the loader found the object `handle` names. */
static const char *found_at(void *handle)
{
    struct link_map *map = NULL;
    if (handle == NULL || dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0 || map == NULL)
        return "";
    return map->l_name;
}

static void searched(void)
{
    held(strcmp(interpreter(), LOADER) == 0, "the program's interpreter is the psABI's");
    dl_iterate_phdr(each_object, NULL);
    held(strcmp(libc_path, "/usr/lib/libc.so.6") == 0,
         "libc.so.6 found in /usr/lib, where the loader looks of itself");
    held(strcmp(loader_path, LOADER) == 0, "the loader known by its interpreter's name");

    void *math = dlopen("libm.so.6", RTLD_NOW | RTLD_LOCAL);
    held(strcmp(found_at(math), "/usr/lib/libm.so.6") == 0, "dlopen of libm.so.6, in /usr/lib");
    double (*cosine)(double) = math == NULL ? NULL : (double (*)(double))dlsym(math, "cos");
    held(cosine != NULL && cosine(0.0) == 1.0, "dlsym of cos, and cos(0) = 1");
    if (math != NULL)
        dlclose(math);
    void *unwinder = dlopen("libgcc_s.so.1", RTLD_NOW | RTLD_LOCAL);
    held(unwinder != NULL && dlsym(unwinder, "_Unwind_Backtrace") != NULL,
         "dlopen of libgcc_s.so.1, the runtime's unwinder, and its _Unwind_Backtrace");
    if (unwinder != NULL)
        dlclose(unwinder);
    void *none = dlopen("libatomos-none.so.0", RTLD_NOW);
    const char *said = none == NULL ? dlerror() : NULL;
    held(none == NULL && said != NULL && strstr(said, "libatomos-none.so.0") != NULL,
         "a library the system lacks refused, its name said");
}

/* What the loader's --list-tunables says of `tunable` under `setting`, as
   GLIBC_TUNABLES: its value, or -1 where it says nothing of it. */
static long long listed(const char *setting, const char *tunable)
{
    int ends[2];
    if (pipe(ends) != 0)
        return -1;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, ends[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, ends[0]);
    char variable[512];
    snprintf(variable, sizeof variable, "GLIBC_TUNABLES=%s", setting);
    char *const arguments[] = {(char *)LOADER, (char *)"--list-tunables", NULL};
    char *const environment[] = {variable, NULL};
    pid_t child = 0;
    int spawned = posix_spawn(&child, LOADER, &actions, NULL, arguments, environment);
    posix_spawn_file_actions_destroy(&actions);
    close(ends[1]);
    static char text[65536];
    size_t length = 0;
    ssize_t got;
    while (length + 1 < sizeof text
           && (got = read(ends[0], text + length, sizeof text - 1 - length)) > 0)
        length += (size_t)got;
    text[length] = 0;
    close(ends[0]);
    int status = 0;
    if (spawned != 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)
        || WEXITSTATUS(status) != 0)
        return -1;
    /* Each line: "<tunable>: <value> (min: <min>, max: <max>)". */
    size_t name_length = strlen(tunable);
    for (char *line = text; line != NULL && *line != 0;) {
        char *next = strchr(line, '\n');
        if (strncmp(line, tunable, name_length) == 0 && line[name_length] == ':')
            return strtoll(line + name_length + 1, NULL, 0);
        line = next == NULL ? NULL : next + 1;
    }
    return -1;
}

static void tunables(void)
{
    long long threshold_default = listed("", "glibc.malloc.mmap_threshold");
    long long pad_default = listed("", "glibc.malloc.top_pad");
    held(threshold_default >= 0 && pad_default >= 0,
         "the loader's --list-tunables names glibc.malloc.mmap_threshold and top_pad");
    held(listed("glibc.malloc.mmap_threshold=4096", "glibc.malloc.mmap_threshold") == 4096,
         "a tunable set");
    const char *both = "glibc.malloc.mmap_threshold=8192:glibc.malloc.top_pad=16384";
    held(listed(both, "glibc.malloc.mmap_threshold") == 8192
             && listed(both, "glibc.malloc.top_pad") == 16384,
         "two tunables set at once");
    const char *unknown = "atomos.none.such=1:glibc.malloc.top_pad=4096";
    held(listed(unknown, "glibc.malloc.top_pad") == 4096, "an unknown tunable passed over");
    /* glibc.malloc.check's greatest value is 3. */
    held(listed("glibc.malloc.check=2", "glibc.malloc.check") == 2
             && listed("glibc.malloc.check=4", "glibc.malloc.check") == 0,
         "a value within a tunable's range set, one beyond it ignored");
}

int main(void)
{
    searched();
    tunables();
    printf("atomos proof glibc: the loader, %d cases, %d failed\n", cases, failed);
    return failed == 0 ? 0 : 1;
}
