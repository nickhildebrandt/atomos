/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-753. Technique: partition, scenario. Oracle: specification, observation.

   The C library's threads and a process's credentials and priority, as
   the line builds it (POSIX.1-2024, "Threads"; glibc's manual, "Threads",
   "Setting the User ID", "Traditional Scheduling"): threads created,
   joined and their results returned; a mutex held by 32 threads at once;
   a condition variable handing 10,000 items over; a barrier; thread-local
   storage and keys, their destructors run at each thread's end;
   pthread_once run once; a thread cancelled while it waits in read; a
   thread's name and its stack's size read back. Credentials are the
   process's: glibc changes them in every thread at once (its setxid
   broadcast) -- where the process may change them, a change is read back
   from every thread's status in the kernel; where it may not, the call is
   refused as the kernel refuses it -- EPERM for an id its user namespace
   maps, EINVAL for one it does not (setuid(2)) -- and no thread's id
   changes. nice(2) returns the new niceness, held to the system's highest,
   19, whatever niceness the program started with, and getpriority reads
   it back. The model read is the release's own nptl tests (tst-setuid3,
   tst-cancel4, tst-cond*) and posix/tst-nice, never run
   (D-20261225-0414-8); the two the line's evidence build saw fail in its
   sandbox, tst-setuid3 and tst-nice, assumed an id 0 the sandbox does not
   map and a niceness of 0 (measurement 0355): these cases assume neither. */

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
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

enum { THREADS = 32, ROUNDS = 10000 };

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static long counter;
static __thread long own;
static pthread_key_t key;
static int destroyed;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int onced;

static void destroy(void *value)
{
    pthread_mutex_lock(&lock);
    destroyed += value != NULL;
    pthread_mutex_unlock(&lock);
}

static void at_once(void)
{
    ++onced;
}

static void *counting(void *argument)
{
    long index = (long)argument;
    pthread_once(&once, at_once);
    pthread_setspecific(key, argument == NULL ? &own : argument);
    for (int round = 0; round < ROUNDS; ++round) {
        pthread_mutex_lock(&lock);
        ++counter;
        pthread_mutex_unlock(&lock);
        own += index;
    }
    return (void *)(own / ROUNDS);
}

static void created_and_joined(void)
{
    pthread_t threads[THREADS];
    held(pthread_key_create(&key, destroy) == 0, "pthread_key_create");
    int made = 0;
    for (long each = 0; each < THREADS; ++each)
        made += pthread_create(&threads[each], NULL, counting, (void *)(each + 1)) == 0;
    held(made == THREADS, "32 threads created");
    int returned = 1;
    for (long each = 0; each < made; ++each) {
        void *result = NULL;
        returned &= pthread_join(threads[each], &result) == 0 && (long)result == each + 1;
    }
    held(returned, "each thread's own thread-local value returned through pthread_join");
    held(counter == (long)THREADS * ROUNDS, "a mutex held by 32 threads lost no increment");
    held(destroyed == THREADS, "a key's destructor ran at each thread's end");
    held(onced == 1, "pthread_once ran its function once");
    held(own == 0, "the main thread's thread-local value untouched");
}

static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static int queue[16];
static int queued;
static long taken_sum;

static void *consuming(void *unused)
{
    (void)unused;
    for (int each = 0; each < ROUNDS; ++each) {
        pthread_mutex_lock(&lock);
        while (queued == 0)
            pthread_cond_wait(&ready, &lock);
        taken_sum += queue[--queued];
        pthread_cond_broadcast(&ready);
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

static void handed_over(void)
{
    pthread_t consumer;
    held(pthread_create(&consumer, NULL, consuming, NULL) == 0, "a consumer created");
    for (int each = 1; each <= ROUNDS; ++each) {
        pthread_mutex_lock(&lock);
        while (queued == 16)
            pthread_cond_wait(&ready, &lock);
        queue[queued++] = each;
        pthread_cond_signal(&ready);
        pthread_mutex_unlock(&lock);
    }
    pthread_join(consumer, NULL);
    held(taken_sum == (long)ROUNDS * (ROUNDS + 1) / 2,
         "a condition variable handed 10,000 items over, none lost");
}

static pthread_barrier_t barrier;
static int serial;

static void *meeting(void *unused)
{
    (void)unused;
    if (pthread_barrier_wait(&barrier) == PTHREAD_BARRIER_SERIAL_THREAD) {
        pthread_mutex_lock(&lock);
        ++serial;
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

static void met(void)
{
    pthread_t threads[4];
    pthread_barrier_init(&barrier, NULL, 5);
    for (int each = 0; each < 4; ++each)
        pthread_create(&threads[each], NULL, meeting, NULL);
    meeting(NULL);
    for (int each = 0; each < 4; ++each)
        pthread_join(threads[each], NULL);
    pthread_barrier_destroy(&barrier);
    held(serial == 1, "a barrier of five let five through, one of them its serial thread");
}

static int pipe_ends[2];

static void *reading(void *unused)
{
    (void)unused;
    char byte;
    for (;;)
        if (read(pipe_ends[0], &byte, 1) <= 0)
            return NULL;
}

static void cancelled(void)
{
    pthread_t reader;
    void *result = NULL;
    held(pipe(pipe_ends) == 0 && pthread_create(&reader, NULL, reading, NULL) == 0,
         "a reader created");
    held(pthread_cancel(reader) == 0 && pthread_join(reader, &result) == 0
             && result == PTHREAD_CANCELED,
         "a thread waiting in read cancelled");
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

/* Held until the thread's name and stack are read: a thread that has ended
   has no name to set. */
static pthread_barrier_t looked_at;

static void *idle(void *unused)
{
    (void)unused;
    pthread_barrier_wait(&looked_at);
    return NULL;
}

static void named_and_sized(void)
{
    pthread_attr_t attributes;
    pthread_t thread;
    size_t size = 0;
    char name[16] = "";
    pthread_barrier_init(&looked_at, NULL, 2);
    pthread_attr_init(&attributes);
    pthread_attr_setstacksize(&attributes, 1 << 20);
    held(pthread_create(&thread, &attributes, idle, NULL) == 0, "a thread with a stack of 1 MiB");
    pthread_attr_destroy(&attributes);
    held(pthread_setname_np(thread, "atomos-proof") == 0
             && pthread_getname_np(thread, name, sizeof name) == 0
             && strcmp(name, "atomos-proof") == 0,
         "a thread's name read back");
    pthread_attr_t read_back;
    held(pthread_getattr_np(thread, &read_back) == 0
             && pthread_attr_getstacksize(&read_back, &size) == 0 && size >= (1 << 20),
         "a thread's stack size read back");
    pthread_attr_destroy(&read_back);
    pthread_barrier_wait(&looked_at);
    pthread_join(thread, NULL);
    pthread_barrier_destroy(&looked_at);
}

/* Each thread's real, effective, saved and file user id, from its status. */
static int ids_of(pid_t task, unsigned long ids[4])
{
    char path[64];
    char line[256];
    snprintf(path, sizeof path, "/proc/self/task/%d/status", (int)task);
    FILE *status = fopen(path, "r");
    int found = 0;
    if (status == NULL)
        return 0;
    while (fgets(line, sizeof line, status) != NULL)
        if (strncmp(line, "Uid:", 4) == 0)
            found = sscanf(line + 4, "%lu %lu %lu %lu", &ids[0], &ids[1], &ids[2], &ids[3]) == 4;
    fclose(status);
    return found;
}

/* Whether the user namespace maps `id`. */
static int mapped(unsigned long id)
{
    char line[256];
    unsigned long inside, outside, count;
    int found = 0;
    FILE *map = fopen("/proc/self/uid_map", "r");
    if (map == NULL)
        return 0;
    while (fgets(line, sizeof line, map) != NULL)
        if (sscanf(line, "%lu %lu %lu", &inside, &outside, &count) == 3 && id >= inside
            && id - inside < count)
            found = 1;
    fclose(map);
    return found;
}

static pthread_barrier_t gathered;
static pthread_barrier_t released;
static pid_t tasks[4];

static void *waiting(void *argument)
{
    tasks[(long)argument] = gettid();
    pthread_barrier_wait(&gathered);
    pthread_barrier_wait(&released);
    return NULL;
}

/* Whether every thread's four user ids are `id`. */
static int every_thread(unsigned long id)
{
    unsigned long ids[4];
    for (int each = 0; each < 4; ++each)
        if (!ids_of(tasks[each], ids) || ids[0] != id || ids[1] != id || ids[2] != id
            || ids[3] != id)
            return 0;
    return ids_of(gettid(), ids) && ids[0] == id && ids[1] == id && ids[2] == id && ids[3] == id;
}

static void credentials(void)
{
    pthread_t threads[4];
    pthread_barrier_init(&gathered, NULL, 5);
    pthread_barrier_init(&released, NULL, 5);
    for (long each = 0; each < 4; ++each)
        pthread_create(&threads[each], NULL, waiting, (void *)each);
    pthread_barrier_wait(&gathered);

    unsigned long own_id = (unsigned long)getuid();
    held(every_thread(own_id), "every thread's user ids the process's before any change");
    /* Another id the user namespace maps, where the process is root in it. */
    unsigned long other = own_id == 0 ? 1 : 0;
    int privileged = geteuid() == 0;
    if (privileged) {
        other = own_id + 1;
        for (unsigned long id = 1; id < 70000; ++id)
            if (id != own_id && mapped(id)) {
                other = id;
                break;
            }
    }
    if (privileged && mapped(other)) {
        /* Privileged: every thread changes with the call. */
        held(setresuid((uid_t)other, (uid_t)other, (uid_t)other) == 0 && every_thread(other),
             "setresuid as root changed every thread's user ids");
        printf("atomos proof glibc: credentials changed as root, to %lu\n", other);
    } else {
        /* Refused as the kernel refuses it -- an id not mapped, or no
           privilege -- and nothing changed. */
        int expected = mapped(other) ? EPERM : EINVAL;
        errno = 0;
        int result = setuid((uid_t)other);
        int said = errno;
        held(result == -1 && said == expected,
             "setuid to another id refused, with EPERM where it is mapped and EINVAL where not");
        held(every_thread(own_id), "a refused setuid changed no thread's user ids");
        printf("atomos proof glibc: credentials as user %lu, setuid(%lu) refused: %s\n", own_id,
               other, strerror(said));
    }
    pthread_barrier_wait(&released);
    for (int each = 0; each < 4; ++each)
        pthread_join(threads[each], NULL);
}

static void niceness(void)
{
    errno = 0;
    int before = getpriority(PRIO_PROCESS, 0);
    held(errno == 0, "getpriority");
    int expected = before + 1 > 19 ? 19 : before + 1;
    errno = 0;
    int result = nice(1);
    held(result == expected && errno == 0, "nice(1) returned the new niceness, at most 19");
    errno = 0;
    held(getpriority(PRIO_PROCESS, 0) == expected && errno == 0,
         "getpriority read the new niceness back");
    errno = 0;
    held(nice(0) == expected && errno == 0, "nice(0) returned the niceness unchanged");
    printf("atomos proof glibc: niceness %d, then %d\n", before, result);
}

int main(void)
{
    created_and_joined();
    handed_over();
    met();
    cancelled();
    named_and_sized();
    credentials();
    niceness();
    printf("atomos proof glibc: threads, credentials and priority, %d cases, %d failed\n", cases,
           failed);
    return failed == 0 ? 0 : 1;
}
