// SPDX-License-Identifier: Apache-2.0

// The toolchain's proof in C++: compiled and linked in one command by the
// official Clang against the target root's libc++, run under the loader of
// that root. An exception thrown through twenty frames, a thousand times; a
// thread left by pthread_exit with a live destructor; and a std::thread
// cancelled while it sleeps in sleep_for and joined (llvm/llvm-project#90041)
// -- each unwound by the root's unwinder, libgcc_s.so.1. The unwinder is
// one object under both its names: libunwind.so.1, which libc++ names, and
// libgcc_s.so.1, which glibc opens by name.

#include <dlfcn.h>
#include <pthread.h>

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

bool destroyed = false;
int unwound = 0;

struct Live {
    ~Live() { destroyed = true; }
};

// A frame the unwinder must clean up: its destructor counts it, and keeps
// the call below from being made a loop.
struct Frame {
    ~Frame() { ++unwound; }
};

[[gnu::noinline]] int deep(int depth)
{
    Frame frame;
    if (depth == 0)
        throw std::runtime_error("atomos probe");
    return deep(depth - 1) + 1;
}

[[gnu::noinline]] void leave() { pthread_exit(nullptr); }

void *body(void *)
{
    Live live;
    leave();
    return nullptr;
}

}

int main()
{
    int caught = 0;
    for (int round = 0; round < 1000; ++round) {
        try {
            deep(20);
        } catch (const std::exception &thrown) {
            caught += std::string(thrown.what()) == "atomos probe";
        }
    }
    pthread_t thread;
    if (pthread_create(&thread, nullptr, body, nullptr) != 0 || pthread_join(thread, nullptr) != 0)
        return 1;
    // llvm/llvm-project#90041: the forced unwind of a cancellation runs
    // through libc++'s sleep_for and its thread's proxy.
    std::thread sleeping([] {
        for (;;)
            std::this_thread::sleep_for(std::chrono::seconds(10));
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    bool cancelled = pthread_cancel(sleeping.native_handle()) == 0;
    sleeping.join();
    // The loader's one object for the unwinder's two names: the file
    // libgcc_s.so.1 reaches is the one already loaded as libunwind.so.1.
    void *named = dlopen("libunwind.so.1", RTLD_NOW | RTLD_NOLOAD);
    void *opened = dlopen("libgcc_s.so.1", RTLD_NOW);
    bool one = named != nullptr && named == opened;
    std::cout << "atomos probe: libc++ caught " << caught << " of 1000, frames unwound "
              << unwound << ", destructor ran " << destroyed << ", sleeping thread cancelled "
              << cancelled << ", one unwinder " << one << std::endl;
    return caught == 1000 && unwound == 21 * 1000 && destroyed && cancelled && one ? 0 : 1;
}
