// SPDX-License-Identifier: Apache-2.0

// The toolchain's proof in C++: built by the official Clang against the
// target root's libstdc++, run under the loader of that root.

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main()
{
    std::vector<std::string> words{"atomos", "probe"};
    try {
        throw std::runtime_error(words.at(0) + " " + words.at(1));
    } catch (const std::exception &caught) {
        std::cout << caught.what() << ": libstdc++ unwinds" << std::endl;
        return 0;
    }
    return 1;
}
