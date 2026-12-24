# A project with an option and a cached value, for the record CMake keeps
# of what a build took (atomos-recipe's tests/effective.rs). No language,
# so that no compiler is asked.
cmake_minimum_required(VERSION 3.25)
project(effective NONE)
option(EFFECTIVE_SHARED "A switch the project declares" OFF)
set(EFFECTIVE_LEVEL "low" CACHE STRING "A value the project declares")
# An option whose dependency is unmet: CMake keeps a value given for it as
# an INTERNAL entry and builds with the forced one.
include(CMakeDependentOption)
cmake_dependent_option(EFFECTIVE_DEPENDENT "An option whose dependency is unmet" ON
  "EFFECTIVE_NEVER" OFF)
message(STATUS "EFFECTIVE_DEPENDENT as built: ${EFFECTIVE_DEPENDENT}")
