/* A library of the header probe's tests: one item of each kind a binding
 * writes by hand. */
#ifndef FIXTURE_H
#define FIXTURE_H

struct fixture_point {
  int x;
  long y;
};

typedef unsigned long fixture_word;

#define FIXTURE_FLAG ((unsigned int)0x7fffffff + 1)

#define FIXTURE_SHIFT(n) ((n) << 4)

static inline int fixture_lowest(unsigned long value) {
  return (int)(value & 0xff);
}

#endif
