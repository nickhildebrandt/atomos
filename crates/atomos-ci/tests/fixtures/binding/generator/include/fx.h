/*
 * The generator's fixture library (atomos-ci's tests of `cargo xtask
 * build binding`): a structure, a macro bindgen leaves to clang, a
 * handle integer, a function safe to call, a function taking a pointer
 * and one taking a `va_list`.
 */
#include <stdarg.h>

typedef int fx_id;

struct fx_point {
	int x;
	int y;
};

#define FX_LIMIT 7
#define FX_POINT_SIZE ((int)sizeof(struct fx_point))

int fx_add(int left, int right);
void fx_free(struct fx_point *point);
fx_id fx_open(const char *name);
int fx_vprint(const char *format, va_list arguments);
