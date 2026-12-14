#ifndef FAST_STAT_H
#define FAST_STAT_H

#include <stdbool.h>
#include "tracee/tracee.h"
#include "arch.h"

/* Linder: see fast_stat.c.  */
extern bool fast_stat_enabled;
extern void enable_fast_stat(void);
extern bool is_fast_stat_candidate(const Tracee *tracee, word_t sysnum);
extern bool fast_stat_at_enter(Tracee *tracee);
extern bool fast_getdents_enabled;
extern void enable_fast_getdents(void);
extern void forbid_fast_getdents(void);

#endif /* FAST_STAT_H */
