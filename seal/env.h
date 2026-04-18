/* Build environment helpers for SEAL */
#ifndef SEAL_ENV_H
#define SEAL_ENV_H

#include "make.h"

/* Build an envp array for executing commands for the given target.
 * Returns a NULL-terminated array allocated with xmalloc; caller must free
 * each string and the array using free().  Returns NULL to indicate use
 * of the current process environment. */
char **seal_make_envp_for_target(struct name *np);

/* Free envp array returned by seal_make_envp_for_target */
void seal_free_envp(char **envp);

#endif /* SEAL_ENV_H */
