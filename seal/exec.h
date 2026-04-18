/* Execution helpers for SEAL */
#ifndef SEAL_EXEC_H
#define SEAL_EXEC_H

#include "make.h"

/* Run a shell command for the given target using a constructed envp when
 * required by SEAL mode. Returns a status value compatible with system(). */
int seal_run_shell(const char *cmd, struct name *np);

#endif /* SEAL_EXEC_H */
