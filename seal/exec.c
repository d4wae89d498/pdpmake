/* Execution helpers for SEAL: fork+execve a shell with a custom envp */
#include "exec.h"
#include "env.h"
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>

int seal_run_shell(const char *cmd, struct name *np)
{
    char **envp = seal_make_envp_for_target(np);

    /* If envp == NULL, use system() to preserve current environment */
    if (!envp) {
        return system(cmd);
    }

    pid_t pid = fork();
    if (pid < 0) {
        seal_free_envp(envp);
        return -1;
    }
    if (pid == 0) {
        /* Child: exec /bin/sh -c cmd with envp */
        char *argv[4];
        argv[0] = "sh";
        argv[1] = "-c";
        argv[2] = (char *)cmd;
        argv[3] = NULL;
        /* Ensure a sane umask in strict modes */
        extern char *seal_mode;
        if (seal_mode && (strcmp(seal_mode, "strict") == 0 || strcmp(seal_mode, "strict-env") == 0))
            umask(022);
        execve("/bin/sh", argv, envp);
        /* If execve fails */
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        status = -1;
    }
    seal_free_envp(envp);
    return status;
}
