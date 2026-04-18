/* Build environment helpers for SEAL */
#include "env.h"
#include "config.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Helper to append an item to an env vector */
static void push_env(char ***arr, int *cap, int *len, const char *s)
{
    if (*len + 1 >= *cap) {
        *cap = (*cap == 0) ? 16 : (*cap * 2);
        *arr = xrealloc(*arr, (*cap) * sizeof(char *));
    }
    (*arr)[(*len)++] = xstrdup(s);
}

char **seal_make_envp_for_target(struct name *np)
{
    /* If no seal mode set or in observe mode, return NULL to use current env */
    extern char *seal_mode;
    if (!seal_mode || strcmp(seal_mode, "observe") == 0)
        return NULL;

    int cap = 0, len = 0;
    char **env = NULL;

    /* Minimal canonical env */
    push_env(&env, &cap, &len, "LANG=C.UTF-8");
    push_env(&env, &cap, &len, "LC_ALL=C.UTF-8");
    push_env(&env, &cap, &len, "TZ=UTC");

    /* Add common preserved variables if present */
    const char *preserve[] = {"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", NULL};
    for (int i = 0; preserve[i]; ++i) {
        const char *v = getenv(preserve[i]);
        if (v) {
            char *buf = xmalloc(strlen(preserve[i]) + 1 + strlen(v) + 1);
            sprintf(buf, "%s=%s", preserve[i], v);
            push_env(&env, &cap, &len, buf);
            free(buf);
        }
    }

    /* Incorporate any SEAL 'env' directives from per-target or global config */
    struct seal_config *cfg = np && np->n_seal ? np->n_seal : seal_registry_get(NULL);
    if (cfg) {
        for (struct seal_directive *d = cfg->head; d; d = d->next) {
            if (strcmp(d->key, "env") == 0 && d->val) {
                /* Split on whitespace tokens (simple) */
                char *copy = xstrdup(d->val);
                char *p = copy;
                char *tok;
                while ((tok = strtok(p, " \t"))) {
                    p = NULL;
                    /* Only accept KEY=VALUE tokens */
                    if (strchr(tok, '=')) push_env(&env, &cap, &len, tok);
                }
                free(copy);
            }
        }
    }

    /* Null-terminate */
    push_env(&env, &cap, &len, "");
    env[len-1] = NULL;
    return env;
}

void seal_free_envp(char **envp)
{
    if (!envp) return;
    for (char **p = envp; *p; ++p) free(*p);
    free(envp);
}
