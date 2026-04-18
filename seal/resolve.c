/* Resolve tools and libraries for SEAL */
#include "make.h"
#include "resolve.h"
#include "hash.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <stdio.h>
#include <errno.h>

static int is_absolute_or_rooted(const char *p) {
    return p && p[0] == '/';
}

struct seal_tool_info *seal_resolve_tool(const char *name)
{
    if (!name) return NULL;
    struct seal_tool_info *ti = xmalloc(sizeof(*ti));
    memset(ti, 0, sizeof(*ti));
    ti->name = xstrdup(name);

    char candidate[PATH_MAX];
    if (strchr(name, '/')) {
        if (access(name, X_OK) != 0) {
            free(ti->name); free(ti); return NULL;
        }
        realpath(name, candidate);
        ti->resolved = strdup(name);
        ti->realpath = strdup(candidate);
        if (seal_sha256_file(ti->realpath, ti->sha256) != 0)
            ti->sha256[0] = '\0';
        seal_parse_elf(ti->realpath, &ti->elf);
        return ti;
    }

    const char *path = getenv("PATH");
    if (!path) path = "/usr/bin:/bin";
    char *p = xstrdup(path);
    char *token = strtok(p, ":");
    while (token) {
        if (!is_absolute_or_rooted(token)) { token = strtok(NULL, ":"); continue; }
        snprintf(candidate, sizeof(candidate), "%s/%s", token, name);
            if (access(candidate, X_OK) == 0) {
            char rp[PATH_MAX];
            if (realpath(candidate, rp) == NULL) strncpy(rp, candidate, PATH_MAX-1);
            ti->resolved = xstrdup(candidate);
            ti->realpath = xstrdup(rp);
            if (seal_sha256_file(ti->realpath, ti->sha256) != 0)
                ti->sha256[0] = '\0';
            seal_parse_elf(ti->realpath, &ti->elf);
            free(p);
            return ti;
        }
        token = strtok(NULL, ":");
    }
    free(p);
    /* Not found */
    free(ti->name); free(ti);
    return NULL;
}

void seal_free_tool_info(struct seal_tool_info *ti)
{
    if (!ti) return;
    free(ti->name);
    free(ti->resolved);
    free(ti->realpath);
    seal_free_elf_info(&ti->elf);
    free(ti);
}

char *seal_resolve_library(const char *name)
{
    if (!name) return NULL;
    const char *ld = getenv("LD_LIBRARY_PATH");
    const char *paths[] = { NULL, "/lib", "/usr/lib", "/lib64", "/usr/lib64" };
    if (ld) paths[0] = ld;
    char *pstr = NULL;
    if (paths[0]) pstr = xstrdup(paths[0]);
    if (pstr) {
        char *token = strtok(pstr, ":");
        while (token) {
            if (!token[0]) { token = strtok(NULL, ":"); continue; }
            char cand[PATH_MAX]; snprintf(cand, sizeof(cand), "%s/%s", token, name);
            if (access(cand, R_OK) == 0) { free(pstr); return xstrdup(cand); }
            token = strtok(NULL, ":");
        }
        free(pstr);
    }
    for (size_t i = 1; i < sizeof(paths)/sizeof(paths[0]); ++i) {
        if (!paths[i]) continue;
        char cand[PATH_MAX]; snprintf(cand, sizeof(cand), "%s/%s", paths[i], name);
        if (access(cand, R_OK) == 0) return xstrdup(cand);
    }
    return NULL;
}
