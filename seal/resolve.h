/* Tool and library resolution for SEAL */
#ifndef SEAL_RESOLVE_H
#define SEAL_RESOLVE_H

#include "elf.h"

struct seal_tool_info {
    char *name;
    char *resolved; /* path found in PATH */
    char *realpath; /* realpath of resolved */
    char sha256[65];
    struct seal_elf_info elf;
    /* Resolved DT_NEEDED library paths (malloc'd strings) */
    char **lib_paths;
    int lib_count;
};

struct seal_tool_info *seal_resolve_tool(const char *name);
void seal_free_tool_info(struct seal_tool_info *ti);

/* Resolve library name to path; returns newly allocated string or NULL */
char *seal_resolve_library(const char *name);

#endif /* SEAL_RESOLVE_H */
