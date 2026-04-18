/* Minimal ELF parser to extract DT_NEEDED, PT_INTERP and GNU build-id */
#ifndef SEAL_ELF_H
#define SEAL_ELF_H

#include <stddef.h>

struct seal_elf_info {
    char *build_id;    /* hex string */
    char **needed;     /* NULL-terminated array of strings */
    int needed_count;
    char *interp;      /* PT_INTERP string if any */
};

int seal_parse_elf(const char *path, struct seal_elf_info *out);
void seal_free_elf_info(struct seal_elf_info *info);

#endif /* SEAL_ELF_H */
