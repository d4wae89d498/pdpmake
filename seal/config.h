/* SEAL configuration parsing and registry (phase 2) */
#ifndef SEAL_CONFIG_H
#define SEAL_CONFIG_H

#include <stdio.h>

struct seal_directive {
    char *key;
    char *val;
    struct seal_directive *next;
};

struct seal_config {
    struct seal_directive *head;
};

struct seal_config *seal_config_create(void);
void seal_config_add(struct seal_config *cfg, const char *key, const char *val);
void seal_config_free(struct seal_config *cfg);

/* Registry of seal configs keyed by target name (NULL = global) */
void seal_registry_add(const char *target, struct seal_config *cfg);
struct seal_config *seal_registry_get(const char *target);
void seal_registry_dump(FILE *f);
void seal_registry_free_all(void);

#endif /* SEAL_CONFIG_H */
