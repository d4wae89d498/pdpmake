/* Simple SEAL config and registry implementation (phase 2) */
#include "config.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

struct seal_entry {
    char *target; /* NULL means global */
    struct seal_config *cfg;
    struct seal_entry *next;
};

static struct seal_entry *registry = NULL;

struct seal_config *
seal_config_create(void)
{
    struct seal_config *c = malloc(sizeof(*c));
    if (!c) return NULL;
    c->head = NULL;
    return c;
}

void
seal_config_add(struct seal_config *cfg, const char *key, const char *val)
{
    if (!cfg || !key)
        return;
    struct seal_directive *d = malloc(sizeof(*d));
    if (!d) return;
    d->key = strdup(key);
    d->val = val ? strdup(val) : NULL;
    d->next = cfg->head;
    cfg->head = d;
}

void
seal_config_free(struct seal_config *cfg)
{
    if (!cfg) return;
    struct seal_directive *d = cfg->head;
    while (d) {
        struct seal_directive *n = d->next;
        free(d->key);
        free(d->val);
        free(d);
        d = n;
    }
    free(cfg);
}

void
seal_registry_add(const char *target, struct seal_config *cfg)
{
    struct seal_entry *e = malloc(sizeof(*e));
    if (!e) return;
    e->target = target ? strdup(target) : NULL;
    e->cfg = cfg;
    e->next = registry;
    registry = e;
}

struct seal_config *
seal_registry_get(const char *target)
{
    struct seal_entry *e;
    if (target) {
        for (e = registry; e; e = e->next) {
            if (e->target && strcmp(e->target, target) == 0)
                return e->cfg;
        }
    }
    /* fallback to global */
    for (e = registry; e; e = e->next) {
        if (e->target == NULL)
            return e->cfg;
    }
    return NULL;
}

void
seal_registry_dump(FILE *f)
{
    struct seal_entry *e = registry;
    if (!f) f = stdout;
    while (e) {
        fprintf(f, "SEAL entry for %s:\n", e->target ? e->target : "<global>");
        struct seal_directive *d = e->cfg ? e->cfg->head : NULL;
        while (d) {
            fprintf(f, "  %s: %s\n", d->key, d->val ? d->val : "");
            d = d->next;
        }
        e = e->next;
    }
}

void
seal_registry_free_all(void)
{
    struct seal_entry *e = registry;
    while (e) {
        struct seal_entry *n = e->next;
        free(e->target);
        seal_config_free(e->cfg);
        free(e);
        e = n;
    }
    registry = NULL;
}
