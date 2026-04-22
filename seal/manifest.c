/* SEAL manifest implementation (minimal) */
#include "make.h"
#include "manifest.h"
#include "hash.h"
#include "resolve.h"
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <limits.h>

static char *manifest_path = NULL;

/* Simple in-memory manifest structures */
struct s_input { char *path; char sha256[65]; struct s_input *next; };
struct s_exec { char *name; char *resolved; char *realpath; char sha256[65]; char *build_id; struct s_input *libs; struct s_exec *next; };
struct s_target { char *name; char action_digest[65]; struct s_input *inputs; struct s_exec *execs; char *out_sha; long out_size; struct s_target *next; };

static struct s_target *targets_head = NULL;
/* Lockfile entries (simple target -> action_digest mapping) */
struct lock_entry { char *target; char digest[65]; struct lock_entry *next; };
static struct lock_entry *lock_head = NULL;

/* Simple dynamic buffer for CBOR */
struct cbuf { unsigned char *b; size_t len; size_t cap; };

static void cinit(struct cbuf *c) { c->b = NULL; c->len = 0; c->cap = 0; }
static void cfree(struct cbuf *c) { free(c->b); c->b = NULL; c->len = c->cap = 0; }
static void cappend(struct cbuf *c, const void *p, size_t n) {
    if (c->len + n > c->cap) {
        size_t nc = (c->cap == 0) ? 512 : c->cap * 2;
        while (nc < c->len + n) nc *= 2;
        c->b = realloc(c->b, nc);
        c->cap = nc;
    }
    memcpy(c->b + c->len, p, n);
    c->len += n;
}

/* CBOR helpers */
static void cbor_put_uint(struct cbuf *c, unsigned int major, uint64_t val) {
    unsigned char buf[9];
    if (val < 24) {
        buf[0] = (unsigned char)((major << 5) | (uint8_t)val);
        cappend(c, buf, 1);
    } else if (val <= 0xFF) {
        buf[0] = (unsigned char)((major << 5) | 24);
        buf[1] = (unsigned char)val;
        cappend(c, buf, 2);
    } else if (val <= 0xFFFF) {
        buf[0] = (unsigned char)((major << 5) | 25);
        buf[1] = (unsigned char)(val >> 8);
        buf[2] = (unsigned char)(val & 0xFF);
        cappend(c, buf, 3);
    } else if (val <= 0xFFFFFFFF) {
        buf[0] = (unsigned char)((major << 5) | 26);
        buf[1] = (unsigned char)(val >> 24);
        buf[2] = (unsigned char)(val >> 16);
        buf[3] = (unsigned char)(val >> 8);
        buf[4] = (unsigned char)(val & 0xFF);
        cappend(c, buf, 5);
    } else {
        buf[0] = (unsigned char)((major << 5) | 27);
        for (int i = 0; i < 8; ++i) buf[1 + i] = (unsigned char)((val >> (56 - i*8)) & 0xFF);
        cappend(c, buf, 9);
    }
}

static void cbor_put_text(struct cbuf *c, const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    cbor_put_uint(c, 3, n);
    cappend(c, s, n);
}

static void cbor_start_map(struct cbuf *c, uint64_t n) { cbor_put_uint(c, 5, n); }
static void cbor_start_array(struct cbuf *c, uint64_t n) { cbor_put_uint(c, 4, n); }

/* Add or find target record */
static struct s_target *get_target(const char *name) {
    for (struct s_target *t = targets_head; t; t = t->next) if (strcmp(t->name, name) == 0) return t;
    struct s_target *t = calloc(1, sizeof(*t));
    t->name = strdup(name);
    t->next = targets_head; targets_head = t; return t;
}

/* Compute inputs (prereqs) for a target: caller must free returned list via free */
static struct s_input *collect_inputs_for_target(const char *tname) {
    struct s_input *head = NULL;
    if (!tname) {
        fprintf(stderr, "[SEAL ERROR] collect_inputs_for_target called with NULL target\n");
        return NULL;
    }
    /* find name struct */
    extern struct name *namehead[];
    /* Look through hash table to find matching name */
    for (int i = 0; i < HTABSIZE; ++i) {
        for (struct name *np = namehead[i]; np; np = np->n_next) {
            if (strcmp(np->n_name, tname) == 0) {
                /* collect prereqs from first rule that has deps */
                for (struct rule *rp = np->n_rule; rp; rp = rp->r_next) {
                    for (struct depend *dp = rp->r_dep; dp; dp = dp->d_next) {
                        const char *pname = dp->d_name->n_name;
                        struct s_input *in = calloc(1, sizeof(*in));
                        in->path = strdup(pname);
                        if (seal_sha256_file(pname, in->sha256) != 0) in->sha256[0] = '\0';
                        in->next = head; head = in;
                    }
                    if (head) break;
                }
                return head;
            }
        }
    }
    return head;
}

/* Simple tokenizer for splitting directive values (whitespace separated) */
static char *seal_tokstr(char **p) {
    char *s = *p;
    if (!s) return NULL;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '\0') { *p = NULL; return NULL; }
    char *t = s;
    while (*t && !isspace((unsigned char)*t)) t++;
    if (*t) { *t = '\0'; *p = t + 1; } else { *p = NULL; }
    return s;
}

/* Collect tools from seal_config for target */
static struct s_exec *collect_execs_for_target(const char *tname) {
    struct seal_config *cfg = seal_registry_get(tname);
    if (!cfg) cfg = seal_registry_get(NULL); /* global fallback */
    struct s_exec *head = NULL;
    if (!cfg) return NULL;
    for (struct seal_directive *d = cfg->head; d; d = d->next) {
        if (strcmp(d->key, "tool") == 0 && d->val) {
            char *copy = strdup(d->val);
            char *p = copy;
            char *tok;
            while ((tok = seal_tokstr(&p))) {
                struct seal_tool_info *ti = seal_resolve_tool(tok);
                struct s_exec *se = calloc(1, sizeof(*se));
                se->name = xstrdup(tok);
                if (ti) {
                    se->resolved = ti->resolved ? xstrdup(ti->resolved) : NULL;
                    se->realpath = ti->realpath ? xstrdup(ti->realpath) : NULL;
                    strncpy(se->sha256, ti->sha256, sizeof(se->sha256));
                    se->build_id = ti->elf.build_id ? xstrdup(ti->elf.build_id) : NULL;
                    /* copy resolved library paths and compute their sha256 */
                    for (int li = 0; li < ti->lib_count; ++li) {
                        const char *libpath = ti->lib_paths[li];
                        struct s_input *lin = calloc(1, sizeof(*lin));
                        lin->path = xstrdup(libpath);
                        if (seal_sha256_file(libpath, lin->sha256) != 0)
                            lin->sha256[0] = '\0';
                        lin->next = se->libs; se->libs = lin;
                    }
                    seal_free_tool_info(ti);
                }
                se->next = head; head = se;
            }
            free(copy);
        }
    }
    return head;
}

/* Helper to compute CBOR of determinants for hashing */
static void build_determinants_cbor(struct cbuf *c, struct s_input *inputs, struct s_exec *execs) {
    /* map with keys: inputs, toolchain */
    cbor_start_map(c, 2);
    /* inputs */
    cbor_put_text(c, "inputs");
    /* inputs is array of {path, sha256} */
    int nin = 0; for (struct s_input *it = inputs; it; it = it->next) ++nin;
    cbor_start_array(c, nin);
    for (struct s_input *it = inputs; it; it = it->next) {
        cbor_start_map(c, 2);
        cbor_put_text(c, "path"); cbor_put_text(c, it->path);
        cbor_put_text(c, "sha256"); cbor_put_text(c, it->sha256[0] ? it->sha256 : "");
    }
    /* toolchain */
    cbor_put_text(c, "toolchain");
    cbor_start_map(c, 1);
    cbor_put_text(c, "executables");
    int ne = 0; for (struct s_exec *e = execs; e; e = e->next) ++ne;
    cbor_start_array(c, ne);
    for (struct s_exec *e = execs; e; e = e->next) {
        cbor_start_map(c, 6);
        cbor_put_text(c, "name"); cbor_put_text(c, e->name);
        cbor_put_text(c, "resolved"); cbor_put_text(c, e->resolved ? e->resolved : "");
        cbor_put_text(c, "real"); cbor_put_text(c, e->realpath ? e->realpath : "");
        cbor_put_text(c, "sha256"); cbor_put_text(c, e->sha256[0] ? e->sha256 : "");
        cbor_put_text(c, "build_id"); cbor_put_text(c, e->build_id ? e->build_id : "");
        /* libs */
        cbor_put_text(c, "libs");
        int nlib = 0; for (struct s_input *l = e->libs; l; l = l->next) ++nlib;
        cbor_start_array(c, nlib);
        for (struct s_input *l = e->libs; l; l = l->next) {
            cbor_start_map(c, 2);
            cbor_put_text(c, "path"); cbor_put_text(c, l->path);
            cbor_put_text(c, "sha256"); cbor_put_text(c, l->sha256[0] ? l->sha256 : "");
        }
    }
}

/* Compute action digest for a target and store in target struct */
static void compute_action_digest(struct s_target *t) {
    struct cbuf c; cinit(&c);
    build_determinants_cbor(&c, t->inputs, t->execs);
    seal_sha256_buf(c.b, c.len, t->action_digest);
    cfree(&c);
}

void seal_init(void) {
    /* placeholder: nothing for now */
}

void seal_start(const char *path) {
    if (manifest_path) free(manifest_path);
    if (path) manifest_path = strdup(path);
}

int seal_get_action_digest(const char *target, char out[65]) {
    if (!target || !out) return 0;
    for (struct s_target *t = targets_head; t; t = t->next) {
        if (strcmp(t->name, target) == 0) {
            if (t->action_digest[0] == '\0') return 0;
            memcpy(out, t->action_digest, 65);
            return 1;
        }
    }
    return 0;
}

void seal_record_action_pre(const char *target) {
    if (!target) {
        fprintf(stderr, "[SEAL ERROR] seal_record_action_pre called with NULL target\n");
        return;
    }
    struct s_target *t = get_target(target);
    if (!t->inputs) t->inputs = collect_inputs_for_target(target);
    if (!t->execs) t->execs = collect_execs_for_target(target);
    compute_action_digest(t);
}

void seal_record_action_post(const char *target) {
    struct s_target *t = get_target(target);
    char sha[65];
    if (t->name && seal_sha256_file(t->name, sha) == 0) {
        t->out_sha = strdup(sha);
    }
}

/* Write manifest to manifest_path in CBOR */
void seal_write_manifest(void) {
    if (!manifest_path) return;
    FILE *f = fopen(manifest_path, "wb");
    if (!f) return;
    struct cbuf c; cinit(&c);
    /* top-level map: schema_version, targets */
    cbor_start_map(&c, 2);
    cbor_put_text(&c, "schema_version"); cbor_put_text(&c, "seal/v1");
    cbor_put_text(&c, "targets");
    int nt = 0; for (struct s_target *t = targets_head; t; t = t->next) ++nt;
    cbor_start_map(&c, nt);
    for (struct s_target *t = targets_head; t; t = t->next) {
        cbor_put_text(&c, t->name);
        cbor_start_map(&c, 3);
        cbor_put_text(&c, "action_digest"); cbor_put_text(&c, t->action_digest);
        cbor_put_text(&c, "output");
        cbor_start_map(&c, 2);
        cbor_put_text(&c, "path"); cbor_put_text(&c, t->name);
        cbor_put_text(&c, "sha256"); cbor_put_text(&c, t->out_sha ? t->out_sha : "");
        cbor_put_text(&c, "determinants");
        struct cbuf tmp; cinit(&tmp);
        build_determinants_cbor(&tmp, t->inputs, t->execs);
        cappend(&c, tmp.b, tmp.len);
        cfree(&tmp);
    }
    fwrite(c.b, 1, c.len, f);
    cfree(&c);
    fclose(f);
}

void seal_load_lockfile(const char *path)
{
    if (!path) return;
    /* Free existing entries */
    while (lock_head) {
        struct lock_entry *n = lock_head->next;
        free(lock_head->target);
        free(lock_head);
        lock_head = n;
    }
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p && (*p == ' ' || *p == '\t')) p++;
        if (*p == '#' || *p == '\n' || *p == '\0') continue;
        char *tgt = strtok(p, " \t\n");
        char *dig = strtok(NULL, " \t\n");
        if (!tgt || !dig) continue;
        struct lock_entry *e = xmalloc(sizeof(*e));
        e->target = xstrdup(tgt);
        /* accept optional prefix like sha256:... */
        char *colon = strchr(dig, ':');
        const char *hex = colon ? colon + 1 : dig;
        memset(e->digest, 0, sizeof(e->digest));
        strncpy(e->digest, hex, sizeof(e->digest)-1);
        e->next = lock_head; lock_head = e;
    }
    fclose(f);
}

bool seal_check_verify_lock(const char *target, const char *action_digest)
{
    if (!target || !action_digest) return true;
    for (struct lock_entry *e = lock_head; e; e = e->next) {
        if (strcmp(e->target, target) == 0) {
            /* If entry present, compare hex suffix */
            const char *ad = action_digest;
            /* if action_digest contains prefix like sha256: strip it */
            const char *c = strchr(action_digest, ':');
            if (c) ad = c + 1;
            if (strcmp(e->digest, ad) == 0) return true;
            return false;
        }
    }
    /* If no entry for target treat as pass */
    return true;
}

void seal_emit_empty_manifest(const char *path) {
    if (manifest_path) free(manifest_path);
    manifest_path = strdup(path);
    seal_write_manifest();
}

void seal_write_lockfile(const char *path)
{
    if (!path) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    for (struct s_target *t = targets_head; t; t = t->next) {
        if (t->action_digest[0])
            fprintf(f, "%s %s\n", t->name, t->action_digest);
    }
    fclose(f);
}
