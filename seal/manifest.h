/* SEAL manifest API */
#ifndef SEAL_MANIFEST_H
#define SEAL_MANIFEST_H

#include <stdbool.h>

void seal_init(void);
void seal_record_action_pre(const char *target);
void seal_record_action_post(const char *target);
void seal_write_manifest(void);
void seal_load_lockfile(const char *path);
bool seal_check_verify_lock(const char *target, const char *action_digest);
void seal_write_lockfile(const char *path);

/* Start manifest collection and set output path */
void seal_start(const char *path);
/* Query computed action digest for target (pre-exec); out must be 65 bytes */
int seal_get_action_digest(const char *target, char out[65]);

/* Backwards-compat: simple emitter */
void seal_emit_empty_manifest(const char *path);

#endif /* SEAL_MANIFEST_H */
