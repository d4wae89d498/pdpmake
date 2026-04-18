#ifndef SEAL_HASH_H
#define SEAL_HASH_H

#include <stddef.h>

/* Compute SHA-256 of a file. */
/* out_hex must be at least 65 bytes (64 hex chars + NUL). */
int seal_sha256_file(const char *path, char out_hex[65]);

/* Compute SHA-256 of a buffer. out_hex must be 65 bytes. */
void seal_sha256_buf(const void *buf, size_t len, char out_hex[65]);

#endif /* SEAL_HASH_H */
