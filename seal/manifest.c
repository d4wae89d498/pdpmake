/* Minimal SEAL manifest emitter (phase 1 stub) */
#include "seal/manifest.h"
#include <stdio.h>

void
seal_emit_empty_manifest(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return;
    fputs("{}\n", f);
    fclose(f);
}
