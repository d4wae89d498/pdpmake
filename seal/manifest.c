/* Minimal SEAL manifest emitter (phase 1 stub) - emits CBOR */
#include "manifest.h"
#include <stdio.h>

void
seal_emit_empty_manifest(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return;
    /* Write a CBOR map with a single key "schema_version":"seal/v1".
     * Encoding:
     * 0xA1                  -- map of 1 pair
     * 0x6E 'schema_version' -- text string of length 14
     * 0x67 'seal/v1'        -- text string of length 7
     */
    const unsigned char cbor[] = {
        0xA1,
        0x6E,
        's','c','h','e','m','a','_','v','e','r','s','i','o','n',
        0x67,
        's','e','a','l','/','v','1'
    };
    fwrite(cbor, 1, sizeof(cbor), f);
    fclose(f);
}
