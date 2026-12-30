/* Protocol formatters (protocol.c) on payloads that are NOT NUL terminated, as a captured TCP/UDP
 * payload is. Every formatter gets the same payload (a sniffer only ever runs one, but they share
 * the scanning code and this way no input byte is spent on picking one), copied into an exact-size
 * heap block so ASan sees any read past `size`. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../src/protocol.h"

typedef char *(*formatter)(const char *, int);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const formatter formatters[] = {format_redis, format_memcached, format_http, format_raw};
    char *copy;

    /* process_request_packet only formats a packet whose payload_size is non-zero. */
    if (size < 1) return -1;
    copy = malloc(size);
    if (!copy) return 0;
    memcpy(copy, data, size);
    for (size_t i = 0; i < sizeof(formatters) / sizeof(formatters[0]); i++) {
        char *out = formatters[i](copy, (int)size);
        /* The result is documented as a NUL terminated line; walk it. */
        if (out) {
            volatile size_t n = strlen(out);
            (void)n;
            free(out);
        }
    }
    free(copy);
    return 0;
}
