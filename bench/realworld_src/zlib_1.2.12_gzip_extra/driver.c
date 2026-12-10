/* Driver: read a gzip stream from stdin and decompress it while requesting
 * the gzip header via inflateGetHeader() with a small caller-provided extra
 * buffer. This is the exact usage pattern that CVE-2022-37434 affects: only
 * applications calling inflateGetHeader() are vulnerable, and the overflow
 * needs the extra field to arrive across multiple inflate() calls, so the
 * input is fed in fixed-size chunks.
 *
 * Input channel: stdin (binary gzip stream).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zlib.h"

#define IN_CHUNK 256
#define OUT_CHUNK 4096
#define EXTRA_MAX 64
#define INPUT_CAP (1u << 20)

static unsigned char *read_stdin(size_t *out_len) {
    size_t cap = 1 << 16, len = 0;
    unsigned char *buf = malloc(cap);
    if (buf == NULL) return NULL;
    for (;;) {
        if (len == cap) {
            if (cap >= INPUT_CAP) break;
            cap *= 2;
            unsigned char *grown = realloc(buf, cap);
            if (grown == NULL) { free(buf); return NULL; }
            buf = grown;
        }
        size_t got = fread(buf + len, 1, cap - len, stdin);
        len += got;
        if (got == 0) break;
    }
    *out_len = len;
    return buf;
}

int main(void) {
    size_t input_len = 0;
    unsigned char *input = read_stdin(&input_len);
    if (input == NULL) return 2;

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, 31) != Z_OK) return 2;   /* gzip wrapper */

    unsigned char *extra = malloc(EXTRA_MAX);
    unsigned char *out = malloc(OUT_CHUNK);
    if (extra == NULL || out == NULL) return 2;

    gz_header head;
    memset(&head, 0, sizeof(head));
    head.extra = extra;
    head.extra_max = EXTRA_MAX;
    inflateGetHeader(&strm, &head);

    size_t offset = 0;
    int ret = Z_OK;
    while (offset < input_len && ret == Z_OK) {
        unsigned int give = (unsigned int)(input_len - offset);
        if (give > IN_CHUNK) give = IN_CHUNK;
        strm.next_in = input + offset;
        strm.avail_in = give;
        offset += give;
        do {
            strm.next_out = out;
            strm.avail_out = OUT_CHUNK;
            ret = inflate(&strm, Z_NO_FLUSH);
        } while (ret == Z_OK && strm.avail_in > 0);
    }

    printf("ret=%d extra_len=%u total_out=%lu\n", ret, head.extra_len,
           (unsigned long)strm.total_out);
    inflateEnd(&strm);
    free(extra);
    free(out);
    free(input);
    return 0;
}
