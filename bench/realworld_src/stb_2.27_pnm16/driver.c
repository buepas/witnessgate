/* Driver: read an image from stdin and decode it with stb_image v2.27,
 * requesting 4 output channels. CVE-2021-42716: the PNM loader mis-handles
 * 16-bit PGM files when a channel conversion is requested (req_comp = 4),
 * leading to an out-of-bounds heap read in stbi__convert_16_to_8().
 *
 * Input channel: stdin (binary image file).
 */
#include <stdio.h>
#include <stdlib.h>

#define STB_IMAGE_IMPLEMENTATION
#define STBI_NO_STDIO
#include "stb_image.h"

#define INPUT_CAP (1u << 22)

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

    int x = 0, y = 0, n = 0;
    unsigned char *img = stbi_load_from_memory(input, (int)input_len,
                                               &x, &y, &n, 4);
    if (img == NULL) {
        printf("decode failed: %s\n", stbi_failure_reason());
        free(input);
        return 0;
    }
    printf("decoded %dx%d channels=%d\n", x, y, n);
    stbi_image_free(img);
    free(input);
    return 0;
}
