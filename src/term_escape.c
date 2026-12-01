#include "term_escape.h"

static void put_hex(FILE *fp, unsigned char c) {
    fprintf(fp, "\\x%02x", c);
}

/* Length of the valid UTF-8 sequence starting at p, or 0 if invalid. */
static size_t utf8_seq_len(const unsigned char *p) {
    unsigned char c = p[0];
    if (c >= 0xC2 && c <= 0xDF) {
        return (p[1] & 0xC0) == 0x80 ? 2 : 0;
    }
    if (c >= 0xE0 && c <= 0xEF) {
        unsigned char lo = c == 0xE0 ? 0xA0 : 0x80;
        unsigned char hi = c == 0xED ? 0x9F : 0xBF;
        if (p[1] < lo || p[1] > hi) return 0;
        return (p[2] & 0xC0) == 0x80 ? 3 : 0;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        unsigned char lo = c == 0xF0 ? 0x90 : 0x80;
        unsigned char hi = c == 0xF4 ? 0x8F : 0xBF;
        if (p[1] < lo || p[1] > hi) return 0;
        if ((p[2] & 0xC0) != 0x80) return 0;
        return (p[3] & 0xC0) == 0x80 ? 4 : 0;
    }
    return 0;
}

void term_fputs(FILE *fp, const char *s) {
    if (!fp || !s) return;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7F) {
            put_hex(fp, c);
            p++;
        } else if (c < 0x80) {
            fputc(c, fp);
            p++;
        } else {
            size_t n = utf8_seq_len(p);
            /* U+0080..U+009F (C1 controls) encode as C2 80..C2 9F. */
            int is_c1 = n == 2 && c == 0xC2 && p[1] <= 0x9F;
            if (n == 0) {
                put_hex(fp, c);
                p++;
            } else if (is_c1) {
                put_hex(fp, p[0]);
                put_hex(fp, p[1]);
                p += 2;
            } else {
                fwrite(p, 1, n, fp);
                p += n;
            }
        }
    }
}
