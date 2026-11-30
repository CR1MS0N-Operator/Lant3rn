// tests/term_escape_test.c
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "term_escape.h"

static int check(const char *name, const char *input, const char *expected) {
    char *buf = NULL;
    size_t len = 0;
    FILE *fp = open_memstream(&buf, &len);
    if (!fp) {
        perror("open_memstream");
        exit(2);
    }
    term_fputs(fp, input);
    fclose(fp);
    int failed = strcmp(buf, expected) != 0;
    if (failed) {
        fprintf(stderr, "[FAIL] %s: got \"%s\", want \"%s\"\n", name, buf, expected);
    }
    free(buf);
    return failed;
}

int main(void) {
    int failures = 0;
    failures += check("plain ascii", "Alice Admin (alice@corp.local)", "Alice Admin (alice@corp.local)");
    failures += check("dn separators", "CN=Doe\\, John,OU=Users", "CN=Doe\\, John,OU=Users");
    failures += check("erase line and cursor up", "evil\x1b[2K\x1b[1A", "evil\\x1b[2K\\x1b[1A");
    failures += check("carriage return", "a\rb", "a\\x0db");
    failures += check("newline and tab", "a\nb\tc", "a\\x0ab\\x09c");
    failures += check("osc title", "\x1b]0;pwned\x07", "\\x1b]0;pwned\\x07");
    failures += check("del", "a\x7f" "b", "a\\x7fb");
    failures += check("raw c1 csi", "a\x9b" "2J", "a\\x9b2J");
    failures += check("utf8 c1 csi", "a\xc2\x9b" "2J", "a\\xc2\\x9b2J");
    failures += check("utf8 nbsp kept", "a\xc2\xa0" "b", "a\xc2\xa0" "b");
    failures += check("utf8 accented kept", "Jos\xc3\xa9", "Jos\xc3\xa9");
    failures += check("utf8 cjk kept", "\xe6\x97\xa5\xe6\x9c\xac", "\xe6\x97\xa5\xe6\x9c\xac");
    failures += check("utf8 emoji kept", "\xf0\x9f\x94\xb4", "\xf0\x9f\x94\xb4");
    failures += check("overlong esc", "\xc0\x9b", "\\xc0\\x9b");
    failures += check("truncated sequence", "a\xe6\x97", "a\\xe6\\x97");
    failures += check("surrogate", "\xed\xa0\x80", "\\xed\\xa0\\x80");
    failures += check("empty", "", "");
    term_fputs(stdout, NULL);

    if (failures) {
        fprintf(stderr, "[FAIL] %d term_escape case(s) failed\n", failures);
        return 1;
    }
    printf("[OK] term_escape tests passed\n");
    return 0;
}
