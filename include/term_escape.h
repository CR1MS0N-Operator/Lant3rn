#ifndef TERM_ESCAPE_H
#define TERM_ESCAPE_H

#include <stdio.h>

/*
 * Write an untrusted string (directory attributes, external alert fields)
 * to a terminal stream. C0 controls, DEL, C1 controls (raw or UTF-8
 * encoded) and invalid UTF-8 bytes are written as visible \xHH escapes so
 * they cannot drive the terminal. Exported CSV/JSON must not use this.
 */
void term_fputs(FILE *fp, const char *s);

#endif
