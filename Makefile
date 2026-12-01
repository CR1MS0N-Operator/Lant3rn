CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o src/term_escape.o

.PHONY: all clean test

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

tests/csv_export_test: tests/csv_export_test.c src/export.c src/ldap.c src/error_handler.c include/export.h include/types.h
	$(CC) $(CFLAGS) -o $@ tests/csv_export_test.c src/export.c src/ldap.c src/error_handler.c $(LDFLAGS)

tests/term_escape_test: tests/term_escape_test.c src/term_escape.o
	$(CC) $(CFLAGS) -o $@ tests/term_escape_test.c src/term_escape.o

clean:
	rm -f aclguard test tests/csv_export_test tests/term_escape_test tests/test_memberof tests/test_memberof.o $(OBJS)

tests/test_memberof: tests/test_memberof.o src/ldap.o src/error_handler.o
	$(CC) -o $@ $^ $(LDFLAGS)

test: aclguard tests/csv_export_test tests/term_escape_test tests/test_memberof
	./tests/csv_export_test
	tests/term_escape_test
	./tests/test_memberof
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh
