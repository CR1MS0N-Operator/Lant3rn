CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

tests/csv_export_test: tests/csv_export_test.c src/export.c include/export.h include/types.h
	$(CC) $(CFLAGS) -o $@ tests/csv_export_test.c src/export.c -ljson-c

clean:
	rm -f aclguard test tests/csv_export_test $(OBJS)

test: aclguard tests/csv_export_test
	./tests/csv_export_test
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh
