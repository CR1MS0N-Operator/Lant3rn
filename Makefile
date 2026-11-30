CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

$(OBJS) tests/group_match_test: $(wildcard include/*.h)

tests/group_match_test: tests/group_match_test.c src/ldap.c src/error_handler.o
	$(CC) $(CFLAGS) -o $@ tests/group_match_test.c src/error_handler.o $(LDFLAGS)

clean:
	rm -f aclguard test tests/group_match_test $(OBJS)

test: aclguard tests/group_match_test
	tests/group_match_test
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh
