CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

clean:
	rm -f aclguard test tests/test_memberof tests/test_memberof.o $(OBJS)

tests/test_memberof: tests/test_memberof.o src/ldap.o src/error_handler.o
	$(CC) -o $@ $^ $(LDFLAGS)

test: aclguard tests/test_memberof
	./tests/test_memberof
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh
