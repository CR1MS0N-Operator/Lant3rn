CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

clean:
	rm -f aclguard test tests/ldap_insights_regression $(OBJS)

tests/ldap_insights_regression: tests/ldap_insights_regression.c src/ldap_insights.o
	$(CC) $(CFLAGS) -o $@ $^ -ljson-c

test: aclguard tests/ldap_insights_regression
	./tests/ldap_insights_regression
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh
