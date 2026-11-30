CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o
DEPS = $(OBJS:.o=.d)

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

clean:
	rm -f aclguard test tests/ldap_insights_regression $(OBJS) $(DEPS)

tests/ldap_insights_regression: tests/ldap_insights_regression.c src/ldap_insights.o src/ldap.o src/error_handler.o
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: aclguard tests/ldap_insights_regression
	./tests/ldap_insights_regression
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh

-include $(DEPS)
