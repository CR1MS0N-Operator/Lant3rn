CC = gcc
CFLAGS = -Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include
LDFLAGS = -lldap -llber -ljson-c

OBJS = src/main.o src/config.o src/ldap.o src/ldap_insights.o src/export.o src/error_handler.o src/mock.o src/term_escape.o
DEPS = $(OBJS:.o=.d) tests/test_memberof.d
HEADERS = $(wildcard include/*.h)

.PHONY: all clean test

all: aclguard

aclguard: $(OBJS)
	$(CC) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

# Headers are explicit prerequisites too: objects created before generated
# dependency files existed have no .d file from which make can learn them.
$(OBJS) tests/test_memberof.o tests/group_match_test: $(HEADERS)

tests/csv_export_test: tests/csv_export_test.c src/export.o src/ldap.o src/error_handler.o $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/csv_export_test.c src/export.o src/ldap.o src/error_handler.o $(LDFLAGS)

tests/term_escape_test: tests/term_escape_test.c src/term_escape.o
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/term_escape_test.c src/term_escape.o

tests/group_match_test: tests/group_match_test.c src/ldap.c src/error_handler.o
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/group_match_test.c src/error_handler.o $(LDFLAGS)

tests/ldap_transport_test: tests/ldap_transport_test.c src/ldap.c src/error_handler.o
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ tests/ldap_transport_test.c src/error_handler.o $(LDFLAGS)

tests/ldap_wire_test: tests/ldap_wire_test.c | aclguard
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

clean:
	rm -f aclguard test tests/csv_export_test tests/group_match_test tests/ldap_transport_test tests/ldap_wire_test tests/term_escape_test tests/test_memberof tests/test_memberof.o tests/ldap_insights_regression $(OBJS) $(DEPS)

tests/test_memberof: tests/test_memberof.o src/ldap.o src/error_handler.o
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $^ $(LDFLAGS)

tests/ldap_insights_regression: tests/ldap_insights_regression.c src/ldap_insights.o src/ldap.o src/error_handler.o src/term_escape.o
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: aclguard tests/csv_export_test tests/term_escape_test tests/test_memberof tests/ldap_insights_regression tests/group_match_test tests/ldap_transport_test tests/ldap_wire_test
	./tests/csv_export_test
	./tests/ldap_insights_regression
	tests/term_escape_test
	./tests/test_memberof
	tests/group_match_test
	tests/ldap_transport_test
	tests/ldap_wire_test
	tests/smoke_test.sh
	tests/ldap_smoke_test.sh

-include $(DEPS)
