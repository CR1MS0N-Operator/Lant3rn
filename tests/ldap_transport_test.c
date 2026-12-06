// tests/ldap_transport_test.c - offline checks for LDAP transport selection.
// Includes ldap.c directly so the static transport helpers can be exercised.
#include "../src/ldap.c"

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } \
} while (0)

int main(void) {
    int failures = 0;

    CHECK(ldap_transport_for_uri("ldaps://dc.example:636") == LDAP_TRANSPORT_LDAPS,
          "LDAPS selects implicit TLS");
    CHECK(ldap_transport_for_uri("LDAPS://dc.example:636") == LDAP_TRANSPORT_LDAPS,
          "URI schemes are case-insensitive");
    CHECK(ldap_transport_for_uri("ldap://dc.example:389") == LDAP_TRANSPORT_STARTTLS,
          "plain LDAP selects mandatory StartTLS");
    CHECK(ldap_transport_for_uri("ldapi://%2Frun%2Fslapd") == LDAP_TRANSPORT_LOCAL,
          "ldapi selects local IPC");
    CHECK(ldap_transport_for_uri("ldaps://dc1.example ldaps://dc2.example") == LDAP_TRANSPORT_LDAPS,
          "same-transport failover list is accepted");
    CHECK(ldap_transport_for_uri(" ldap://dc1.example\tldap://dc2.example ") == LDAP_TRANSPORT_STARTTLS,
          "whitespace around a same-transport failover list is accepted");
    CHECK(ldap_transport_for_uri("ldaps://dc1.example ldap://dc2.example") == LDAP_TRANSPORT_INVALID,
          "mixed TLS transports are rejected");
    CHECK(ldap_transport_for_uri("ldapi://%2Frun%2Fslapd ldaps://dc.example") == LDAP_TRANSPORT_INVALID,
          "mixed local and network transports are rejected");
    CHECK(ldap_transport_for_uri("dc.example:389") == LDAP_TRANSPORT_INVALID,
          "URI without a scheme is rejected");
    CHECK(ldap_transport_for_uri("http://dc.example") == LDAP_TRANSPORT_INVALID,
          "non-LDAP URI is rejected");
    CHECK(ldap_transport_for_uri("") == LDAP_TRANSPORT_INVALID,
          "empty URI is rejected");
    CHECK(ldap_transport_for_uri(NULL) == LDAP_TRANSPORT_INVALID,
          "NULL URI is rejected");

    LDAP *ld = NULL;
    Config config = {0};
    CHECK(ldap_initialize(&ld, "ldaps://127.0.0.1:636") == LDAP_SUCCESS,
          "test LDAP handle initializes");
    if (ld) {
        CHECK(configure_tls(ld, &config) == 0,
              "TLS verification and minimum version options are supported");
        ldap_unbind_ext_s(ld, NULL, NULL);
    }

    if (failures) {
        fprintf(stderr, "%d LDAP transport check(s) failed\n", failures);
        return 1;
    }
    puts("LDAP transport checks passed");
    return 0;
}
