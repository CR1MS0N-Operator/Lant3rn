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
    CHECK(ldap_transport_for_uri("ldaps://dc1.example,ldaps://dc2.example") == LDAP_TRANSPORT_LDAPS,
          "comma-separated same-transport failover list is accepted");
    CHECK(ldap_transport_for_uri("ldaps://dc1.example,ldap://dc2.example") == LDAP_TRANSPORT_INVALID,
          "comma-separated mixed TLS transports are rejected");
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

    CHECK(tls_version_meets_minimum("TLSv1.2") == 1,
          "OpenSSL TLS 1.2 version string is accepted");
    CHECK(tls_version_meets_minimum("TLS1.3") == 1,
          "GnuTLS TLS 1.3 version string is accepted");
    CHECK(tls_version_meets_minimum("TLSv1.1") == 0,
          "TLS 1.1 is rejected");
    CHECK(tls_version_meets_minimum("TLS1.0") == 0,
          "TLS 1.0 is rejected");
    CHECK(tls_version_meets_minimum("SSLv3") == 0,
          "SSLv3 is rejected");
    CHECK(tls_version_meets_minimum(NULL) == 0,
          "missing TLS version is rejected");

    size_t token_offset = 0;
    char *token = NULL;
    CHECK(next_uri_token(" ldaps://dc1.example, ldap://dc2.example ", &token_offset, &token) == 1 &&
          token && strcmp(token, "ldaps://dc1.example") == 0,
          "first failover URI token is decoded");
    free(token);
    token = NULL;
    CHECK(next_uri_token(" ldaps://dc1.example, ldap://dc2.example ", &token_offset, &token) == 1 &&
          token && strcmp(token, "ldap://dc2.example") == 0,
          "second failover URI token is decoded");
    free(token);

    LDAP *ld = NULL;
    Config config = {0};
    CHECK(ldap_initialize(&ld, "ldaps://127.0.0.1:636") == LDAP_SUCCESS,
          "test LDAP handle initializes");
    if (ld) {
        CHECK(configure_tls(ld, &config) == 0,
              "TLS verification and minimum version options are supported");
        int policy = 0;
        CHECK(ldap_get_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, &policy) == LDAP_OPT_SUCCESS &&
              policy == LDAP_OPT_X_TLS_DEMAND, "a trusted server certificate is required");
        CHECK(ldap_get_option(ld, LDAP_OPT_X_TLS_REQUIRE_SAN, &policy) == LDAP_OPT_SUCCESS &&
              policy == LDAP_OPT_X_TLS_DEMAND, "a matching subject alternative name is required");
        ldap_unbind_ext_s(ld, NULL, NULL);
    }

    if (failures) {
        fprintf(stderr, "%d LDAP transport check(s) failed\n", failures);
        return 1;
    }
    puts("LDAP transport checks passed");
    return 0;
}
