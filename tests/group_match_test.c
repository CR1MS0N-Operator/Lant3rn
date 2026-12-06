// tests/group_match_test.c - offline checks for memberOf group classification.
// Includes ldap.c directly so the static SID/DN helpers can be exercised.
#include "../src/ldap.c"

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } \
} while (0)

static void analyze_dns(ADUser *u, const char **dns, int n, const int *rids) {
    memset(u, 0, sizeof(*u));
    u->memberOf = calloc((size_t)n, sizeof(char *));
    for (int i = 0; i < n; i++) u->memberOf[i] = strdup(dns[i]);
    u->memberOfCount = n;
    if (rids) {
        u->group_rids = calloc((size_t)n, sizeof(int));
        memcpy(u->group_rids, rids, (size_t)n * sizeof(int));
    }
    analyze_user_permissions(u);
}

static ADUser analyze_one(const char *dn, int rid) {
    ADUser u;
    const char *dns[1] = {dn};
    int rids[1] = {rid};
    analyze_dns(&u, dns, 1, rid ? rids : NULL);
    return u;
}

static char *parser_cn_from_dn(const char *dn) {
    LDAPDN parsed = NULL;
    char *cn = NULL;

    if (ldap_str2dn(dn, &parsed, LDAP_DN_FORMAT_LDAPV3) != LDAP_SUCCESS) {
        return NULL;
    }
    if (parsed && parsed[0]) {
        for (int i = 0; parsed[0][i]; i++) {
            LDAPAVA *ava = parsed[0][i];
            if (ava->la_attr.bv_len == 2 &&
                strncasecmp(ava->la_attr.bv_val, "CN", 2) == 0 &&
                !(ava->la_flags & LDAP_AVA_BINARY)) {
                cn = strndup(ava->la_value.bv_val, ava->la_value.bv_len);
                break;
            }
        }
    }
    ldap_dnfree(parsed);
    return cn;
}

static void check_cn_matches_parser(const char *dn, int *failures) {
    char *expected = parser_cn_from_dn(dn);
    char *actual = group_cn_from_dn(dn);
    int same = (!expected && !actual) ||
               (expected && actual && strcmp(expected, actual) == 0);

    if (!same) {
        fprintf(stderr, "FAIL: CN extraction mismatch for %s: got %s, want %s\n",
                dn, actual ? actual : "(null)", expected ? expected : "(null)");
        (*failures)++;
    }
    free(expected);
    free(actual);
}

static struct berval *make_sid(unsigned char *buf, const uint32_t *subs, int n) {
    static struct berval bv;
    buf[0] = 1;
    buf[1] = (unsigned char)n;
    memset(buf + 2, 0, 5);
    buf[7] = 5;
    for (int i = 0; i < n; i++) {
        buf[8 + 4 * i] = (unsigned char)(subs[i] & 0xff);
        buf[9 + 4 * i] = (unsigned char)((subs[i] >> 8) & 0xff);
        buf[10 + 4 * i] = (unsigned char)((subs[i] >> 16) & 0xff);
        buf[11 + 4 * i] = (unsigned char)((subs[i] >> 24) & 0xff);
    }
    bv.bv_val = (char *)buf;
    bv.bv_len = (ber_len_t)(8 + 4 * n);
    return &bv;
}

int main(void) {
    int failures = 0;
    ADUser u;
    const char *dn_cases[] = {
        "CN=DnsAdmins",
        "CN=DnsAdmins,CN=Users,DC=corp,DC=local",
        "cn=DnsAdmins,cn=users,dc=corp,dc=local",
        "CN=Dns Admins,OU=Group-1,DC=corp,DC=local",
        "CN=DnsAdmins,OU=,DC=corp",
        "CN= DnsAdmins,OU=x,DC=corp",
        "CN=DnsAdmins ,OU=x,DC=corp",
        "CN=#414243,OU=x,DC=corp",
        "CN=Admins\\, Domain,OU=Groups,DC=corp,DC=local",
        "CN=DnsAdmins,OU=x+DC=y,DC=corp",
        "CN=DnsAdmins,1.2.3=x,DC=corp",
        "CN=DnsAdmins,CN =Users,DC=corp",
        "CN=DnsAdmins,CN=Users ,DC=corp",
        "CN=DésAdmins,OU=x,DC=corp",
        "CN=DnsAdmins,broken",
        "CN=DnsAdmins,",
        "CN=DnsAdmins,CN=Users,DC=corp,DC=local,",
        "CN=DnsAdmins,,DC=corp",
        "CN=DnsAdmins,OU=x;y,DC=corp",
        "CN=DnsAdmins,OU=x+y,DC=corp",
    };
    for (size_t i = 0; i < sizeof(dn_cases) / sizeof(dn_cases[0]); i++) {
        check_cn_matches_parser(dn_cases[i], &failures);
    }

    u = analyze_one("CN=Staff,OU=Service Accounts,DC=corp,DC=local", 0);
    CHECK(!u.perms.hasServiceAcct && u.risk == 0, "OU=Service Accounts must not set service flag");
    ADUser_free(&u);

    u = analyze_one("CN=Staff,OU=Users,DC=trusted,DC=local", 0);
    CHECK(!u.perms.canDelegateAuth && u.risk == 0, "DC=trusted must not set delegation flag");
    ADUser_free(&u);

    u = analyze_one("CN=Trusted Readers,OU=Groups,DC=corp,DC=local", 0);
    CHECK(!u.perms.canDelegateAuth && u.risk == 0, "CN=Trusted Readers must not set delegation flag");
    ADUser_free(&u);

    u = analyze_one("CN=domain admins,CN=Users,DC=corp,DC=local", 0);
    CHECK(u.perms.isAdmin && u.risk == 40, "lower-case domain admins must set isAdmin");
    ADUser_free(&u);

    u = analyze_one("CN=NotAdministrators,OU=Groups,DC=corp,DC=local", 0);
    CHECK(!u.perms.isAdmin && u.risk == 0, "CN=NotAdministrators must not set isAdmin");
    ADUser_free(&u);

    u = analyze_one("CN=Staff,OU=Domain Admins,DC=corp,DC=local", 0);
    CHECK(!u.perms.isAdmin, "OU=Domain Admins must not set isAdmin");
    ADUser_free(&u);

    u = analyze_one("CN=Admins\\, Domain,OU=Groups,DC=corp,DC=local", 0);
    CHECK(!u.perms.isAdmin && u.risk == 0, "escaped comma in CN stays one name");
    ADUser_free(&u);

    u = analyze_one("CN=DnsAdmins,broken", 0);
    CHECK(!u.perms.isAdmin && u.risk == 0, "missing '=' in a later RDN must reject the membership");
    ADUser_free(&u);

    u = analyze_one("CN=DnsAdmins,", 0);
    CHECK(!u.perms.isAdmin && u.risk == 0, "trailing comma must reject the membership");
    ADUser_free(&u);

    const char *missing[] = {"DnsAdmins", "Key Admins", "Enterprise Key Admins"};
    for (size_t i = 0; i < sizeof(missing) / sizeof(missing[0]); i++) {
        char dn[128];
        snprintf(dn, sizeof(dn), "CN=%s,CN=Users,DC=corp,DC=local", missing[i]);
        u = analyze_one(dn, 0);
        CHECK(u.perms.isAdmin, missing[i]);
        ADUser_free(&u);
    }

    u = analyze_one("CN=Cert Publishers,CN=Users,DC=corp,DC=local", 0);
    CHECK(u.perms.canModifyACLs && u.perms.isPrivileged, "Cert Publishers must be privileged");
    ADUser_free(&u);

    u = analyze_one("CN=Domaenen-Admins,CN=Users,DC=corp,DC=local", 512);
    CHECK(u.perms.isAdmin, "renamed group with RID 512 must set isAdmin");
    ADUser_free(&u);

    u = analyze_one("CN=Domain Admins,OU=Fake,DC=corp,DC=local", -1);
    CHECK(!u.perms.isAdmin, "look-alike Domain Admins without the SID must not set isAdmin");
    ADUser_free(&u);

    u = analyze_one("CN=DnsAdmins,CN=Users,DC=corp,DC=local", -1);
    CHECK(u.perms.isAdmin, "DnsAdmins has no fixed RID and matches by name");
    ADUser_free(&u);

    u = analyze_one("CN=SQLServerAdmins,OU=Groups,DC=corp,DC=local", 0);
    CHECK(u.perms.hasServiceAcct, "CamelCase SQL keyword in CN sets service flag");
    ADUser_free(&u);

    u = analyze_one("CN=SECRETARIAT READERS,OU=Groups,DC=corp,DC=local", 0);
    CHECK(!u.perms.canReadSecrets && u.risk == 0, "SECRETARIAT is not the word Secret");
    ADUser_free(&u);

    u = analyze_one("CN=ITSecretReaders,OU=Groups,DC=corp,DC=local", 0);
    CHECK(u.perms.canReadSecrets, "CamelCase Secret/Reader words set read-secret flag");
    ADUser_free(&u);

    u = analyze_one("CN=Vault Secret Writers,OU=Groups,DC=corp,DC=local", 0);
    CHECK(u.perms.canWriteSecrets && !u.perms.canReadSecrets, "secret writers group");
    ADUser_free(&u);

    const char *multi[] = {
        "CN=Domain Admins,CN=Users,DC=corp,DC=local",
        "CN=Backup Operators,CN=Builtin,DC=corp,DC=local",
        "CN=Staff,OU=Service Accounts,DC=corp,DC=local",
    };
    analyze_dns(&u, multi, 3, NULL);
    CHECK(u.perms.isAdmin && u.perms.canModifyACLs && !u.perms.hasServiceAcct && u.risk == 60,
          "multi-valued memberOf is classified per DN");
    ADUser_free(&u);

    struct berval v0 = {0, NULL}, v1 = {0, NULL};
    const char *raw0 = "CN=Domain Admins,CN=Users,DC=corp,DC=local";
    const char *raw1 = "CN=Staff,OU=Service Accounts,DC=corp,DC=local";
    v0.bv_val = (char *)raw0;
    v0.bv_len = strlen(raw0);
    v1.bv_val = (char *)raw1;
    v1.bv_len = strlen(raw1);
    struct berval *vals[] = {&v0, &v1, NULL};
    memset(&u, 0, sizeof(u));
    CHECK(ADUser_collect_groups(&u, vals) == 0, "collect memberOf values");
    CHECK(u.memberOfCount == 2 && strcmp(u.memberOf[1], raw1) == 0, "each memberOf DN is kept separately");
    analyze_user_permissions(&u);
    CHECK(u.perms.isAdmin && !u.perms.hasServiceAcct && u.risk == 40, "collected DNs are classified by CN");
    ADUser_free(&u);

    WellKnownGroup known[1];
    known[0].dn = normalize_dn("CN=Domain Admins,CN=Users,DC=corp,DC=local");
    known[0].rid = 512;
    const char *inv[] = {
        "cn=domain admins, cn=users, dc=corp, dc=local",
        "CN=Domain Admins,OU=Fake,DC=corp,DC=local",
        "CN=Enterprise Admins,CN=Users,DC=root,DC=local",
        "CN=Staff,OU=Groups,DC=corp,DC=local",
    };
    memset(&u, 0, sizeof(u));
    u.memberOf = calloc(4, sizeof(char *));
    for (int i = 0; i < 4; i++) u.memberOf[i] = strdup(inv[i]);
    u.memberOfCount = 4;
    GroupRidCache rid_cache = {0};
    resolve_group_rids(NULL, &u, known, 1, &rid_cache);
    CHECK(u.group_rids && u.group_rids[0] == 512, "inventory DN matches after normalization");
    CHECK(u.group_rids && u.group_rids[1] == -1, "same-named group outside inventory is a look-alike");
    CHECK(u.group_rids && u.group_rids[2] == 0, "group missing from a partial inventory stays unknown");
    CHECK(u.group_rids && u.group_rids[3] == 0, "ordinary group stays unknown");
    analyze_user_permissions(&u);
    CHECK(u.perms.isAdmin && u.risk == 80, "real DA plus name-matched EA, look-alike ignored");
    ADUser_free(&u);
    group_rid_cache_free(&rid_cache);
    free(known[0].dn);

    GroupRidCache direct_cache = {0};
    int cached_rid = 0;
    const char *east_dn = "CN=Enterprise Admins,siteCode=East,DC=corp,DC=local";
    const char *lower_east_dn = "CN=Enterprise Admins,siteCode=east,DC=corp,DC=local";
    CHECK(group_rid_cache_store(&direct_cache, east_dn, -1) == 0,
          "store a negative group RID lookup");
    CHECK(group_rid_cache_find(&direct_cache, east_dn, &cached_rid) && cached_rid == -1,
          "exact cache key reuses its lookup result");
    CHECK(!group_rid_cache_find(&direct_cache, lower_east_dn, &cached_rid),
          "case-variant cache key does not share a result");
    CHECK(group_rid_cache_store(&direct_cache, lower_east_dn, 519) == 0 && direct_cache.count == 2,
          "case-variant cache key stores an independent result");
    cached_rid = 0;
    CHECK(group_rid_cache_find(&direct_cache, lower_east_dn, &cached_rid) && cached_rid == 519,
          "independent case-variant result is returned");
    CHECK(group_rid_cache_store(&direct_cache, east_dn, 519) == 0 && direct_cache.count == 2,
          "duplicate exact cache entries are not stored");
    group_rid_cache_free(&direct_cache);
    CHECK(direct_cache.entries == NULL && direct_cache.count == 0, "group RID cache frees entries");

    unsigned char buf[64];
    uint32_t builtin_admins[] = {32, 544};
    uint32_t domain_admins[] = {21, 1, 2, 3, 512};
    uint32_t domain_544[] = {21, 1, 2, 3, 544};
    uint32_t user_rid[] = {21, 1, 2, 3, 1105};
    CHECK(well_known_rid_from_sid(make_sid(buf, builtin_admins, 2)) == 544, "S-1-5-32-544");
    CHECK(well_known_rid_from_sid(make_sid(buf, domain_admins, 5)) == 512, "S-1-5-21-x-y-z-512");
    CHECK(well_known_rid_from_sid(make_sid(buf, domain_544, 5)) == 0, "domain RID 544 is not builtin");
    CHECK(well_known_rid_from_sid(make_sid(buf, user_rid, 5)) == 0, "non well-known RID");

    if (failures) {
        fprintf(stderr, "%d group match check(s) failed\n", failures);
        return 1;
    }
    printf("[*] group match checks passed\n");
    return 0;
}
