#include "aclguard_ldap.h"
#include "error_handler.h"
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <ldap.h>

#ifndef ACLGUARD_LDAP_PAGE_SIZE
#define ACLGUARD_LDAP_PAGE_SIZE 500
#endif


enum {
    GRP_ADMIN        = 1 << 0,
    GRP_RESET        = 1 << 1,
    GRP_ACL          = 1 << 2,
    GRP_SERVICE      = 1 << 3,
    GRP_DELEGATION   = 1 << 4,
    GRP_READ_SECRET  = 1 << 5,
    GRP_WRITE_SECRET = 1 << 6
};

// Built-in privileged groups. rid > 0 is the well-known RID; builtin selects
// S-1-5-32-<rid> over the domain-relative S-1-5-21-<domain>-<rid>. rid == 0
// means the group has no fixed RID and can only be matched by name.
static const struct {
    const char *name;
    int rid;
    int builtin;
    int flags;
} privileged_groups[] = {
    {"Domain Admins",               512, 0, GRP_ADMIN},
    {"Domain Controllers",          516, 0, GRP_ADMIN},
    {"Schema Admins",               518, 0, GRP_ADMIN},
    {"Enterprise Admins",           519, 0, GRP_ADMIN},
    {"Group Policy Creator Owners", 520, 0, GRP_ADMIN},
    {"Key Admins",                  526, 0, GRP_ADMIN},
    {"Enterprise Key Admins",       527, 0, GRP_ADMIN},
    {"Administrators",              544, 1, GRP_ADMIN},
    {"DnsAdmins",                     0, 0, GRP_ADMIN},
    {"Account Operators",           548, 1, GRP_RESET},
    {"Cert Publishers",             517, 0, GRP_ACL},
    {"Power Users",                 547, 1, GRP_ACL},
    {"Server Operators",            549, 1, GRP_ACL},
    {"Print Operators",             550, 1, GRP_ACL},
    {"Backup Operators",            551, 1, GRP_ACL},
    {"Remote Desktop Users",        555, 1, GRP_ACL},
};

#define PRIVILEGED_GROUP_COUNT (sizeof(privileged_groups) / sizeof(privileged_groups[0]))

void ADUser_free(ADUser *user) {
    if (!user) return;
    free(user->username);
    free(user->cn);
    free(user->dn);
    free(user->mail);
    free(user->memberOf);
    for (int i = 0; i < user->group_count; i++) {
        free(user->groups[i]);
    }
    free(user->groups);
    free(user->group_rids);
    user->username = NULL;
    user->cn = NULL;
    user->dn = NULL;
    user->mail = NULL;
    user->memberOf = NULL;
    user->groups = NULL;
    user->group_rids = NULL;
    user->group_count = 0;
}

void ADUser_list_free(ADUser *users, int count) {
    if (!users) return;
    for (int i = 0; i < count; i++) {
        ADUser_free(&users[i]);
    }
    free(users);
}

// Returns the unescaped value of the first RDN's CN, or NULL if the DN does
// not parse or does not start with CN=.
static char *group_cn_from_dn(const char *dn) {
    LDAPDN parsed = NULL;
    char *cn = NULL;

    if (!dn || ldap_str2dn(dn, &parsed, LDAP_DN_FORMAT_LDAPV3) != LDAP_SUCCESS) {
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

static int is_word_char(char c) {
    return isalnum((unsigned char)c);
}

static int word_starts_at(const char *name, const char *p) {
    if (p == name || !is_word_char(p[-1])) return 1;
    return isupper((unsigned char)p[0]) &&
           (islower((unsigned char)p[-1]) || islower((unsigned char)p[1]));
}

static int word_ends_at(const char *end) {
    if (!is_word_char(*end)) return 1;
    return isupper((unsigned char)end[0]) &&
           (islower((unsigned char)end[-1]) || islower((unsigned char)end[1]));
}

// Case-insensitive match of word as a whole word (optionally plural) inside
// a group name; CamelCase transitions count as word boundaries.
static int name_has_word(const char *name, const char *word) {
    size_t wlen = strlen(word);
    for (const char *p = name; *p; p++) {
        if (!word_starts_at(name, p)) continue;
        if (strncasecmp(p, word, wlen) != 0) continue;
        const char *after = p + wlen;
        if (word_ends_at(after)) return 1;
        if ((*after == 's' || *after == 'S') && word_ends_at(after + 1)) return 1;
    }
    return 0;
}

// rid > 0: group's SID is that well-known RID; rid < 0: the name copies a
// well-known group whose real SID-bearing DN is elsewhere; rid == 0: unknown.
static int classify_group(const char *cn, int rid) {
    if (rid > 0) {
        for (size_t i = 0; i < PRIVILEGED_GROUP_COUNT; i++) {
            if (privileged_groups[i].rid == rid) return privileged_groups[i].flags;
        }
    }
    if (!cn) return 0;

    for (size_t i = 0; i < PRIVILEGED_GROUP_COUNT; i++) {
        if (rid < 0 && privileged_groups[i].rid > 0) continue;
        if (strcasecmp(cn, privileged_groups[i].name) == 0) {
            return privileged_groups[i].flags;
        }
    }

    int flags = 0;
    if (name_has_word(cn, "Help Desk") || name_has_word(cn, "Helpdesk") ||
        name_has_word(cn, "Password Reset")) {
        flags |= GRP_RESET;
    }
    if (name_has_word(cn, "Service") || name_has_word(cn, "SQL") ||
        name_has_word(cn, "IIS") || name_has_word(cn, "Exchange")) {
        flags |= GRP_SERVICE;
    }
    if (name_has_word(cn, "Delegation")) {
        flags |= GRP_DELEGATION;
    }
    if (name_has_word(cn, "Secret")) {
        if (name_has_word(cn, "Read") || name_has_word(cn, "Reader")) {
            flags |= GRP_READ_SECRET;
        }
        if (name_has_word(cn, "Write") || name_has_word(cn, "Writer")) {
            flags |= GRP_WRITE_SECRET;
        }
    }
    return flags;
}

// Function to analyze user permissions based on group memberships
void analyze_user_permissions(ADUser *user) {
    // Initialize all permissions to 0
    user->perms.isAdmin = 0;
    user->perms.canResetPasswords = 0;
    user->perms.canModifyACLs = 0;
    user->perms.canDelegateAuth = 0;
    user->perms.hasServiceAcct = 0;
    user->perms.isPrivileged = 0;
    user->perms.canReadSecrets = 0;
    user->perms.canWriteSecrets = 0;
    user->risk = 0;
    user->mitre_attack = NULL;
    user->mitre_name = NULL;

    for (int i = 0; i < user->group_count; i++) {
        char *cn = group_cn_from_dn(user->groups[i]);
        int rid = user->group_rids ? user->group_rids[i] : 0;
        int flags = classify_group(cn, rid);
        free(cn);

        if (flags & GRP_ADMIN) {
            user->perms.isAdmin = 1;
            user->perms.isPrivileged = 1;
            user->risk += 40; // High risk for admin groups
        }
        if (flags & GRP_RESET) {
            user->perms.canResetPasswords = 1;
            user->perms.isPrivileged = 1;
            user->risk += 25; // Medium-high risk for password reset
        }
        if (flags & GRP_ACL) {
            user->perms.canModifyACLs = 1;
            user->perms.isPrivileged = 1;
            user->risk += 20; // Medium risk for ACL modification
        }
        if (flags & GRP_SERVICE) {
            user->perms.hasServiceAcct = 1;
            user->risk += 15; // Medium risk for service accounts
        }
        if (flags & GRP_DELEGATION) {
            user->perms.canDelegateAuth = 1;
            user->risk += 30; // High risk for delegation
        }
        if (flags & GRP_READ_SECRET) {
            user->perms.canReadSecrets = 1;
            user->risk += 20; // Medium risk for reading secrets
        }
        if (flags & GRP_WRITE_SECRET) {
            user->perms.canWriteSecrets = 1;
            user->risk += 35; // High risk for writing secrets
        }
    }

    // Cap risk score at 100
    if (user->risk > 100) user->risk = 100;

    // Map highest-risk permission to MITRE ATT&CK technique
    if (user->perms.isAdmin) {
        user->mitre_attack = "T1078.002";
        user->mitre_name = "Valid Accounts: Domain Accounts";
    } else if (user->perms.canWriteSecrets) {
        user->mitre_attack = "T1098";
        user->mitre_name = "Account Manipulation";
    } else if (user->perms.canDelegateAuth) {
        user->mitre_attack = "T1484.001";
        user->mitre_name = "Group Policy Modification";
    } else if (user->perms.canResetPasswords) {
        user->mitre_attack = "T1098";
        user->mitre_name = "Account Manipulation";
    } else if (user->perms.canReadSecrets) {
        user->mitre_attack = "T1552";
        user->mitre_name = "Unsecured Credentials";
    } else if (user->perms.canModifyACLs) {
        user->mitre_attack = "T1484";
        user->mitre_name = "Domain Policy Modification";
    } else if (user->perms.hasServiceAcct) {
        user->mitre_attack = "T1558.003";
        user->mitre_name = "Kerberoasting";
    } else if (user->perms.isPrivileged) {
        user->mitre_attack = "T1078.002";
        user->mitre_name = "Valid Accounts: Domain Accounts";
    }
}

static uint32_t le32(const unsigned char *b) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

// Returns the RID if the binary objectSid is one of the well-known privileged
// group SIDs (S-1-5-32-<rid> or S-1-5-21-x-y-z-<rid>), otherwise 0.
static int well_known_rid_from_sid(const struct berval *sid) {
    const unsigned char *b = (const unsigned char *)sid->bv_val;
    if (sid->bv_len < 8) return 0;
    size_t sub_count = b[1];
    if (b[0] != 1 || sub_count < 2 || sid->bv_len != 8 + 4 * sub_count) return 0;
    if (b[2] || b[3] || b[4] || b[5] || b[6] || b[7] != 5) return 0;

    uint32_t first = le32(b + 8);
    uint32_t rid = le32(b + 8 + 4 * (sub_count - 1));
    int builtin;
    if (sub_count == 2 && first == 32) {
        builtin = 1;
    } else if (sub_count == 5 && first == 21) {
        builtin = 0;
    } else {
        return 0;
    }
    for (size_t i = 0; i < PRIVILEGED_GROUP_COUNT; i++) {
        if (privileged_groups[i].rid > 0 &&
            (uint32_t)privileged_groups[i].rid == rid &&
            privileged_groups[i].builtin == builtin) {
            return privileged_groups[i].rid;
        }
    }
    return 0;
}

typedef struct {
    char *dn;  // normalized DN
    int rid;
} WellKnownGroup;

static char *normalize_dn(const char *dn) {
    char *norm = NULL;
    if (ldap_dn_normalize(dn, LDAP_DN_FORMAT_LDAPV3, &norm, LDAP_DN_FORMAT_LDAPV3) == LDAP_SUCCESS && norm) {
        char *copy = strdup(norm);
        ldap_memfree(norm);
        return copy;
    }
    return strdup(dn);
}

static void well_known_groups_free(WellKnownGroup *groups, int count) {
    for (int i = 0; i < count; i++) free(groups[i].dn);
    free(groups);
}

// The domain root from the rootDSE, so built-in groups are found even when
// base_dn is a user OU. NULL when the server does not publish it.
static char *default_naming_context(LDAP *ld) {
    char *attrs[] = {"defaultNamingContext", NULL};
    LDAPMessage *result = NULL;
    char *nc = NULL;

    if (ldap_search_ext_s(ld, "", LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                          NULL, NULL, NULL, LDAP_NO_LIMIT, &result) == LDAP_SUCCESS) {
        LDAPMessage *e = ldap_first_entry(ld, result);
        struct berval **vals = e ? ldap_get_values_len(ld, e, "defaultNamingContext") : NULL;
        if (vals && vals[0] && vals[0]->bv_len > 0) {
            nc = strndup(vals[0]->bv_val, vals[0]->bv_len);
        }
        if (vals) ldap_value_free_len(vals);
    }
    ldap_msgfree(result);
    return nc;
}

// Looks up AD's built-in groups (isCriticalSystemObject) in the domain and
// keeps those whose objectSid is a well-known privileged SID. Returns the
// number found; 0 means SID matching is unavailable (e.g. OpenLDAP).
static int load_well_known_groups(LDAP *ld, const char *base_dn, WellKnownGroup **out) {
    char *attrs[] = {"objectSid", NULL};
    LDAPMessage *result = NULL;
    WellKnownGroup *groups = NULL;
    int count = 0;

    *out = NULL;
    char *naming_context = default_naming_context(ld);
    int rc = ldap_search_ext_s(ld, naming_context ? naming_context : base_dn, LDAP_SCOPE_SUBTREE,
                               "(&(objectClass=group)(isCriticalSystemObject=TRUE))",
                               attrs, 0, NULL, NULL, NULL, LDAP_NO_LIMIT, &result);
    free(naming_context);
    if (rc != LDAP_SUCCESS) {
        ldap_msgfree(result);
        return 0;
    }

    int max = ldap_count_entries(ld, result);
    if (max > 0) groups = calloc((size_t)max, sizeof(*groups));
    if (!groups) {
        ldap_msgfree(result);
        return 0;
    }

    for (LDAPMessage *e = ldap_first_entry(ld, result); e && count < max; e = ldap_next_entry(ld, e)) {
        struct berval **vals = ldap_get_values_len(ld, e, "objectSid");
        int rid = (vals && vals[0]) ? well_known_rid_from_sid(vals[0]) : 0;
        if (vals) ldap_value_free_len(vals);
        if (rid == 0) continue;

        char *dn = ldap_get_dn(ld, e);
        if (!dn) continue;
        groups[count].dn = normalize_dn(dn);
        ldap_memfree(dn);
        if (!groups[count].dn) continue;
        groups[count].rid = rid;
        count++;
    }
    ldap_msgfree(result);

    if (count == 0) {
        free(groups);
        return 0;
    }
    *out = groups;
    return count;
}

static int inventory_has_rid(const WellKnownGroup *known, int known_count, int rid) {
    for (int k = 0; k < known_count; k++) {
        if (known[k].rid == rid) return 1;
    }
    return 0;
}

// A group that is not in the inventory but is named like a well-known group
// is a look-alike (-1) when that RID's real group was found; otherwise its
// own objectSid is read. Groups that cannot be read (other domain) stay
// unknown (0) and fall back to name matching.
// Reads one group's objectSid by DN. Returns its well-known RID, -1 if the
// group exists with an ordinary SID, or 0 if it cannot be read (e.g. it lives
// in another domain of the forest).
static int lookup_group_rid(LDAP *ld, const char *dn) {
    char *attrs[] = {"objectSid", NULL};
    LDAPMessage *result = NULL;
    int rid = 0;

    if (ldap_search_ext_s(ld, dn, LDAP_SCOPE_BASE, "(objectClass=group)", attrs, 0,
                          NULL, NULL, NULL, LDAP_NO_LIMIT, &result) == LDAP_SUCCESS) {
        LDAPMessage *e = ldap_first_entry(ld, result);
        struct berval **vals = e ? ldap_get_values_len(ld, e, "objectSid") : NULL;
        if (vals && vals[0]) {
            rid = well_known_rid_from_sid(vals[0]);
            if (rid == 0) rid = -1;
        }
        if (vals) ldap_value_free_len(vals);
    }
    ldap_msgfree(result);
    return rid;
}

static void resolve_group_rids(LDAP *ld, ADUser *user, const WellKnownGroup *known, int known_count) {
    if (known_count == 0 || user->group_count == 0) return;
    user->group_rids = calloc((size_t)user->group_count, sizeof(int));
    if (!user->group_rids) return;
    for (int i = 0; i < user->group_count; i++) {
        char *norm = normalize_dn(user->groups[i]);
        if (norm) {
            for (int k = 0; k < known_count; k++) {
                if (strcasecmp(norm, known[k].dn) == 0) {
                    user->group_rids[i] = known[k].rid;
                    break;
                }
            }
            free(norm);
        }
        if (user->group_rids[i] != 0) continue;

        char *cn = group_cn_from_dn(user->groups[i]);
        if (!cn) continue;
        for (size_t p = 0; p < PRIVILEGED_GROUP_COUNT; p++) {
            if (privileged_groups[p].rid > 0 &&
                strcasecmp(cn, privileged_groups[p].name) == 0) {
                if (inventory_has_rid(known, known_count, privileged_groups[p].rid)) {
                    user->group_rids[i] = -1;
                } else if (ld) {
                    user->group_rids[i] = lookup_group_rid(ld, user->groups[i]);
                }
                break;
            }
        }
        free(cn);
    }
}

// Stores each memberOf value as its own DN and builds a "; "-joined display
// string, since the DNs themselves contain commas.
static void set_member_of(ADUser *user, struct berval **vals) {
    int n = 0;
    while (vals[n]) n++;
    if (n == 0) return;

    user->groups = calloc((size_t)n, sizeof(char *));
    if (!user->groups) return;

    size_t total = 1;
    for (int i = 0; i < n; i++) {
        char *dn = strndup(vals[i]->bv_val, vals[i]->bv_len);
        if (!dn) continue;
        user->groups[user->group_count++] = dn;
        total += strlen(dn) + 2;
    }

    user->memberOf = malloc(total);
    if (!user->memberOf) return;
    user->memberOf[0] = '\0';
    size_t len = 0;
    for (int i = 0; i < user->group_count; i++) {
        len += (size_t)snprintf(user->memberOf + len, total - len, "%s%s",
                                i ? "; " : "", user->groups[i]);
    }
}

static void parse_user_entry(LDAP *ld, LDAPMessage *entry, ADUser *user,
                             const WellKnownGroup *known, int known_count) {
    char *dn = ldap_get_dn(ld, entry);
    if (dn) {
        user->dn = strdup(dn);
        ldap_memfree(dn);
    }

    BerElement *ber = NULL;
    char *attr;

    for (attr = ldap_first_attribute(ld, entry, &ber);
         attr != NULL;
         attr = ldap_next_attribute(ld, entry, ber)) {

        struct berval **vals = ldap_get_values_len(ld, entry, attr);
        if (vals && vals[0]) {
            if (strcmp(attr, "cn") == 0) {
                user->cn = strndup(vals[0]->bv_val, vals[0]->bv_len);
            } else if (strcmp(attr, "mail") == 0) {
                user->mail = strndup(vals[0]->bv_val, vals[0]->bv_len);
            } else if (strcmp(attr, "sAMAccountName") == 0 || strcmp(attr, "uid") == 0) {
                // Use sAMAccountName for AD or uid for OpenLDAP
                if (!user->username) {  // Only set if not already set
                    user->username = strndup(vals[0]->bv_val, vals[0]->bv_len);
                }
            } else if (strcasecmp(attr, "memberOf") == 0 ||
                       strncasecmp(attr, "memberOf;range=", 15) == 0) {
                if (!user->groups) {
                    set_member_of(user, vals);
                }
            }
        }
        if (vals) {
            ldap_value_free_len(vals);
        }
        ldap_memfree(attr);
    }

    if (ber) {
        ber_free(ber, 0);
    }
    
    resolve_group_rids(ld, user, known, known_count);
    analyze_user_permissions(user);
}

static int append_page_entries(LDAP *ld, LDAPMessage *result,
                               ADUser **users, int *count, int *cap,
                               const WellKnownGroup *known, int known_count) {
    LDAPMessage *entry;

    for (entry = ldap_first_entry(ld, result);
         entry != NULL;
         entry = ldap_next_entry(ld, entry)) {
        if (*count == *cap) {
            int new_cap = *cap ? *cap * 2 : ACLGUARD_LDAP_PAGE_SIZE;
            ADUser *grown = realloc(*users, (size_t)new_cap * sizeof(ADUser));
            if (!grown) {
                log_error("Memory allocation failed for ADUser list.");
                return -1;
            }
            memset(grown + *cap, 0, (size_t)(new_cap - *cap) * sizeof(ADUser));
            *users = grown;
            *cap = new_cap;
        }
        parse_user_entry(ld, entry, &(*users)[*count], known, known_count);
        (*count)++;
    }
    return 0;
}

ADUser *fetch_real_users(const Config *config, int *count_out) {
    LDAP *ld = NULL;
    LDAPMessage *result = NULL;
    char *attrs[] = {"cn", "mail", "sAMAccountName", "uid", "memberOf", NULL};
    int rc;

    *count_out = 0;

    // Simple bind sends credentials inside the LDAP PDU; over ldap:// that is
    // cleartext on the wire. Warn loudly when TLS is not in play.
    if (strncmp(config->ldap_uri, "ldap://", 7) == 0) {
        fprintf(stderr,
                "warning: ACLGUARD_LDAP_URI is ldap:// — the bind password travels "
                "in cleartext. Use ldaps:// or add StartTLS.\n");
    }

    // 1. Initialize connection
    rc = ldap_initialize(&ld, config->ldap_uri);
    if (rc != LDAP_SUCCESS) {
        log_error("LDAP initialization failed: %s", ldap_err2string(rc));
        return NULL;
    }

    // Paged results is an LDAPv3 control; libldap refuses controls on v2.
    int version = LDAP_VERSION3;
    rc = ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP protocol version setup failed: %s", ldap_err2string(rc));
        ldap_unbind_ext_s(ld, NULL, NULL);
        return NULL;
    }

    // libldap merges chased referral results into one response and drops the
    // paging cookie, which would end the loop after the first page.
    rc = ldap_set_option(ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP referral setup failed: %s", ldap_err2string(rc));
        ldap_unbind_ext_s(ld, NULL, NULL);
        return NULL;
    }

    // 2. Prepare credentials
    struct berval cred;
    cred.bv_val = config->bind_pw;
    cred.bv_len = strlen(config->bind_pw);

    // 3. Simple bind (via SASL API)
    rc = ldap_sasl_bind_s(ld,
                          config->bind_dn,
                          LDAP_SASL_SIMPLE,
                          &cred,
                          NULL,
                          NULL,
                          NULL);
    if (rc != LDAP_SUCCESS) {
        log_error("LDAP bind failed: %s", ldap_err2string(rc));
        ldap_unbind_ext_s(ld, NULL, NULL);
        return NULL;
    }

    // 4. Paged subtree search (RFC 2696). Any non-success result, including
    // size/time limits, is fatal: a partial directory must never be reported
    // as a clean audit.
    ADUser *users = NULL;
    int num_entries = 0;
    int cap = 0;
    int skipped_refs = 0;
    struct berval *cookie = NULL;
    WellKnownGroup *known_groups = NULL;
    int known_count = load_well_known_groups(ld, config->base_dn, &known_groups);

    do {
        LDAPControl *page_ctrl = NULL;
        LDAPControl *server_ctrls[2] = {NULL, NULL};
        LDAPControl **resp_ctrls = NULL;
        int result_code = LDAP_SUCCESS;

        rc = ldap_create_page_control(ld, ACLGUARD_LDAP_PAGE_SIZE, cookie, 0, &page_ctrl);
        if (rc != LDAP_SUCCESS) {
            log_error("LDAP paged results control failed: %s", ldap_err2string(rc));
            goto fail;
        }
        server_ctrls[0] = page_ctrl;

        result = NULL;
        rc = ldap_search_ext_s(ld,
                               config->base_dn,
                               LDAP_SCOPE_SUBTREE,
                               "(objectClass=person)",
                               attrs,
                               0,
                               server_ctrls,
                               NULL,
                               NULL,
                               LDAP_NO_LIMIT,
                               &result);
        ldap_control_free(page_ctrl);
        if (rc != LDAP_SUCCESS) {
            log_error("LDAP search failed: %s", ldap_err2string(rc));
            if (rc == LDAP_SIZELIMIT_EXCEEDED || rc == LDAP_TIMELIMIT_EXCEEDED ||
                rc == LDAP_ADMINLIMIT_EXCEEDED || rc == LDAP_TIMEOUT) {
                log_error("Directory results are incomplete; refusing to report a partial audit.");
            }
            goto fail;
        }

        rc = ldap_parse_result(ld, result, &result_code, NULL, NULL, NULL, &resp_ctrls, 0);
        if (rc != LDAP_SUCCESS || result_code != LDAP_SUCCESS) {
            log_error("LDAP search result invalid: %s",
                      ldap_err2string(rc != LDAP_SUCCESS ? rc : result_code));
            ldap_controls_free(resp_ctrls);
            goto fail;
        }

        int refs = ldap_count_references(ld, result);
        if (refs > 0) skipped_refs += refs;

        if (append_page_entries(ld, result, &users, &num_entries, &cap,
                                known_groups, known_count) != 0) {
            ldap_controls_free(resp_ctrls);
            goto fail;
        }

        ber_bvfree(cookie);
        cookie = NULL;
        LDAPControl *page_resp = ldap_control_find(LDAP_CONTROL_PAGEDRESULTS, resp_ctrls, NULL);
        if (page_resp) {
            ber_int_t estimate = 0;
            struct berval next = {0, NULL};
            rc = ldap_parse_pageresponse_control(ld, page_resp, &estimate, &next);
            if (rc != LDAP_SUCCESS) {
                log_error("LDAP paged results response invalid: %s", ldap_err2string(rc));
                ldap_controls_free(resp_ctrls);
                goto fail;
            }
            if (next.bv_len > 0) {
                cookie = ber_bvdup(&next);
                if (!cookie) {
                    log_error("Memory allocation failed for LDAP page cookie.");
                    ber_memfree(next.bv_val);
                    ldap_controls_free(resp_ctrls);
                    goto fail;
                }
            }
            ber_memfree(next.bv_val);
        }
        ldap_controls_free(resp_ctrls);
        ldap_msgfree(result);
        result = NULL;
    } while (cookie != NULL);

    well_known_groups_free(known_groups, known_count);
    ldap_unbind_ext_s(ld, NULL, NULL);

    if (skipped_refs > 0) {
        fprintf(stderr,
                "warning: %d LDAP search reference(s) to other naming contexts were not followed.\n",
                skipped_refs);
    }

    if (num_entries == 0) {
        log_error("LDAP search returned no user entries.");
        free(users);
        return NULL;
    }

    *count_out = num_entries;
    return users;

fail:
    ber_bvfree(cookie);
    ldap_msgfree(result);
    well_known_groups_free(known_groups, known_count);
    ldap_unbind_ext_s(ld, NULL, NULL);
    ADUser_list_free(users, num_entries);
    return NULL;
}