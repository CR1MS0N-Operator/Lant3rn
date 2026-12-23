#include "aclguard_ldap.h"
#include "error_handler.h"
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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
    for (int i = 0; i < user->memberOfCount; i++) {
        free(user->memberOf[i]);
    }
    free(user->memberOf);
    free(user->group_rids);
    user->username = NULL;
    user->cn = NULL;
    user->dn = NULL;
    user->mail = NULL;
    user->memberOf = NULL;
    user->group_rids = NULL;
    user->memberOfCount = 0;
    user->primaryGroupID = -1;
}

char *ADUser_memberOf_join(const ADUser *user, const char *delimiter) {
    if (!user || user->memberOfCount <= 0 || !user->memberOf) return NULL;

    size_t delimiter_len = strlen(delimiter);
    size_t length = 1;
    for (int i = 0; i < user->memberOfCount; i++) {
        if (!user->memberOf[i]) continue;
        length += strlen(user->memberOf[i]);
        if (i + 1 < user->memberOfCount) length += delimiter_len;
    }

    char *joined = calloc(length, 1);
    if (!joined) return NULL;
    char *cursor = joined;
    for (int i = 0; i < user->memberOfCount; i++) {
        if (!user->memberOf[i]) continue;
        if (cursor != joined) {
            memcpy(cursor, delimiter, delimiter_len);
            cursor += delimiter_len;
        }
        size_t group_len = strlen(user->memberOf[i]);
        memcpy(cursor, user->memberOf[i], group_len);
        cursor += group_len;
    }
    return joined;
}

static int ADUser_add_group(ADUser *user, const struct berval *value) {
    char **groups = realloc(user->memberOf, (size_t)(user->memberOfCount + 1) * sizeof(char *));
    if (!groups) return -1;
    user->memberOf = groups;

    char *group = strndup(value->bv_val, value->bv_len);
    if (!group) return -1;

    user->memberOf[user->memberOfCount++] = group;
    return 0;
}

int ADUser_collect_groups(ADUser *user, struct berval **vals) {
    if (!vals) return 0;
    for (int i = 0; vals[i]; i++) {
        if (ADUser_add_group(user, vals[i]) != 0) return -1;
    }
    return 0;
}

void ADUser_list_free(ADUser *users, int count) {
    if (!users) return;
    for (int i = 0; i < count; i++) {
        ADUser_free(&users[i]);
    }
    free(users);
}

#define UAC_WORKSTATION_TRUST_ACCOUNT 0x1000UL

static int berval_equals_ci(const struct berval *value, const char *text) {
    if (!value || !value->bv_val || !text) return 0;
    size_t len = strlen(text);
    return value->bv_len == len && strncasecmp(value->bv_val, text, len) == 0;
}

static unsigned long parse_uac(const struct berval *value) {
    if (!value || !value->bv_val || value->bv_len == 0 || value->bv_len >= 32) return 0;
    char buf[32];
    memcpy(buf, value->bv_val, value->bv_len);
    buf[value->bv_len] = '\0';
    return strtoul(buf, NULL, 10);
}

void ADUser_apply_ldap_attribute(ADUser *user, const char *attr, struct berval **vals) {
    if (!user || !attr || !vals || !vals[0]) return;

    if (strcasecmp(attr, "cn") == 0) {
        user->cn = strndup(vals[0]->bv_val, vals[0]->bv_len);
    } else if (strcasecmp(attr, "mail") == 0) {
        user->mail = strndup(vals[0]->bv_val, vals[0]->bv_len);
    } else if (strcasecmp(attr, "sAMAccountName") == 0 || strcasecmp(attr, "uid") == 0) {
        // Use sAMAccountName for AD or uid for OpenLDAP
        if (!user->username) {
            user->username = strndup(vals[0]->bv_val, vals[0]->bv_len);
        }
    } else if (strcasecmp(attr, "servicePrincipalName") == 0) {
        user->has_spn = 1;
    } else if (strcasecmp(attr, "userAccountControl") == 0) {
        unsigned long user_account_control = parse_uac(vals[0]);
        if (user_account_control & UAC_WORKSTATION_TRUST_ACCOUNT) {
            user->is_computer = 1;
        }
    } else if (strcasecmp(attr, "objectClass") == 0) {
        for (int j = 0; vals[j]; j++) {
            if (berval_equals_ci(vals[j], "computer")) {
                user->is_computer = 1;
                break;
            }
        }
    } else if (strcasecmp(attr, "primaryGroupID") == 0) {
        char rid_buf[32];
        if (vals[0]->bv_len < sizeof(rid_buf)) {
            memcpy(rid_buf, vals[0]->bv_val, vals[0]->bv_len);
            rid_buf[vals[0]->bv_len] = '\0';
            char *end = NULL;
            long rid = strtol(rid_buf, &end, 10);
            if (end != rid_buf && *end == '\0' && rid >= 0 && rid <= INT_MAX) {
                user->primaryGroupID = (int)rid;
            }
        }
    }
}

static int simple_dn_value_char(unsigned char c) {
    if (c < 0x20 || c >= 0x7f) return 0;
    return c != '\\' && c != '+' && c != '"' && c != '<' &&
           c != '>' && c != ';' && c != '=' && c != ',';
}

// Returns the first character after a simple attribute value, or NULL when
// the value needs libldap's parser. Hex, escaped, empty, edge-whitespace,
// non-ASCII, and control-character values are all left to the full parser.
static const char *scan_simple_dn_value(const char *value) {
    const char *end = value;

    if (*value == '\0' || *value == ' ' || *value == '#') return NULL;
    while (simple_dn_value_char((unsigned char)*end)) end++;
    if (end == value || end[-1] == ' ') return NULL;
    return end;
}

static int simple_dn_attr_start(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int simple_dn_attr_char(unsigned char c) {
    return simple_dn_attr_start(c) || (c >= '0' && c <= '9') || c == '-';
}

// Validates the RDNs after the first comma using a strict ASCII subset of
// the RFC 4514 grammar: alphabetic attribute descriptions and unescaped,
// non-empty values without edge whitespace. Anything outside that subset is
// valid input for the slow path, but is never fast-pathed here.
static int simple_dn_suffix_valid(const char *suffix) {
    const char *p = suffix;

    if (*p == '\0') return 1;
    if (*p != ',') return 0;

    while (*p == ',') {
        const char *value_end;

        p++;
        if (!simple_dn_attr_start((unsigned char)*p)) return 0;
        do {
            p++;
        } while (simple_dn_attr_char((unsigned char)*p));
        if (*p != '=') return 0;

        value_end = scan_simple_dn_value(p + 1);
        if (!value_end) return 0;
        p = value_end;
        if (*p == '\0') return 1;
        if (*p != ',') return 0;
    }

    return 0;
}

// Returns the unescaped value of the first RDN's CN, or NULL if the DN does
// not parse or does not start with CN=.
static char *group_cn_from_dn(const char *dn) {
    LDAPDN parsed = NULL;
    char *cn = NULL;

    if (!dn) return NULL;

    // Most memberOf values are simple CN-first DNs with no escaping or
    // multi-valued RDN syntax. Copy those directly only when the whole DN
    // matches the conservative grammar; otherwise preserve libldap's exact
    // acceptance and rejection behavior below.
    if ((dn[0] == 'C' || dn[0] == 'c') &&
        (dn[1] == 'N' || dn[1] == 'n') && dn[2] == '=') {
        const char *value = dn + 3;
        const char *end = scan_simple_dn_value(value);

        if (end && simple_dn_suffix_valid(end)) {
            return strndup(value, (size_t)(end - value));
        }
    }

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

enum {
    KW_HELP_DESK      = 1U << 0,
    KW_HELPDESK       = 1U << 1,
    KW_PASSWORD_RESET = 1U << 2,
    KW_SERVICE        = 1U << 3,
    KW_SQL            = 1U << 4,
    KW_IIS            = 1U << 5,
    KW_EXCHANGE       = 1U << 6,
    KW_DELEGATION     = 1U << 7,
    KW_SECRET         = 1U << 8,
    KW_READ           = 1U << 9,
    KW_READER         = 1U << 10,
    KW_WRITE          = 1U << 11,
    KW_WRITER         = 1U << 12
};

static int word_matches_at(const char *p, const char *word, size_t wlen) {
    if (strncasecmp(p, word, wlen) != 0) return 0;
    const char *after = p + wlen;
    if (word_ends_at(after)) return 1;
    return (*after == 's' || *after == 'S') && word_ends_at(after + 1);
}

// Case-insensitive scan for whole words (optionally plural) inside a group
// name; CamelCase transitions count as word boundaries. One pass tests every
// keyword whose first letter matches the current boundary position.
static unsigned int scan_group_keywords(const char *name) {
    unsigned int matches = 0;
    for (const char *p = name; *p; p++) {
        if (!word_starts_at(name, p)) continue;
        switch (tolower((unsigned char)*p)) {
            case 'h':
                if (word_matches_at(p, "Help Desk", sizeof("Help Desk") - 1)) matches |= KW_HELP_DESK;
                if (word_matches_at(p, "Helpdesk", sizeof("Helpdesk") - 1)) matches |= KW_HELPDESK;
                break;
            case 'p':
                if (word_matches_at(p, "Password Reset", sizeof("Password Reset") - 1)) matches |= KW_PASSWORD_RESET;
                break;
            case 's':
                if (word_matches_at(p, "Service", sizeof("Service") - 1)) matches |= KW_SERVICE;
                if (word_matches_at(p, "SQL", sizeof("SQL") - 1)) matches |= KW_SQL;
                if (word_matches_at(p, "Secret", sizeof("Secret") - 1)) matches |= KW_SECRET;
                break;
            case 'i':
                if (word_matches_at(p, "IIS", sizeof("IIS") - 1)) matches |= KW_IIS;
                break;
            case 'e':
                if (word_matches_at(p, "Exchange", sizeof("Exchange") - 1)) matches |= KW_EXCHANGE;
                break;
            case 'd':
                if (word_matches_at(p, "Delegation", sizeof("Delegation") - 1)) matches |= KW_DELEGATION;
                break;
            case 'r':
                if (word_matches_at(p, "Read", sizeof("Read") - 1)) matches |= KW_READ;
                if (word_matches_at(p, "Reader", sizeof("Reader") - 1)) matches |= KW_READER;
                break;
            case 'w':
                if (word_matches_at(p, "Write", sizeof("Write") - 1)) matches |= KW_WRITE;
                if (word_matches_at(p, "Writer", sizeof("Writer") - 1)) matches |= KW_WRITER;
                break;
            default:
                break;
        }
    }
    return matches;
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
    unsigned int keywords = scan_group_keywords(cn);
    if (keywords & (KW_HELP_DESK | KW_HELPDESK | KW_PASSWORD_RESET)) {
        flags |= GRP_RESET;
    }
    if (keywords & (KW_SERVICE | KW_SQL | KW_IIS | KW_EXCHANGE)) {
        flags |= GRP_SERVICE;
    }
    if (keywords & KW_DELEGATION) {
        flags |= GRP_DELEGATION;
    }
    if (keywords & KW_SECRET) {
        if (keywords & (KW_READ | KW_READER)) {
            flags |= GRP_READ_SECRET;
        }
        if (keywords & (KW_WRITE | KW_WRITER)) {
            flags |= GRP_WRITE_SECRET;
        }
    }
    return flags;
}

static void analyze_primary_group(ADUser *user) {
    switch (user->primaryGroupID) {
        case 498: // Enterprise Read-only Domain Controllers
        case 512: // Domain Admins
        case 516: // Domain Controllers
        case 518: // Schema Admins
        case 519: // Enterprise Admins
        case 520: // Group Policy Creator Owners
        case 521: // Read-only Domain Controllers
        case 522: // Cloneable Domain Controllers
        case 526: // Key Admins
        case 527: // Enterprise Key Admins
        case 544: // Administrators
            user->perms.isAdmin = 1;
            user->perms.isPrivileged = 1;
            user->risk += 40;
            break;
        case 548: // Account Operators
            user->perms.canResetPasswords = 1;
            user->perms.isPrivileged = 1;
            user->risk += 25;
            break;
        case 549: // Server Operators
        case 550: // Print Operators
        case 551: // Backup Operators
            user->perms.canModifyACLs = 1;
            user->perms.isPrivileged = 1;
            user->risk += 20;
            break;
        default:
            break;
    }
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

    for (int i = 0; i < user->memberOfCount; i++) {
        char *cn = group_cn_from_dn(user->memberOf[i]);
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

    analyze_primary_group(user);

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

typedef struct {
    char *dn;
    int rid;
} GroupRidCacheEntry;

typedef struct {
    GroupRidCacheEntry *entries;
    size_t count;
    size_t cap;
} GroupRidCache;

static void group_rid_cache_free(GroupRidCache *cache) {
    if (!cache) return;
    for (size_t i = 0; i < cache->count; i++) {
        free(cache->entries[i].dn);
    }
    free(cache->entries);
    cache->entries = NULL;
    cache->count = 0;
    cache->cap = 0;
}

static int group_rid_cache_find(const GroupRidCache *cache, const char *dn, int *rid_out) {
    if (!cache || !dn) return 0;
    for (size_t i = 0; i < cache->count; i++) {
        // DN equality depends on server schema matching rules. Without those
        // rules, only an exact case-preserving key can safely share a result.
        if (strcmp(cache->entries[i].dn, dn) == 0) {
            *rid_out = cache->entries[i].rid;
            return 1;
        }
    }
    return 0;
}

static int group_rid_cache_store(GroupRidCache *cache, const char *dn, int rid) {
    if (!cache || !dn) return -1;

    int existing = 0;
    if (group_rid_cache_find(cache, dn, &existing)) {
        return 0;
    }

    if (cache->count == cache->cap) {
        size_t new_cap = cache->cap ? cache->cap * 2 : 8;
        GroupRidCacheEntry *entries = realloc(cache->entries, new_cap * sizeof(*entries));
        if (!entries) return -1;
        cache->entries = entries;
        cache->cap = new_cap;
    }

    char *copy = strdup(dn);
    if (!copy) return -1;
    cache->entries[cache->count].dn = copy;
    cache->entries[cache->count].rid = rid;
    cache->count++;
    return 0;
}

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

static void resolve_group_rids(LDAP *ld, ADUser *user, const WellKnownGroup *known, int known_count,
                               GroupRidCache *rid_cache) {
    if (known_count == 0 || user->memberOfCount == 0) return;
    user->group_rids = calloc((size_t)user->memberOfCount, sizeof(int));
    if (!user->group_rids) return;
    for (int i = 0; i < user->memberOfCount; i++) {
        char *norm = normalize_dn(user->memberOf[i]);
        if (norm) {
            for (int k = 0; k < known_count; k++) {
                if (strcasecmp(norm, known[k].dn) == 0) {
                    user->group_rids[i] = known[k].rid;
                    break;
                }
            }
        }
        if (user->group_rids[i] == 0) {
            char *cn = group_cn_from_dn(user->memberOf[i]);
            if (cn) {
                for (size_t p = 0; p < PRIVILEGED_GROUP_COUNT; p++) {
                    if (privileged_groups[p].rid > 0 &&
                        strcasecmp(cn, privileged_groups[p].name) == 0) {
                        if (inventory_has_rid(known, known_count, privileged_groups[p].rid)) {
                            user->group_rids[i] = -1;
                        } else if (ld) {
                            int cached_rid = 0;
                            if (norm && group_rid_cache_find(rid_cache, norm, &cached_rid)) {
                                user->group_rids[i] = cached_rid;
                            } else {
                                user->group_rids[i] = lookup_group_rid(ld, user->memberOf[i]);
                                if (norm) {
                                    group_rid_cache_store(rid_cache, norm, user->group_rids[i]);
                                }
                            }
                        }
                        break;
                    }
                }
                free(cn);
            }
        }
        free(norm);
    }
}

int ldap_parse_memberof_range(const char *attr, long *range_low, long *next_low, int *has_more) {
    static const char prefix[] = "memberOf;range=";
    size_t prefix_len = sizeof(prefix) - 1;
    if (strncasecmp(attr, prefix, prefix_len) != 0) return 0;

    const char *range = attr + prefix_len;
    char *end = NULL;
    long low = strtol(range, &end, 10);
    if (end == range || *end != '-' || low < 0) return -1;

    const char *high_text = end + 1;
    if (high_text[0] == '*' && high_text[1] == '\0') {
        *range_low = low;
        *next_low = -1;
        *has_more = 0;
        return 1;
    }

    long high = strtol(high_text, &end, 10);
    if (end == high_text || *end != '\0' || high < low || high == LONG_MAX) return -1;

    *range_low = low;
    *next_low = high + 1;
    *has_more = 1;
    return 1;
}

int ldap_parse_memberof_continuation(const char *attr, long expected_low, long *next_low, int *has_more) {
    long range_low = -1;
    int parsed = ldap_parse_memberof_range(attr, &range_low, next_low, has_more);
    if (parsed != 1) return parsed;
    return range_low == expected_low ? 1 : -1;
}

static int collect_memberof_values(ADUser *user, struct berval **vals) {
    if (ADUser_collect_groups(user, vals) != 0) {
        log_error("Memory allocation failed for group membership.");
        return -1;
    }
    return 0;
}

static int fetch_remaining_memberof_ranges(LDAP *ld, const char *dn, long next_low, ADUser *user) {
    for (int attempts = 0; attempts < 128; attempts++) {
        char range_attr[64];
        snprintf(range_attr, sizeof(range_attr), "memberOf;range=%ld-*", next_low);
        char *range_attrs[] = {range_attr, NULL};
        LDAPMessage *range_result = NULL;

        int rc = ldap_search_ext_s(ld,
                                   dn,
                                   LDAP_SCOPE_BASE,
                                   "(objectClass=*)",
                                   range_attrs,
                                   0,
                                   NULL,
                                   NULL,
                                   NULL,
                                   LDAP_NO_LIMIT,
                                   &range_result);
        if (rc != LDAP_SUCCESS) {
            log_error("LDAP ranged memberOf search failed: %s", ldap_err2string(rc));
            if (range_result) ldap_msgfree(range_result);
            return -1;
        }

        LDAPMessage *range_entry = ldap_first_entry(ld, range_result);
        int found_range = 0;
        int complete = 0;
        int collect_failed = 0;
        int range_start_invalid = 0;
        long following_low = -1;

        if (range_entry) {
            BerElement *ber = NULL;
            for (char *attr = ldap_first_attribute(ld, range_entry, &ber);
                 attr != NULL;
                 attr = ldap_next_attribute(ld, range_entry, ber)) {
                long candidate_low = -1;
                int more = 0;
                int continuation = ldap_parse_memberof_continuation(attr, next_low, &candidate_low, &more);
                if (continuation == 1) {
                    struct berval **vals = ldap_get_values_len(ld, range_entry, attr);
                    if (collect_memberof_values(user, vals) != 0) collect_failed = 1;
                    if (vals) ldap_value_free_len(vals);
                    found_range = 1;
                    complete = !more;
                    following_low = candidate_low;
                } else if (continuation == -1) {
                    range_start_invalid = 1;
                }
                ldap_memfree(attr);
            }
            if (ber) ber_free(ber, 0);
        }
        ldap_msgfree(range_result);

        if (collect_failed) return -1;
        if (range_start_invalid) {
            log_error("LDAP ranged memberOf response did not start at the requested offset.");
            return -1;
        }
        if (complete) return 0;
        if (!found_range) {
            log_error("LDAP ranged memberOf search returned no range values.");
            return -1;
        }
        if (following_low <= next_low) {
            log_error("LDAP ranged memberOf search did not advance; stopping retrieval.");
            return -1;
        }
        next_low = following_low;
    }

    log_error("LDAP ranged memberOf retrieval exceeded the safety limit.");
    return -1;
}

static int parse_user_entry(LDAP *ld, LDAPMessage *entry, ADUser *user) {
    user->primaryGroupID = -1;

    char *dn = ldap_get_dn(ld, entry);
    if (dn) {
        user->dn = strdup(dn);
        ldap_memfree(dn);
    }

    BerElement *ber = NULL;
    char *attr;
    int memberof_has_more = 0;
    int collect_failed = 0;
    int memberof_range_invalid = 0;
    long memberof_next_low = -1;

    for (attr = ldap_first_attribute(ld, entry, &ber);
         attr != NULL;
         attr = ldap_next_attribute(ld, entry, ber)) {

        struct berval **vals = ldap_get_values_len(ld, entry, attr);
        int memberof_continuation = ldap_parse_memberof_continuation(attr, 0, &memberof_next_low, &memberof_has_more);
        if (memberof_continuation == -1) memberof_range_invalid = 1;

        if (vals && vals[0]) {
            if (strcasecmp(attr, "memberOf") == 0) {
                if (collect_memberof_values(user, vals) != 0) collect_failed = 1;
            } else if (memberof_continuation == 1) {
                if (collect_memberof_values(user, vals) != 0) collect_failed = 1;
            } else {
                ADUser_apply_ldap_attribute(user, attr, vals);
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

    if (collect_failed) return -1;
    if (memberof_range_invalid) {
        log_error("LDAP initial ranged memberOf response did not start at zero.");
        return -1;
    }

    if (memberof_has_more) {
        if (!user->dn) {
            log_error("LDAP ranged memberOf retrieval requires an entry DN.");
            return -1;
        }
        if (fetch_remaining_memberof_ranges(ld, user->dn, memberof_next_low, user) != 0) {
            return -1;
        }
    }

    return 0;
}

static int append_page_entries(LDAP *ld, LDAPMessage *result,
                               ADUser **users, int *count, int *cap) {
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
        if (parse_user_entry(ld, entry, &(*users)[*count]) != 0) {
            ADUser_free(&(*users)[*count]);
            return -1;
        }
        (*count)++;
    }
    return 0;
}

typedef enum {
    LDAP_TRANSPORT_INVALID = 0,
    LDAP_TRANSPORT_STARTTLS,
    LDAP_TRANSPORT_LDAPS,
    LDAP_TRANSPORT_LOCAL
} LDAPTransport;

static int uri_token_has_scheme(const char *token, size_t len, const char *scheme) {
    size_t scheme_len = strlen(scheme);
    return len >= scheme_len && strncasecmp(token, scheme, scheme_len) == 0;
}

static LDAPTransport classify_uri_token(const char *token, size_t len) {
    if (uri_token_has_scheme(token, len, "ldaps://")) return LDAP_TRANSPORT_LDAPS;
    if (uri_token_has_scheme(token, len, "ldapi://")) return LDAP_TRANSPORT_LOCAL;
    // secscan:ignore SEC-NET-CLEARTEXT-LDAP -- the plain LDAP scheme is accepted only so the connection is upgraded with mandatory StartTLS before binding
    if (uri_token_has_scheme(token, len, "ldap://")) return LDAP_TRANSPORT_STARTTLS;
    return LDAP_TRANSPORT_INVALID;
}

// libldap accepts a failover URI list separated by commas or whitespace.
// ACLGuard accepts that form only when every entry uses the same transport;
// mixing TLS and non-TLS transports would make security depend on failover.
static int uri_separator(char c) {
    return c == ',' || isspace((unsigned char)c);
}

static LDAPTransport ldap_transport_for_uri(const char *uri) {
    LDAPTransport selected = LDAP_TRANSPORT_INVALID;
    size_t i = 0;
    int token_count = 0;

    if (!uri) return LDAP_TRANSPORT_INVALID;
    while (uri[i]) {
        while (uri_separator(uri[i])) i++;
        if (!uri[i]) break;

        const char *token = uri + i;
        while (uri[i] && !uri_separator(uri[i])) i++;
        size_t len = (size_t)(uri + i - token);
        LDAPTransport transport = classify_uri_token(token, len);
        if (transport == LDAP_TRANSPORT_INVALID) return LDAP_TRANSPORT_INVALID;
        if (token_count > 0 && selected != transport) return LDAP_TRANSPORT_INVALID;

        selected = transport;
        token_count++;
    }
    return token_count > 0 ? selected : LDAP_TRANSPORT_INVALID;
}

static int next_uri_token(const char *uri, size_t *offset, char **token_out) {
    size_t i = *offset;
    *token_out = NULL;

    while (uri_separator(uri[i])) i++;
    if (!uri[i]) {
        *offset = i;
        return 0;
    }

    const char *token = uri + i;
    while (uri[i] && !uri_separator(uri[i])) i++;
    *offset = i;
    *token_out = strndup(token, (size_t)(uri + i - token));
    return *token_out ? 1 : -1;
}

static int tls_version_meets_minimum(const char *version) {
    if (!version || strncasecmp(version, "TLS", 3) != 0) return 0;

    const char *p = version + 3;
    if (*p == 'v' || *p == 'V') p++;

    char *end = NULL;
    long major = strtol(p, &end, 10);
    if (end == p || *end != '.') return 0;

    const char *minor_start = end + 1;
    long minor = strtol(minor_start, &end, 10);
    if (end == minor_start || *end != '\0') return 0;

    return major > 1 || (major == 1 && minor >= 2);
}

static int verify_negotiated_tls_version(LDAP *ld) {
    char *version = NULL;
    int rc = ldap_get_option(ld, LDAP_OPT_X_TLS_VERSION, &version);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP TLS version check failed: %s", ldap_err2string(rc));
        return -1;
    }

    int acceptable = tls_version_meets_minimum(version);
    if (version) ldap_memfree(version);
    if (!acceptable) {
        log_error("LDAP negotiated TLS is below TLS 1.2 or unavailable; refusing to bind credentials");
        return -1;
    }
    return 0;
}

static int configure_tls(LDAP *ld, const Config *config) {
    int require_cert = LDAP_OPT_X_TLS_DEMAND;
    int rc = ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, &require_cert);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP TLS certificate verification setup failed: %s", ldap_err2string(rc));
        return -1;
    }

    // Never fall back to a Common Name when the certificate has no SAN.
    int require_san = LDAP_OPT_X_TLS_DEMAND;
    rc = ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_SAN, &require_san);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP TLS hostname verification setup failed: %s", ldap_err2string(rc));
        return -1;
    }

    int protocol_min = LDAP_OPT_X_TLS_PROTOCOL_TLS1_2;
    rc = ldap_set_option(ld, LDAP_OPT_X_TLS_PROTOCOL_MIN, &protocol_min);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP TLS protocol version setup failed: %s", ldap_err2string(rc));
        return -1;
    }

    if (config->ldap_tls_ca_file && config->ldap_tls_ca_file[0] != '\0') {
        rc = ldap_set_option(ld, LDAP_OPT_X_TLS_CACERTFILE, config->ldap_tls_ca_file);
        if (rc != LDAP_OPT_SUCCESS) {
            log_error("LDAP TLS CA configuration failed: %s", ldap_err2string(rc));
            return -1;
        }
    }

    // OpenLDAP uses the process-global TLS context unless the handle is
    // explicitly given one. Build this handle's context after applying the
    // CA, verification, and protocol options so they all take effect.
    int client_context = 0;
    rc = ldap_set_option(ld, LDAP_OPT_X_TLS_NEWCTX, &client_context);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP TLS context initialization failed: %s", ldap_err2string(rc));
        return -1;
    }
    return 0;
}

static LDAP *connect_ldap_endpoint(const Config *config, LDAPTransport transport, const char *uri) {
    LDAP *ld = NULL;
    int rc = ldap_initialize(&ld, uri);
    if (rc != LDAP_SUCCESS) {
        log_error("LDAP initialization failed: %s", ldap_err2string(rc));
        return NULL;
    }

    // Paged results is an LDAPv3 control; libldap refuses controls on v2.
    int version = LDAP_VERSION3;
    rc = ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP protocol version setup failed: %s", ldap_err2string(rc));
        goto fail;
    }

    // libldap merges chased referral results into one response and drops the
    // paging cookie, which would end the loop after the first page.
    rc = ldap_set_option(ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF);
    if (rc != LDAP_OPT_SUCCESS) {
        log_error("LDAP referral setup failed: %s", ldap_err2string(rc));
        goto fail;
    }

    if (transport != LDAP_TRANSPORT_LOCAL && configure_tls(ld, config) != 0) {
        goto fail;
    }

    // Establish encrypted transport before credentials are prepared or sent.
    // OpenLDAP backends do not all honor LDAP_OPT_X_TLS_PROTOCOL_MIN, so the
    // negotiated session is checked explicitly before bind as well.
    if (transport != LDAP_TRANSPORT_STARTTLS) {
        rc = ldap_connect(ld);
        if (rc != LDAP_SUCCESS) {
            int connect_error = LDAP_SERVER_DOWN;
            ldap_get_option(ld, LDAP_OPT_ERROR_NUMBER, &connect_error);
            log_error("LDAP connection failed: %s", ldap_err2string(connect_error));
            goto fail;
        }
    } else {
        rc = ldap_start_tls_s(ld, NULL, NULL);
        if (rc != LDAP_SUCCESS) {
            log_error("LDAP StartTLS failed: %s; refusing to bind without transport encryption", ldap_err2string(rc));
            goto fail;
        }
    }

    if (transport != LDAP_TRANSPORT_LOCAL && verify_negotiated_tls_version(ld) != 0) {
        goto fail;
    }

    return ld;

fail:
    ldap_unbind_ext_s(ld, NULL, NULL);
    return NULL;
}

ADUser *fetch_real_users(const Config *config, int *count_out) {
    LDAP *ld = NULL;
    LDAPMessage *result = NULL;
    char *attrs[] = {"cn", "mail", "sAMAccountName", "uid", "memberOf", "primaryGroupID", "servicePrincipalName", "userAccountControl", "objectClass", NULL};
    int rc;

    *count_out = 0;

    LDAPTransport transport = ldap_transport_for_uri(config->ldap_uri);
    if (transport == LDAP_TRANSPORT_INVALID) {
        log_error("Unsupported LDAP URI. Use LDAPS, plain LDAP upgraded with StartTLS, or local ldapi; do not mix transports in a failover list.");
        return NULL;
    }

    // 1. Connect to the first endpoint that completes the required transport
    // checks. Checking each endpoint explicitly preserves failover when one
    // server is down or negotiates a disallowed TLS version.
    size_t uri_offset = 0;
    char *endpoint = NULL;
    int endpoint_status = 0;
    while ((endpoint_status = next_uri_token(config->ldap_uri, &uri_offset, &endpoint)) > 0) {
        ld = connect_ldap_endpoint(config, transport, endpoint);
        free(endpoint);
        endpoint = NULL;
        if (ld) break;
    }
    if (endpoint_status < 0) {
        log_error("LDAP URI allocation failed");
        return NULL;
    }
    if (!ld) {
        log_error("LDAP connection failed on every configured endpoint");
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

        if (append_page_entries(ld, result, &users, &num_entries, &cap) != 0) {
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

    // Group SID reads run only after paging completes so no other operation
    // is interleaved with the paged search on this connection.
    WellKnownGroup *known_groups = NULL;
    int known_count = load_well_known_groups(ld, config->base_dn, &known_groups);
    GroupRidCache rid_cache = {0};
    for (int i = 0; i < num_entries; i++) {
        resolve_group_rids(ld, &users[i], known_groups, known_count, &rid_cache);
        analyze_user_permissions(&users[i]);
    }
    group_rid_cache_free(&rid_cache);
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
    ldap_unbind_ext_s(ld, NULL, NULL);
    ADUser_list_free(users, num_entries);
    return NULL;
}