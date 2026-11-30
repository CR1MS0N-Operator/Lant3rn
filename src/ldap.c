#include "aclguard_ldap.h"
#include "error_handler.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ldap.h>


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
    user->username = NULL;
    user->cn = NULL;
    user->dn = NULL;
    user->mail = NULL;
    user->memberOf = NULL;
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
    for (int i = 0; i < user->memberOfCount; i++) {
        if (!user->memberOf[i]) continue;
        if (joined[0] != '\0') strcat(joined, delimiter);
        strcat(joined, user->memberOf[i]);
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

static void analyze_group_fragment(ADUser *user, const char *group) {
    if (!group || group[0] == '\0') return;

    if (strstr(group, "Domain Admins") ||
        strstr(group, "Enterprise Admins") ||
        strstr(group, "Schema Admins") ||
        strstr(group, "Administrators") ||
        strstr(group, "Group Policy Creator Owners") ||
        strstr(group, "Domain Controllers") ||
        strstr(group, "Administrator")) {
        user->perms.isAdmin = 1;
        user->perms.isPrivileged = 1;
        user->risk += 40;
    }

    if (strstr(group, "Account Operators") ||
        strstr(group, "Help Desk") ||
        strstr(group, "Password Reset")) {
        user->perms.canResetPasswords = 1;
        user->perms.isPrivileged = 1;
        user->risk += 25;
    }

    if (strstr(group, "Backup Operators") ||
        strstr(group, "Server Operators") ||
        strstr(group, "Print Operators") ||
        strstr(group, "Remote Desktop Users") ||
        strstr(group, "Power Users")) {
        user->perms.canModifyACLs = 1;
        user->perms.isPrivileged = 1;
        user->risk += 20;
    }

    if (strstr(group, "Service") ||
        strstr(group, "SQL") ||
        strstr(group, "IIS") ||
        strstr(group, "Exchange")) {
        user->perms.hasServiceAcct = 1;
        user->risk += 15;
    }

    if (strstr(group, "Delegation") ||
        strstr(group, "Trusted")) {
        user->perms.canDelegateAuth = 1;
        user->risk += 30;
    }

    if (strstr(group, "Read") && strstr(group, "Secret")) {
        user->perms.canReadSecrets = 1;
        user->risk += 20;
    }

    if (strstr(group, "Write") && strstr(group, "Secret")) {
        user->perms.canWriteSecrets = 1;
        user->risk += 35;
    }
}

static char *trim_fragment(char *fragment) {
    while (*fragment == ' ' || *fragment == '\t') fragment++;
    char *end = fragment + strlen(fragment);
    while (end > fragment && (end[-1] == ' ' || end[-1] == '\t')) end--;
    *end = '\0';
    return fragment;
}

static void analyze_group_dn(ADUser *user, const char *group) {
    if (!group) return;

    char *copy = strdup(group);
    if (!copy) return;

    char *saveptr = NULL;
    for (char *fragment = strtok_r(copy, ",", &saveptr);
         fragment != NULL;
         fragment = strtok_r(NULL, ",", &saveptr)) {
        analyze_group_fragment(user, trim_fragment(fragment));
    }

    free(copy);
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

    for (int i = 0; i < user->memberOfCount; i++) {
        analyze_group_dn(user, user->memberOf[i]);
    }
    analyze_primary_group(user);

    // Cap risk score at 100
    if (user->risk > 100) user->risk = 100;

    // Map highest-risk permission to MITRE ATT&CK technique
    user->mitre_attack = NULL;
    user->mitre_name = NULL;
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

int ldap_parse_memberof_range(const char *attr, long *next_low, int *has_more) {
    static const char prefix[] = "memberOf;range=";
    size_t prefix_len = sizeof(prefix) - 1;
    if (strncasecmp(attr, prefix, prefix_len) != 0) return 0;

    const char *range = attr + prefix_len;
    char *end = NULL;
    long low = strtol(range, &end, 10);
    if (end == range || *end != '-' || low < 0) return -1;

    const char *high_text = end + 1;
    if (high_text[0] == '*' && high_text[1] == '\0') {
        *has_more = 0;
        return 1;
    }

    long high = strtol(high_text, &end, 10);
    if (end == high_text || *end != '\0' || high < low || high == LONG_MAX) return -1;

    *next_low = high + 1;
    *has_more = 1;
    return 1;
}

static void collect_memberof_values(ADUser *user, struct berval **vals) {
    if (ADUser_collect_groups(user, vals) != 0) {
        log_error("Memory allocation failed for group membership.");
    }
}

static void fetch_remaining_memberof_ranges(LDAP *ld, const char *dn, long next_low, ADUser *user) {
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
            return;
        }

        LDAPMessage *range_entry = ldap_first_entry(ld, range_result);
        int found_range = 0;
        int complete = 0;
        long following_low = -1;

        if (range_entry) {
            BerElement *ber = NULL;
            for (char *attr = ldap_first_attribute(ld, range_entry, &ber);
                 attr != NULL;
                 attr = ldap_next_attribute(ld, range_entry, ber)) {
                long candidate_low = -1;
                int more = 0;
                if (ldap_parse_memberof_range(attr, &candidate_low, &more) == 1) {
                    struct berval **vals = ldap_get_values_len(ld, range_entry, attr);
                    collect_memberof_values(user, vals);
                    if (vals) ldap_value_free_len(vals);
                    found_range = 1;
                    complete = !more;
                    following_low = candidate_low;
                }
                ldap_memfree(attr);
            }
            if (ber) ber_free(ber, 0);
        }
        ldap_msgfree(range_result);

        if (!found_range || complete) return;
        if (following_low <= next_low) {
            log_error("LDAP ranged memberOf search did not advance; stopping retrieval.");
            return;
        }
        next_low = following_low;
    }

    log_error("LDAP ranged memberOf retrieval exceeded the safety limit.");
}

ADUser *fetch_real_users(const Config *config, int *count_out) {
    LDAP *ld = NULL;
    LDAPMessage *result = NULL, *entry = NULL;
    char *attrs[] = {"cn", "mail", "sAMAccountName", "uid", "memberOf", "primaryGroupID", NULL};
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

    // 4. Perform search - try multiple approaches for compatibility
    // First try: Search for users with person objectClass (OpenLDAP)
    rc = ldap_search_ext_s(ld,
                           config->base_dn,
                           LDAP_SCOPE_SUBTREE,
                           "(objectClass=person)",
                           attrs,
                           0,
                           NULL,
                           NULL,
                           NULL,
                           LDAP_NO_LIMIT,
                           &result);
    
    if (rc != LDAP_SUCCESS) {
        // Fallback 1: Retry same base DN with user objectClass (AD-style)
        rc = ldap_search_ext_s(ld,
                               config->base_dn,
                               LDAP_SCOPE_SUBTREE,
                               "(objectClass=user)",
                               attrs,
                               0,
                               NULL,
                               NULL,
                               NULL,
                               LDAP_NO_LIMIT,
                               &result);
        
        if (rc != LDAP_SUCCESS) {
            // Fallback 2: Try base DN with BASE scope
            rc = ldap_search_ext_s(ld,
                                   config->base_dn,
                                   LDAP_SCOPE_BASE,
                                   "(objectClass=*)",
                                   attrs,
                                   0,
                                   NULL,
                                   NULL,
                                   NULL,
                                   LDAP_NO_LIMIT,
                                   &result);
            
            if (rc != LDAP_SUCCESS) {
                log_error("LDAP search failed: %s", ldap_err2string(rc));
                ldap_unbind_ext_s(ld, NULL, NULL);
                return NULL;
            }
        }
    }

    // 5. Count results
    int num_entries = ldap_count_entries(ld, result);
    if (num_entries <= 0) {
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, NULL, NULL);
        return NULL;
    }

    ADUser *users = calloc(num_entries, sizeof(ADUser));
    if (!users) {
        log_error("Memory allocation failed for ADUser list.");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, NULL, NULL);
        return NULL;
    }

    // 6. Extract CN and mail attributes
    int i = 0;
    for (entry = ldap_first_entry(ld, result);
         entry != NULL && i < num_entries;
         entry = ldap_next_entry(ld, entry), i++) {

        users[i].primaryGroupID = -1;

        char *dn = ldap_get_dn(ld, entry);
        if (dn) {
            users[i].dn = strdup(dn);
            ldap_memfree(dn);
        }

        BerElement *ber = NULL;
        char *attr;
        int memberof_has_more = 0;
        long memberof_next_low = -1;

        for (attr = ldap_first_attribute(ld, entry, &ber);
             attr != NULL;
             attr = ldap_next_attribute(ld, entry, ber)) {

            struct berval **vals = ldap_get_values_len(ld, entry, attr);
            if (vals && vals[0]) {
                if (strcasecmp(attr, "cn") == 0) {
                    users[i].cn = strndup(vals[0]->bv_val, vals[0]->bv_len);
                } else if (strcasecmp(attr, "mail") == 0) {
                    users[i].mail = strndup(vals[0]->bv_val, vals[0]->bv_len);
                } else if (strcasecmp(attr, "sAMAccountName") == 0 || strcasecmp(attr, "uid") == 0) {
                    // Use sAMAccountName for AD or uid for OpenLDAP
                    if (!users[i].username) {  // Only set if not already set
                        users[i].username = strndup(vals[0]->bv_val, vals[0]->bv_len);
                    }
                } else if (strcasecmp(attr, "memberOf") == 0) {
                    collect_memberof_values(&users[i], vals);
                } else if (ldap_parse_memberof_range(attr, &memberof_next_low, &memberof_has_more) == 1) {
                    collect_memberof_values(&users[i], vals);
                } else if (strcasecmp(attr, "primaryGroupID") == 0) {
                    char rid_buf[32];
                    if (vals[0]->bv_len < sizeof(rid_buf)) {
                        memcpy(rid_buf, vals[0]->bv_val, vals[0]->bv_len);
                        rid_buf[vals[0]->bv_len] = '\0';
                        char *end = NULL;
                        long rid = strtol(rid_buf, &end, 10);
                        if (end != rid_buf && *end == '\0' && rid >= 0 && rid <= INT_MAX) {
                            users[i].primaryGroupID = (int)rid;
                        }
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

        if (memberof_has_more && users[i].dn) {
            fetch_remaining_memberof_ranges(ld, users[i].dn, memberof_next_low, &users[i]);
        }

        // Analyze user permissions based on group memberships
        analyze_user_permissions(&users[i]);
    }

    ldap_msgfree(result);
    ldap_unbind_ext_s(ld, NULL, NULL);

    *count_out = num_entries;
    return users;
}