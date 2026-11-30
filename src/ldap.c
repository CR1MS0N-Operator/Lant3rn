#include "aclguard_ldap.h"
#include "error_handler.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ldap.h>

#ifndef ACLGUARD_LDAP_PAGE_SIZE
#define ACLGUARD_LDAP_PAGE_SIZE 500
#endif


void ADUser_free(ADUser *user) {
    if (!user) return;
    free(user->username);
    free(user->cn);
    free(user->dn);
    free(user->mail);
    free(user->memberOf);
    user->username = NULL;
    user->cn = NULL;
    user->dn = NULL;
    user->mail = NULL;
    user->memberOf = NULL;
}

void ADUser_list_free(ADUser *users, int count) {
    if (!users) return;
    for (int i = 0; i < count; i++) {
        ADUser_free(&users[i]);
    }
    free(users);
}
#define UAC_WORKSTATION_TRUST_ACCOUNT 0x1000UL

static void append_memberof(ADUser *user, const struct berval *value) {
    if (!user || !value || !value->bv_val) return;

    user->group_count++;
    if (!user->memberOf) {
        user->memberOf = strndup(value->bv_val, value->bv_len);
        return;
    }

    size_t old_len = strlen(user->memberOf);
    size_t add_len = value->bv_len;
    char *combined = malloc(old_len + add_len + 2);
    if (!combined) return;
    memcpy(combined, user->memberOf, old_len);
    combined[old_len] = ',';
    memcpy(combined + old_len + 1, value->bv_val, add_len);
    combined[old_len + add_len + 1] = '\0';
    free(user->memberOf);
    user->memberOf = combined;
}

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
    } else if (strcasecmp(attr, "memberOf") == 0) {
        for (int j = 0; vals[j]; j++) {
            append_memberof(user, vals[j]);
        }
    } else if (strcasecmp(attr, "servicePrincipalName") == 0) {
        user->has_spn = 1;
    } else if (strcasecmp(attr, "userAccountControl") == 0) {
        user->user_account_control = parse_uac(vals[0]);
        if (user->user_account_control & UAC_WORKSTATION_TRUST_ACCOUNT) {
            user->is_computer = 1;
        }
    } else if (strcasecmp(attr, "objectClass") == 0) {
        for (int j = 0; vals[j]; j++) {
            if (berval_equals_ci(vals[j], "computer")) {
                user->is_computer = 1;
                break;
            }
        }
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
    
    if (!user->memberOf) return;
    
    char *groups = strdup(user->memberOf);
    char *group = strtok(groups, ",");
    
    while (group != NULL) {
        // Remove leading/trailing whitespace
        while (*group == ' ' || *group == '\t') group++;
        char *end = group + strlen(group) - 1;
        while (end > group && (*end == ' ' || *end == '\t')) end--;
        *(end + 1) = '\0';
        
        // Check for high-risk group memberships
        if (strstr(group, "Domain Admins") || 
            strstr(group, "Enterprise Admins") ||
            strstr(group, "Schema Admins") ||
            strstr(group, "Administrators") ||
            strstr(group, "Group Policy Creator Owners") ||
            strstr(group, "Domain Controllers") ||
            strstr(group, "Administrator")) {
            user->perms.isAdmin = 1;
            user->perms.isPrivileged = 1;
            user->risk += 40; // High risk for admin groups
        }
        
        if (strstr(group, "Account Operators") ||
            strstr(group, "Help Desk") ||
            strstr(group, "Password Reset")) {
            user->perms.canResetPasswords = 1;
            user->perms.isPrivileged = 1;
            user->risk += 25; // Medium-high risk for password reset
        }
        
        if (strstr(group, "Backup Operators") ||
            strstr(group, "Server Operators") ||
            strstr(group, "Print Operators") ||
            strstr(group, "Remote Desktop Users") ||
            strstr(group, "Power Users")) {
            user->perms.canModifyACLs = 1;
            user->perms.isPrivileged = 1;
            user->risk += 20; // Medium risk for ACL modification
        }
        
        if (strstr(group, "Service") ||
            strstr(group, "SQL") ||
            strstr(group, "IIS") ||
            strstr(group, "Exchange")) {
            user->perms.hasServiceAcct = 1;
            user->risk += 15; // Medium risk for service accounts
        }
        
        if (strstr(group, "Delegation") ||
            strstr(group, "Trusted")) {
            user->perms.canDelegateAuth = 1;
            user->risk += 30; // High risk for delegation
        }
        
        if (strstr(group, "Read") && strstr(group, "Secret")) {
            user->perms.canReadSecrets = 1;
            user->risk += 20; // Medium risk for reading secrets
        }
        
        if (strstr(group, "Write") && strstr(group, "Secret")) {
            user->perms.canWriteSecrets = 1;
            user->risk += 35; // High risk for writing secrets
        }
        
        group = strtok(NULL, ",");
    }
    
    free(groups);
    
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

static void parse_user_entry(LDAP *ld, LDAPMessage *entry, ADUser *user) {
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
        ADUser_apply_ldap_attribute(user, attr, vals);
        if (vals) {
            ldap_value_free_len(vals);
        }
        ldap_memfree(attr);
    }

    if (ber) {
        ber_free(ber, 0);
    }

    // Analyze user permissions based on group memberships
    analyze_user_permissions(user);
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
        parse_user_entry(ld, entry, &(*users)[*count]);
        (*count)++;
    }
    return 0;
}

ADUser *fetch_real_users(const Config *config, int *count_out) {
    LDAP *ld = NULL;
    LDAPMessage *result = NULL;
    char *attrs[] = {"cn", "mail", "sAMAccountName", "uid", "memberOf", "servicePrincipalName", "userAccountControl", "objectClass", NULL};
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