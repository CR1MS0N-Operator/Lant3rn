#ifndef ACLGUARD_LDAP_H
#define ACLGUARD_LDAP_H

#include "config.h"
#include "types.h"

struct berval;

// Copy every value of a multi-valued group attribute into the user model
int ADUser_collect_groups(ADUser *user, struct berval **vals);

// Apply one non-range LDAP account attribute to a user record
void ADUser_apply_ldap_attribute(ADUser *user, const char *attr, struct berval **vals);

// Parse an Active Directory ranged memberOf attribute description
int ldap_parse_memberof_range(const char *attr, long *range_low, long *next_low, int *has_more);

// Parse a ranged memberOf continuation and reject a gap before the expected offset
int ldap_parse_memberof_continuation(const char *attr, long expected_low, long *next_low, int *has_more);

// Fetch users from LDAP
ADUser *fetch_real_users(const Config *config, int *count_out);

// Derive permission flags, risk and MITRE mapping from user->memberOf
void analyze_user_permissions(ADUser *user);

#endif
