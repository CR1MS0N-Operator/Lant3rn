#ifndef ACLGUARD_LDAP_H
#define ACLGUARD_LDAP_H

#include "config.h"
#include "types.h"

struct berval;

// Copy every value of a multi-valued group attribute into the user model
int ADUser_collect_groups(ADUser *user, struct berval **vals);

// Parse an Active Directory ranged memberOf attribute description
int ldap_parse_memberof_range(const char *attr, long *next_low, int *has_more);

// Fetch users from LDAP
ADUser *fetch_real_users(const Config *config, int *count_out);

#endif
