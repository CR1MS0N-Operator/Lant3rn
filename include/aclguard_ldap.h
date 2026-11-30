#ifndef ACLGUARD_LDAP_H
#define ACLGUARD_LDAP_H

#include "config.h"
#include "types.h"

struct berval;

// Apply one returned LDAP attribute to a user record
void ADUser_apply_ldap_attribute(ADUser *user, const char *attr, struct berval **vals);

// Fetch users from LDAP
ADUser *fetch_real_users(const Config *config, int *count_out);

#endif
