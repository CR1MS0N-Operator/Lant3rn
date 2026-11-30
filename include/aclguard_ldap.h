#ifndef ACLGUARD_LDAP_H
#define ACLGUARD_LDAP_H

#include "config.h"
#include "types.h"

struct berval;

// Copy every value of a multi-valued group attribute into the user model
int ADUser_collect_groups(ADUser *user, struct berval **vals);

// Fetch users from LDAP
ADUser *fetch_real_users(const Config *config, int *count_out);

#endif
