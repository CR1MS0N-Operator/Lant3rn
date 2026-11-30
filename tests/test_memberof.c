#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <ldap.h>
#include "aclguard_ldap.h"

static void assert_admin_in_any_memberof_order(char **groups) {
    struct berval first = {strlen(groups[0]), groups[0]};
    struct berval second = {strlen(groups[1]), groups[1]};
    struct berval *vals[] = {&first, &second, NULL};
    ADUser user = {0};
    user.primaryGroupID = -1;

    assert(ADUser_collect_groups(&user, vals) == 0);
    assert(user.memberOfCount == 2);

    analyze_user_permissions(&user);

    assert(user.perms.isAdmin == 1);
    assert(user.perms.isPrivileged == 1);
    assert(user.risk >= 40);

    ADUser_free(&user);
}

int main(void) {
    char *ordinary_first[] = {
        "CN=Ordinary Users,OU=Groups,DC=example,DC=com",
        "CN=Domain Admins,OU=Groups,DC=example,DC=com"
    };
    char *admin_first[] = {
        "CN=Domain Admins,OU=Groups,DC=example,DC=com",
        "CN=Ordinary Users,OU=Groups,DC=example,DC=com"
    };

    assert_admin_in_any_memberof_order(ordinary_first);
    assert_admin_in_any_memberof_order(admin_first);

    ADUser primary_admin = {0};
    primary_admin.primaryGroupID = 512;
    analyze_user_permissions(&primary_admin);
    assert(primary_admin.perms.isAdmin == 1);
    assert(primary_admin.perms.isPrivileged == 1);
    assert(primary_admin.risk >= 40);

    ADUser primary_user = {0};
    primary_user.primaryGroupID = 513;
    analyze_user_permissions(&primary_user);
    assert(primary_user.perms.isAdmin == 0);
    assert(primary_user.perms.isPrivileged == 0);
    assert(primary_user.risk == 0);

    puts("memberof regression tests passed");
    return 0;
}
