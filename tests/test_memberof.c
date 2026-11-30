#include <assert.h>
#include <stdio.h>
#include "types.h"

static void assert_admin_in_any_memberof_order(char **groups, int count) {
    ADUser user = {0};
    user.memberOf = groups;
    user.memberOfCount = count;
    user.primaryGroupID = -1;

    analyze_user_permissions(&user);

    assert(user.perms.isAdmin == 1);
    assert(user.perms.isPrivileged == 1);
    assert(user.risk >= 40);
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

    assert_admin_in_any_memberof_order(ordinary_first, 2);
    assert_admin_in_any_memberof_order(admin_first, 2);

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
