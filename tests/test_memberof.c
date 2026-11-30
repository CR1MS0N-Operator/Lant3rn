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

static void assert_secret_keywords_do_not_span_dn_components(void) {
    char group[] = "CN=Readers,OU=Secret Projects,DC=example,DC=com";
    struct berval value = {strlen(group), group};
    struct berval *vals[] = {&value, NULL};
    ADUser user = {0};
    user.primaryGroupID = -1;

    assert(ADUser_collect_groups(&user, vals) == 0);
    analyze_user_permissions(&user);

    assert(user.perms.canReadSecrets == 0);
    assert(user.risk == 0);

    ADUser_free(&user);
}

static void assert_matching_dn_fragments_retain_weights(void) {
    char group[] = "CN=Domain Admins,OU=Administrators,DC=example,DC=com";
    struct berval value = {strlen(group), group};
    struct berval *vals[] = {&value, NULL};
    ADUser user = {0};
    user.primaryGroupID = -1;

    assert(ADUser_collect_groups(&user, vals) == 0);
    analyze_user_permissions(&user);

    assert(user.perms.isAdmin == 1);
    assert(user.risk >= 80);

    ADUser_free(&user);
}

static void assert_memberof_range_parsing(void) {
    long range_low = -1;
    long next_low = -1;
    int has_more = -1;

    assert(ldap_parse_memberof_range("memberOf;range=0-1499", &range_low, &next_low, &has_more) == 1);
    assert(range_low == 0);
    assert(next_low == 1500);
    assert(has_more == 1);

    range_low = -1;
    next_low = -1;
    has_more = -1;
    assert(ldap_parse_memberof_range("memberof;range=1500-*", &range_low, &next_low, &has_more) == 1);
    assert(range_low == 1500);
    assert(next_low == -1);
    assert(has_more == 0);

    assert(ldap_parse_memberof_range("memberOf", &range_low, &next_low, &has_more) == 0);
    assert(ldap_parse_memberof_range("primaryGroupID", &range_low, &next_low, &has_more) == 0);

    next_low = -1;
    has_more = -1;
    assert(ldap_parse_memberof_continuation("memberOf;range=1500-*", 1500, &next_low, &has_more) == 1);
    assert(has_more == 0);
    assert(ldap_parse_memberof_continuation("memberOf;range=1500-*", 1499, &next_low, &has_more) == -1);
    assert(ldap_parse_memberof_continuation("memberOf;range=1500-2999", 1500, &next_low, &has_more) == 1);
    assert(next_low == 3000);
    assert(has_more == 1);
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
    assert_secret_keywords_do_not_span_dn_components();
    assert_matching_dn_fragments_retain_weights();
    assert_memberof_range_parsing();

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
