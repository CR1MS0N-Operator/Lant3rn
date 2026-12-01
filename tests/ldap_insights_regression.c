#include "aclguard_ldap.h"
#include "ldap_insights.h"
#include <ldap.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static char *capture_alerts_json(ADUser *users, int count) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return NULL;

    fflush(stdout);
    int saved_stdout = dup(STDOUT_FILENO);
    if (saved_stdout < 0 || dup2(pipefd[1], STDOUT_FILENO) < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        if (saved_stdout >= 0) close(saved_stdout);
        return NULL;
    }
    close(pipefd[1]);

    ldap_alerts_recent_output(users, count, 1);

    fflush(stdout);
    dup2(saved_stdout, STDOUT_FILENO);
    close(saved_stdout);

    size_t cap = 4096;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        close(pipefd[0]);
        return NULL;
    }

    while (1) {
        if (cap - len <= 1) {
            cap *= 2;
            char *next = realloc(buf, cap);
            if (!next) {
                free(buf);
                close(pipefd[0]);
                return NULL;
            }
            buf = next;
        }
        ssize_t n = read(pipefd[0], buf + len, cap - len - 1);
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(pipefd[0]);
    buf[len] = '\0';
    return buf;
}

static int alert_exists(struct json_object *root, const char *type, const char *user) {
    struct json_object *data = NULL;
    struct json_object *recent = NULL;
    if (!json_object_object_get_ex(root, "data", &data) ||
        !json_object_object_get_ex(data, "recent", &recent) ||
        !json_object_is_type(recent, json_type_array)) {
        return 0;
    }

    size_t count = json_object_array_length(recent);
    for (size_t i = 0; i < count; i++) {
        struct json_object *alert = json_object_array_get_idx(recent, i);
        struct json_object *alert_type = NULL;
        struct json_object *alert_user = NULL;
        if (alert &&
            json_object_object_get_ex(alert, "type", &alert_type) &&
            json_object_object_get_ex(alert, "user", &alert_user) &&
            strcmp(json_object_get_string(alert_type), type) == 0 &&
            strcmp(json_object_get_string(alert_user), user) == 0) {
            return 1;
        }
    }
    return 0;
}

#define MAX_TEST_VALUES 16

static void apply_attr(ADUser *user, const char *attr, const char **values, size_t count) {
    if (count > MAX_TEST_VALUES) count = MAX_TEST_VALUES;
    struct berval bvals[MAX_TEST_VALUES] = {0};
    struct berval *bptrs[MAX_TEST_VALUES + 1] = {0};
    for (size_t i = 0; i < count; i++) {
        bvals[i].bv_val = (char *)values[i];
        bvals[i].bv_len = strlen(values[i]);
        bptrs[i] = &bvals[i];
    }
    if (strcasecmp(attr, "memberOf") == 0) {
        ADUser_collect_groups(user, bptrs);
    } else {
        ADUser_apply_ldap_attribute(user, attr, bptrs);
    }
}

static void apply_one(ADUser *user, const char *attr, const char *value) {
    const char *values[] = {value};
    apply_attr(user, attr, values, 1);
}

static int expect_alert(struct json_object *root, const char *type, const char *user, int expected) {
    int actual = alert_exists(root, type, user);
    if (actual != expected) {
        fprintf(stderr, "%s alert for %s: expected %d, got %d\n", type, user, expected, actual);
        return 1;
    }
    return 0;
}

int main(void) {
    unsetenv("ACLGUARD_ALERTS_FILE");

    ADUser users[7] = {0};

    apply_one(&users[0], "sAMAccountName", "svc-test$");
    const char *computer_classes[] = {"top", "person", "organizationalPerson", "user", "computer"};
    apply_attr(&users[0], "objectClass", computer_classes, 5);
    apply_one(&users[0], "servicePrincipalName", "HTTP/svc-test.example.com");
    users[0].risk = 90;

    apply_one(&users[1], "sAMAccountName", "backup01");
    const char *user_classes[] = {"top", "person", "organizationalPerson", "user"};
    apply_attr(&users[1], "objectClass", user_classes, 4);
    apply_one(&users[1], "userAccountControl", "512");
    apply_one(&users[1], "servicePrincipalName", "HTTP/backup01.example.com");
    users[1].risk = 10;

    apply_one(&users[2], "sAMAccountName", "svc-no-spn");
    apply_attr(&users[2], "objectClass", user_classes, 4);
    apply_one(&users[2], "userAccountControl", "512");
    users[2].risk = 90;

    apply_one(&users[3], "sAMAccountName", "deepgroup");
    apply_one(&users[3], "memberOf", "CN=Users,OU=One,OU=Two,OU=Three,OU=Four,OU=Five,OU=Six,OU=Seven,OU=Eight,DC=example,DC=com");

    apply_one(&users[4], "sAMAccountName", "manygroups");
    const char *groups[] = {
        "CN=G0,DC=example,DC=com", "CN=G1,DC=example,DC=com",
        "CN=G2,DC=example,DC=com", "CN=G3,DC=example,DC=com",
        "CN=G4,DC=example,DC=com", "CN=G5,DC=example,DC=com",
        "CN=G6,DC=example,DC=com", "CN=G7,DC=example,DC=com",
        "CN=G8,DC=example,DC=com", "CN=G9,DC=example,DC=com"
    };
    apply_attr(&users[4], "memberOf", groups, 10);

    apply_one(&users[5], "sAMAccountName", "oddball$");
    apply_attr(&users[5], "objectClass", user_classes, 4);
    apply_one(&users[5], "userAccountControl", "512");
    apply_one(&users[5], "servicePrincipalName", "HTTP/oddball.example.com");

    apply_one(&users[6], "sAMAccountName", "uac-computer$");
    apply_attr(&users[6], "objectClass", user_classes, 4);
    apply_one(&users[6], "userAccountControl", "4096");
    apply_one(&users[6], "servicePrincipalName", "HTTP/uac-computer.example.com");

    if (!users[0].is_computer || users[1].is_computer || users[5].is_computer ||
        !users[6].is_computer || users[3].memberOfCount != 1 || users[4].memberOfCount != 10) {
        fprintf(stderr, "LDAP attribute parsing regression failed\n");
        return 1;
    }

    char *output = capture_alerts_json(users, 7);
    if (!output) {
        fprintf(stderr, "failed to capture alert output\n");
        return 1;
    }

    struct json_object *root = json_tokener_parse(output);
    free(output);
    if (!root) {
        fprintf(stderr, "alert output was not valid JSON\n");
        return 1;
    }

    int failures = 0;
    failures += expect_alert(root, "Kerberoasting", "svc-test$", 0);
    failures += expect_alert(root, "Kerberoasting", "backup01", 1);
    failures += expect_alert(root, "Kerberoasting", "svc-no-spn", 0);
    failures += expect_alert(root, "Unusual LDAP Enumeration", "deepgroup", 0);
    failures += expect_alert(root, "Unusual LDAP Enumeration", "manygroups", 1);
    failures += expect_alert(root, "Kerberoasting", "oddball$", 1);
    failures += expect_alert(root, "Kerberoasting", "uac-computer$", 0);

    json_object_put(root);
    for (int i = 0; i < 7; i++) {
        ADUser_free(&users[i]);
    }
    if (failures) return 1;

    printf("LDAP insight regression checks passed\n");
    return 0;
}
