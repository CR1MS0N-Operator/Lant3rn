#include "ldap_insights.h"
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

    ADUser users[5] = {0};

    users[0].username = "svc-test$";
    users[0].has_spn = 1;
    users[0].is_computer = 1;
    users[0].risk = 90;

    users[1].username = "backup01";
    users[1].has_spn = 1;
    users[1].risk = 10;

    users[2].username = "svc-no-spn";
    users[2].risk = 90;

    users[3].username = "deepgroup";
    users[3].memberOf = "CN=Users,OU=One,OU=Two,OU=Three,OU=Four,OU=Five,OU=Six,OU=Seven,OU=Eight,DC=example,DC=com";
    users[3].group_count = 1;

    users[4].username = "manygroups";
    users[4].memberOf = "CN=One,DC=example,DC=com";
    users[4].group_count = 10;

    char *output = capture_alerts_json(users, 5);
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

    json_object_put(root);
    if (failures) return 1;

    printf("LDAP insight regression checks passed\n");
    return 0;
}
