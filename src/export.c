#include "export.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <json-c/json.h>

// Helper to safely return a string or "N/A"
static const char* safe_str(const char* s) {
    return (s && strlen(s) > 0) ? s : "N/A";
}

// Exports contain directory intelligence. Create or truncate them without
// following a symlink and force owner-only permissions even under a
// permissive umask.
static FILE *open_private_output(const char *filename) {
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(filename, flags, 0600);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        fchmod(fd, 0600) != 0 || ftruncate(fd, 0) != 0) {
        close(fd);
        return NULL;
    }

    FILE *fp = fdopen(fd, "w");
    if (!fp) close(fd);
    return fp;
}

static int csv_is_formula_trigger(char c) {
    return c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r';
}

static int csv_is_whitespace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r';
}

static int csv_needs_formula_escape(const char *s) {
    const char *first_nonspace = s;

    if (csv_is_formula_trigger(s[0])) {
        return 1;
    }
    while (csv_is_whitespace(*first_nonspace)) {
        first_nonspace++;
    }
    return csv_is_formula_trigger(*first_nonspace);
}

static void write_csv_field(FILE *fp, const char *value) {
    const char *safe = safe_str(value);

    fputc('"', fp);
    if (csv_needs_formula_escape(safe)) {
        fputc('\'', fp);
    }
    for (const char *p = safe; *p; p++) {
        if (*p == '"') {
            fputc('"', fp);
        }
        fputc(*p, fp);
    }
    fputc('"', fp);
}

int export_to_csv(const char *filename, ADUser *users, int count) {
    FILE *fp = open_private_output(filename);
    if (!fp) {
        perror("[ERROR] export open failed");
        return -1;
    }

    fprintf(fp, "Username,CN,Email,Groups,IsAdmin,CanResetPass,CanModifyACL,CanDelegate,HasServiceAcct,CanReadSecrets,CanWriteSecrets,Risk,MITRE_Attack_ID,MITRE_Attack_Name\n");
    for (int i = 0; i < count; i++) {
        char *groups = ADUser_memberOf_join(&users[i], ";");

        write_csv_field(fp, users[i].username);
        fputc(',', fp);
        write_csv_field(fp, users[i].cn);
        fputc(',', fp);
        write_csv_field(fp, users[i].mail);
        fputc(',', fp);
        write_csv_field(fp, groups);
        fprintf(fp, ",%d,%d,%d,%d,%d,%d,%d,%d,",
                users[i].perms.isAdmin,
                users[i].perms.canResetPasswords,
                users[i].perms.canModifyACLs,
                users[i].perms.canDelegateAuth,
                users[i].perms.hasServiceAcct,
                users[i].perms.canReadSecrets,
                users[i].perms.canWriteSecrets,
                users[i].risk);
        write_csv_field(fp, users[i].mitre_attack);
        fputc(',', fp);
        write_csv_field(fp, users[i].mitre_name);
        fputc('\n', fp);
        free(groups);
    }

    int write_failed = ferror(fp);
    if (fclose(fp) != 0) write_failed = 1;
    if (write_failed) {
        fprintf(stderr, "[ERROR] export write failed for %s\n", filename);
        return -1;
    }
    printf("[INFO] Exported %d users to %s (CSV)\n", count, filename);
    return 0;
}

int export_to_json(const char *filename, ADUser *users, int count) {
    struct json_object *jarray = json_object_new_array();

    for (int i = 0; i < count; i++) {
        struct json_object *juser = json_object_new_object();

        json_object_object_add(juser, "username", json_object_new_string(safe_str(users[i].username)));
        json_object_object_add(juser, "cn", json_object_new_string(safe_str(users[i].cn)));
        json_object_object_add(juser, "email", json_object_new_string(safe_str(users[i].mail)));
        struct json_object *jgroups = json_object_new_array();
        for (int j = 0; j < users[i].memberOfCount; j++) {
            json_object_array_add(jgroups, json_object_new_string(users[i].memberOf[j]));
        }
        json_object_object_add(juser, "groups", jgroups);
        json_object_object_add(juser, "primaryGroupID", json_object_new_int(users[i].primaryGroupID));
        json_object_object_add(juser, "isAdmin", json_object_new_int(users[i].perms.isAdmin));
        json_object_object_add(juser, "canResetPasswords", json_object_new_int(users[i].perms.canResetPasswords));
        json_object_object_add(juser, "canModifyACLs", json_object_new_int(users[i].perms.canModifyACLs));
        json_object_object_add(juser, "canDelegateAuth", json_object_new_int(users[i].perms.canDelegateAuth));
        json_object_object_add(juser, "hasServiceAcct", json_object_new_int(users[i].perms.hasServiceAcct));
        json_object_object_add(juser, "canReadSecrets", json_object_new_int(users[i].perms.canReadSecrets));
        json_object_object_add(juser, "mitre_attack_id", json_object_new_string(safe_str(users[i].mitre_attack)));
        json_object_object_add(juser, "mitre_attack_name", json_object_new_string(safe_str(users[i].mitre_name)));
        json_object_object_add(juser, "canWriteSecrets", json_object_new_int(users[i].perms.canWriteSecrets));
        json_object_object_add(juser, "risk", json_object_new_int(users[i].risk));

        json_object_array_add(jarray, juser);
    }

    FILE *fp = open_private_output(filename);
    if (!fp) {
        perror("[ERROR] export open failed");
        json_object_put(jarray);
        return -1;
    }

    fprintf(fp, "%s\n", json_object_to_json_string_ext(jarray, JSON_C_TO_STRING_PRETTY));
    int write_failed = ferror(fp);
    if (fclose(fp) != 0) write_failed = 1;
    json_object_put(jarray);

    if (write_failed) {
        fprintf(stderr, "[ERROR] export write failed for %s\n", filename);
        return -1;
    }
    printf("[INFO] Exported %d users to %s (JSON)\n", count, filename);
    return 0;
}