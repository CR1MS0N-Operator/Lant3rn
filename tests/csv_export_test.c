#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "export.h"

static char *read_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    long size;
    char *contents;

    if (!fp) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (size = ftell(fp)) < 0 ||
        fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }

    contents = malloc((size_t)size + 1);
    if (!contents) {
        fclose(fp);
        return NULL;
    }
    if (fread(contents, 1, (size_t)size, fp) != (size_t)size) {
        free(contents);
        fclose(fp);
        return NULL;
    }
    contents[size] = '\0';
    fclose(fp);
    return contents;
}

int main(void) {
    char path[] = "/tmp/lant3rn_csv_export_test_XXXXXX";
    int fd = mkstemp(path);
    char *groups[] = {
        "CN=Domain Admins,OU=Groups,DC=example,DC=com",
        "CN=Evil \"Quoted\"\nGroup,DC=example,DC=com",
    };
    ADUser user = {
        .username = "  +operator",
        .cn = "=1+1",
        .dn = "CN=operator,DC=example,DC=com",
        .mail = "@attacker.example",
        .memberOf = groups,
        .memberOfCount = 2,
        .primaryGroupID = -1,
        .perms = {
            .isAdmin = 1,
            .canResetPasswords = 0,
            .canModifyACLs = 1,
            .canDelegateAuth = 0,
            .hasServiceAcct = 1,
            .canReadSecrets = 0,
            .canWriteSecrets = 1,
        },
        .risk = 87,
        .mitre_attack = "T1078.002",
        .mitre_name = "Valid Accounts",
    };
    const char *expected =
        "Username,CN,Email,Groups,IsAdmin,CanResetPass,CanModifyACL,CanDelegate,HasServiceAcct,CanReadSecrets,CanWriteSecrets,Risk,MITRE_Attack_ID,MITRE_Attack_Name\n"
        "\"'  +operator\",\"'=1+1\",\"'@attacker.example\",\"CN=Domain Admins,OU=Groups,DC=example,DC=com;CN=Evil \"\"Quoted\"\"\nGroup,DC=example,DC=com\",1,0,1,0,1,0,1,87,\"T1078.002\",\"Valid Accounts\"\n";
    char *actual;
    int failed = 0;

    if (fd < 0) {
        perror("mkstemp");
        return 1;
    }
    close(fd);
    if (chmod(path, 0644) != 0) {
        perror("chmod");
        unlink(path);
        return 1;
    }

    if (export_to_csv(path, &user, 1) != 0) {
        fprintf(stderr, "CSV export failed\n");
        failed = 1;
    }
    actual = read_file(path);
    if (!actual) {
        fprintf(stderr, "failed to read exported CSV\n");
        failed = 1;
    } else if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "unexpected CSV output:\n%s\n", actual);
        failed = 1;
    }

    struct stat st;
    if (stat(path, &st) != 0) {
        perror("stat");
        failed = 1;
    } else if ((st.st_mode & 0777) != 0600) {
        fprintf(stderr, "exported CSV is not owner-only: mode %03o\n", st.st_mode & 0777);
        failed = 1;
    }

    char linkpath[] = "/tmp/lant3rn_csv_export_link_XXXXXX";
    int linkfd = mkstemp(linkpath);
    if (linkfd < 0) {
        perror("mkstemp link");
        failed = 1;
    } else {
        close(linkfd);
        unlink(linkpath);
        if (symlink(path, linkpath) != 0) {
            perror("symlink");
            failed = 1;
        } else {
            if (export_to_csv(linkpath, &user, 1) == 0) {
                fprintf(stderr, "CSV export followed an output symlink\n");
                failed = 1;
            }
            unlink(linkpath);
        }
    }

    free(actual);
    unlink(path);
    return failed;
}
