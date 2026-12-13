// Exercise the actual CLI and libldap against a loopback-only listener.
#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <ldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum { TLS_HANDSHAKE = 0x16 };

static void check_transport(const char *scheme, const char *allow, int expected) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    assert(listener >= 0);
    assert(bind(listener, (struct sockaddr *)&addr, len) == 0);
    assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
    assert(listen(listener, 1) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(listener);
        char uri[128];
        snprintf(uri, sizeof(uri), "%s://127.0.0.1:%u", scheme, (unsigned)ntohs(addr.sin_port));
        setenv("LDAPNOINIT", "1", 1);
        setenv("ACLGUARD_LDAP_URI", uri, 1);
        setenv("ACLGUARD_BIND_DN", "cn=test", 1);
        setenv("ACLGUARD_BIND_PW", "synthetic", 1);
        setenv("ACLGUARD_BASE_DN", "dc=example", 1);
        if (allow) setenv("ACLGUARD_ALLOW_CLEARTEXT", allow, 1);
        else unsetenv("ACLGUARD_ALLOW_CLEARTEXT");
        execl("./aclguard", "aclguard", "status", "--json", (char *)NULL);
        _exit(127);
    }

    alarm(5);
    int client = accept(listener, NULL, NULL);
    assert(client >= 0);
    close(listener);
    unsigned char header[6];
    assert(recv(client, header, sizeof(header), MSG_WAITALL) == sizeof(header));
    if (expected == TLS_HANDSHAKE) {
        assert(header[0] == TLS_HANDSHAKE);
    } else {
        // Short LDAPMessage: SEQUENCE, length, INTEGER, 1, message ID, operation.
        assert(header[0] == 0x30 && header[5] == expected);
        if (expected == LDAP_REQ_EXTENDED) {
            const char oid[] = LDAP_EXOP_START_TLS;
            unsigned char body[sizeof(oid) + 2];
            assert(header[1] == sizeof(body) + 4);
            assert(recv(client, body, sizeof(body), MSG_WAITALL) == sizeof(body));
            assert(memcmp(body + 3, oid, sizeof(oid) - 1) == 0);
            // Reject StartTLS with unavailable. Only Unbind or EOF may follow.
            unsigned char reject[] = {0x30, 12, 2, 1, header[4], LDAP_RES_EXTENDED,
                                      7, 10, 1, LDAP_UNAVAILABLE, 4, 0, 4, 0};
            assert(send(client, reject, sizeof(reject), 0) == sizeof(reject));
            ssize_t n = recv(client, header, sizeof(header), MSG_WAITALL);
            assert(n == 0 || (n == sizeof(header) && header[5] == LDAP_REQ_UNBIND));
        }
    }
    close(client);
    int status;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 1);
    alarm(0);
}

int main(void) {
    check_transport("ldap", NULL, LDAP_REQ_EXTENDED);
    check_transport("LDAP", NULL, LDAP_REQ_EXTENDED);
    check_transport("LDAP", "true", LDAP_REQ_EXTENDED);
    check_transport("LdAp", "10", LDAP_REQ_EXTENDED);
    check_transport("LDAP", "1", LDAP_REQ_BIND);
    check_transport("ldaps", NULL, TLS_HANDSHAKE);
    check_transport("LdApS", "1", TLS_HANDSHAKE);
    puts("LDAP transport tests passed");
    return 0;
}
