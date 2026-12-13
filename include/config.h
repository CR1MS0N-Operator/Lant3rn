#define ACLGUARD_VERSION "2.0.0"
#define ACLGUARD_CODENAME "Purple"

#ifndef CONFIG_H
#define CONFIG_H

// Configuration structure for LDAP connection
typedef struct {
    char *ldap_uri;        // LDAP server URI
    char *bind_dn;         // Bind DN for authentication
    char *bind_pw;         // Bind password
    char *base_dn;         // Base DN for searches
    char *ldap_tls_ca_file;  // Optional CA certificate file for LDAP TLS
} Config;

// Environment variable names
#define ENV_LDAP_URI         "ACLGUARD_LDAP_URI"
#define ENV_BIND_DN          "ACLGUARD_BIND_DN"
#define ENV_BIND_PW          "ACLGUARD_BIND_PW"
#define ENV_BASE_DN          "ACLGUARD_BASE_DN"
#define ENV_LDAP_TLS_CA_FILE "ACLGUARD_LDAP_TLS_CA_FILE"

// Default values
#define DEFAULT_LDAP_URI         ""
#define DEFAULT_BIND_DN          ""
#define DEFAULT_BIND_PW          ""
#define DEFAULT_BASE_DN          ""
#define DEFAULT_LDAP_TLS_CA_FILE ""

// Function declarations
void Config_free(Config *config);
void load_env_config(Config *config);

#endif // CONFIG_H
