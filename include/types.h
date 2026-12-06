// include/types.h
#ifndef TYPES_H
#define TYPES_H

// Active Directory / LDAP User representation
typedef struct {
    char *username;   // sAMAccountName or uid
    char *cn;         // Common Name
    char *dn;         // Distinguished Name
    char *mail;       // Email address
    char **memberOf;  // Group membership DNs
    int *group_rids;     // Per-group well-known RID (>0), look-alike (-1), unknown (0); may be NULL
    int memberOfCount;
    int primaryGroupID;  // Active Directory primary group RID, -1 when unknown
    int has_spn;      // servicePrincipalName is present
    int is_computer;  // Computer account evidence from objectClass/UAC
    unsigned long user_account_control; // AD userAccountControl flags
    
    // Permission flags (1 = has permission, 0 = no permission)
    struct {
        int isAdmin;           // Domain Admin, Enterprise Admin, etc.
        int canResetPasswords; // Reset password permission
        int canModifyACLs;     // WriteDACL permission
        int canDelegateAuth;   // Can delegate authentication
        int hasServiceAcct;    // Service account privileges
        int isPrivileged;      // Any privileged group membership
        int canReadSecrets;    // Can read sensitive attributes
        int canWriteSecrets;   // Can write sensitive attributes
    } perms;
    
    int risk;              // Risk score (0-100)
    char *mitre_attack;    // Primary MITRE ATT&CK technique ID
    char *mitre_name;      // Human-readable MITRE technique name
} ADUser;

// Analyze permissions from collected group memberships and primaryGroupID
void analyze_user_permissions(ADUser *user);

// Join group DNs for human-readable or CSV output; caller frees the result
char *ADUser_memberOf_join(const ADUser *user, const char *delimiter);

// Free a single ADUser's dynamically allocated fields
void ADUser_free(ADUser *user);

// Free an array of ADUser structs and the array itself
void ADUser_list_free(ADUser *users, int count);

#endif