// Copyright (C) 2026 James Hickman
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#define LDAP_DEPRECATED 1

#include "ldap_authenticator.h"
#include "tenant_role_policy.h"
#include "utils.h"  // For logging functions
#include <iostream>
#include <algorithm>
#include <stdexcept>
#include <cctype>
#include <ldap.h>

namespace webdav {

LDAPAuthenticator::LDAPAuthenticator(
    const std::string& ldap_endpoint,
    const std::string& ldap_domain,
    const std::string& bind_dn,
    const std::string& bind_password,
    const std::string& tenant_base,
    const std::string& user_base,
    const std::string& replica_endpoint,
    double failover_cooldown_s)
    : ldap_endpoint_(ldap_endpoint),
      ldap_domain_(ldap_domain),
      bind_dn_(bind_dn),
      bind_password_(bind_password),
      // NEVER the directory root — see tenant_role_policy.h. The old default
      // turned every tenant-scoped search into a whole-directory one.
      tenant_base_(tenant_base.empty()
                       ? fileengine::tenant_roles::defaultTenantBase(ldap_domain)
                       : tenant_base),
      user_base_(user_base.empty() ? ldap_domain : user_base),
      replica_endpoint_(replica_endpoint),
      breaker_(failover_cooldown_s) {
}

LDAPAuthenticator::~LDAPAuthenticator() {
}

// Escape a value for safe interpolation into an RFC 4515 LDAP search filter,
// preventing filter injection (e.g. a username of "*" or "admin)(uid=*").
// Mirrors the http_bridge implementation. (Security review C3.)
static std::string escapeLdapFilterValue(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        switch (c) {
            case '*':  out += "\\2a"; break;
            case '(':  out += "\\28"; break;
            case ')':  out += "\\29"; break;
            case '\\': out += "\\5c"; break;
            case '\0': out += "\\00"; break;
            default:   out += c;
        }
    }
    return out;
}

UserInfo LDAPAuthenticator::authenticateUser(const std::string& username, const std::string& password) {
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Starting authentication for user: " + username);

    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to connect to LDAP server");
        return { "", "", {}, "", false };
    }

    // First, try to bind with the user's credentials
    std::string user_dn;
    LDAPMessage* result = nullptr;

    // Search for the user's DN
    std::string search_filter = "(uid=" + escapeLdapFilterValue(username) + ")";
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Searching for user with base: " + user_base_ + " and filter: " + search_filter);

    int ldap_result = ldap_search_s(
        ld,
        user_base_.c_str(),  // Use the configured user base
        LDAP_SCOPE_SUBTREE,
        search_filter.c_str(),
        nullptr,
        false,
        &result
    );

    if (ldap_result != LDAP_SUCCESS) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: LDAP search failed: " + std::string(ldap_err2string(ldap_result)));
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Search base: " + user_base_ + ", Filter: " + search_filter);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    int count = ldap_count_entries(ld, result);
    if (count != 1) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: User not found or multiple entries found (count: " + std::to_string(count) + ")");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    LDAPMessage* entry = ldap_first_entry(ld, result);
    if (!entry) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to get LDAP entry");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    char* dn = ldap_get_dn(ld, entry);
    if (!dn) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to get DN");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    user_dn = std::string(dn);
    ldap_memfree(dn);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Found user DN: " + user_dn);

    // Reject empty passwords BEFORE binding: an LDAP simple bind with a valid DN
    // and a zero-length password is an *unauthenticated bind* that most servers
    // answer with LDAP_SUCCESS — an auth bypass. (Security review C2.)
    if (password.empty()) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: rejecting empty password (unauthenticated-bind guard)");
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }

    // Now try to bind with the user's DN and provided password
    struct berval cred;
    cred.bv_val = const_cast<char*>(password.c_str());
    cred.bv_len = password.length();

    ldap_result = ldap_sasl_bind_s(
        ld,
        user_dn.c_str(),
        LDAP_SASL_SIMPLE,
        &cred,
        nullptr,
        nullptr,
        nullptr
    );

    if (ldap_result != LDAP_SUCCESS) {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: User authentication failed: " + std::string(ldap_err2string(ldap_result)));
        ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }
    webdav::debugLog("LDAPAuthenticator::authenticateUser: User password authentication successful");

    // Authentication successful, now get user info
    // We need to search for the user again to get their roles
    UserInfo user_info;
    user_info.dn = user_dn;
    user_info.user_id = username;
    user_info.tenant = extractTenantFromUserDN(user_dn);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Extracting roles for user from groups...");

    // Perform group search with admin credentials to ensure proper permissions
    // The user connection may not have permission to search for group memberships
    LDAP* admin_ld = connectToLDAP();  // Connect with admin credentials
    if (admin_ld) {
        user_info.roles = extractRolesFromGroups(admin_ld, user_dn);  // Extract roles from groups
        ldap_unbind_ext_s(admin_ld, nullptr, nullptr);  // Clean up admin connection
    } else {
        webdav::errorLog("LDAPAuthenticator::authenticateUser: Failed to create admin connection for role extraction, assigning default 'users' role");
        user_info.roles.push_back("users");  // Fallback to default role
    }

    user_info.authenticated = true;

    webdav::debugLog("LDAPAuthenticator::authenticateUser: User authenticated: " + username + " with " + std::to_string(user_info.roles.size()) + " roles");
    for (size_t i = 0; i < user_info.roles.size(); ++i) {
        webdav::debugLog("LDAPAuthenticator::authenticateUser:   Role " + std::to_string(i+1) + ": " + user_info.roles[i]);
    }

    ldap_msgfree(result);
    ldap_unbind_ext_s(ld, nullptr, nullptr);
    webdav::debugLog("LDAPAuthenticator::authenticateUser: Completed authentication for user: " + username);
    return user_info;
}

UserInfo LDAPAuthenticator::lookupUser(const std::string& username, const std::string& tenant) {
    // Roles WITHOUT a password bind: the credential (a key:secret, §15) is verified
    // elsewhere; here we only resolve the uid's DN + group-membership roles via the
    // service connection. Mirrors authenticateUser's search + role extraction, minus
    // the user-bind.
    //
    // A tenant is REQUIRED. extractRolesFromGroups with no tenant searches the
    // whole of ou=tenants and returns the union of every tenant's groups; that
    // is never a valid answer for a request, which always acts in one tenant.
    // The request path always passes one (host-derived, "default" fallback,
    // verified against the credential) — this makes it impossible to forget.
    if (tenant.empty()) {
        webdav::errorLog("LDAPAuthenticator::lookupUser: refusing a role lookup with no tenant for " +
                         username);
        return { "", "", {}, "", false };
    }
    std::lock_guard<std::mutex> lock(ldap_mutex_);
    LDAP* ld = connectToLDAP();
    if (!ld) {
        webdav::errorLog("LDAPAuthenticator::lookupUser: failed to connect to LDAP");
        return { "", "", {}, "", false };
    }
    std::string search_filter = "(uid=" + escapeLdapFilterValue(username) + ")";
    LDAPMessage* result = nullptr;
    int rc = ldap_search_s(ld, user_base_.c_str(), LDAP_SCOPE_SUBTREE,
                           search_filter.c_str(), nullptr, false, &result);
    if (rc != LDAP_SUCCESS || ldap_count_entries(ld, result) != 1) {
        webdav::errorLog("LDAPAuthenticator::lookupUser: user not found: " + username);
        if (result) ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }
    LDAPMessage* entry = ldap_first_entry(ld, result);
    char* dn = entry ? ldap_get_dn(ld, entry) : nullptr;
    if (!dn) {
        if (result) ldap_msgfree(result);
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return { "", "", {}, "", false };
    }
    std::string user_dn(dn);
    ldap_memfree(dn);

    UserInfo info;
    info.dn = user_dn;
    info.user_id = username;
    info.roles = extractRolesFromGroups(ld, user_dn, tenant);
    info.tenant = "";              // host-driven by the caller
    info.authenticated = true;     // the uid exists; the secret was verified upstream
    ldap_msgfree(result);
    ldap_unbind_ext_s(ld, nullptr, nullptr);
    return info;
}

LDAP* LDAPAuthenticator::connectToLDAP() {
    // No replica configured -> master only (unchanged behavior).
    if (replica_endpoint_.empty()) {
        return connectToEndpoint(ldap_endpoint_);
    }
    // Master-preferred with read-only replica fallback (REPLICATION_FAILOVER.md).
    // breaker_ is accessed under ldap_mutex_ (held by the public callers).
    if (breaker_.shouldTryPrimary()) {
        LDAP* ld = connectToEndpoint(ldap_endpoint_);
        if (ld) {
            breaker_.reset();
            return ld;
        }
        breaker_.trip();
        std::cerr << "LDAP master unreachable; failing over to read-only replica: "
                  << replica_endpoint_ << std::endl;
    }
    return connectToEndpoint(replica_endpoint_);
}

LDAP* LDAPAuthenticator::connectToEndpoint(const std::string& endpoint) {
    LDAP* ld = nullptr;
    int version = LDAP_VERSION3;

    int rc = ldap_initialize(&ld, endpoint.c_str());
    if (rc != LDAP_SUCCESS) {
        std::cerr << "Failed to initialize LDAP connection: " << ldap_err2string(rc) << std::endl;
        return nullptr;
    }

    ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version);

    // Bind with service account
    struct berval cred;
    cred.bv_val = const_cast<char*>(bind_password_.c_str());
    cred.bv_len = bind_password_.length();

    rc = ldap_sasl_bind_s(
        ld,
        bind_dn_.c_str(),
        LDAP_SASL_SIMPLE,
        &cred,
        nullptr,
        nullptr,
        nullptr
    );

    if (rc != LDAP_SUCCESS) {
        std::cerr << "Failed to bind to LDAP server: " << ldap_err2string(rc) << std::endl;
        ldap_unbind_ext_s(ld, nullptr, nullptr);
        return nullptr;
    }

    return ld;
}

UserInfo LDAPAuthenticator::searchUser(LDAP* ld, const std::string& username) {
    std::string search_filter = "(uid=" + escapeLdapFilterValue(username) + ")";
    LDAPMessage* result = nullptr;

    std::cout << "[DEBUG] Searching for user with base: " << user_base_ << " and filter: " << search_filter << std::endl;

    int ldap_result = ldap_search_s(
        ld,
        user_base_.c_str(),  // Use the configured user base
        LDAP_SCOPE_SUBTREE,
        search_filter.c_str(),
        nullptr,
        false,
        &result
    );

    if (ldap_result != LDAP_SUCCESS) {
        std::cerr << "[ERROR] User search failed: " << ldap_err2string(ldap_result) << std::endl;
        std::cerr << "[ERROR] Search base: " << user_base_ << ", Filter: " << search_filter << std::endl;
        return { "", "", {}, "", false };
    }

    int count = ldap_count_entries(ld, result);
    if (count != 1) {
        std::cerr << "[ERROR] User not found or multiple entries found (count: " << count << ")" << std::endl;
        ldap_msgfree(result);
        return { "", "", {}, "", false };
    }

    LDAPMessage* entry = ldap_first_entry(ld, result);
    if (!entry) {
        std::cerr << "[ERROR] Failed to get LDAP entry" << std::endl;
        ldap_msgfree(result);
        return { "", "", {}, "", false };
    }

    char* dn = ldap_get_dn(ld, entry);
    if (!dn) {
        std::cerr << "[ERROR] Failed to get DN" << std::endl;
        ldap_msgfree(result);
        return { "", "", {}, "", false };
    }

    UserInfo user_info;
    user_info.dn = std::string(dn);
    user_info.user_id = username;
    user_info.tenant = extractTenantFromUserDN(user_info.dn);

    std::cout << "[DEBUG] Found user: " << user_info.user_id << " with DN: " << user_info.dn << std::endl;
    std::cout << "[DEBUG] Extracting roles for user from groups..." << std::endl;

    // Extract roles from groups the user belongs to
    user_info.roles = extractRolesFromGroups(ld, user_info.dn);
    user_info.authenticated = false; // Will be set by caller

    ldap_memfree(dn);
    ldap_msgfree(result);

    std::cout << "[DEBUG] User roles extracted: " << user_info.roles.size() << " roles" << std::endl;
    for (size_t i = 0; i < user_info.roles.size(); ++i) {
        std::cout << "[DEBUG]   Role " << i+1 << ": " << user_info.roles[i] << std::endl;
    }

    return user_info;
}

std::string LDAPAuthenticator::extractTenantFromUserDN(const std::string& user_dn) {
    // Example: if user DN is "uid=john,ou=users,ou=tenant1,dc=example,dc=com"
    // we want to extract "tenant1" from the ou=tenant1 part
    
    size_t pos = user_dn.find(",ou=");
    if (pos != std::string::npos) {
        pos += 4; // Skip ",ou="
        size_t end_pos = user_dn.find(",", pos);
        if (end_pos != std::string::npos) {
            std::string org_unit = user_dn.substr(pos, end_pos - pos);
            
            // If the org unit contains a hyphen, only take the part before it
            size_t hyphen_pos = org_unit.find("-");
            if (hyphen_pos != std::string::npos) {
                return org_unit.substr(0, hyphen_pos);
            }
            
            return org_unit;
        }
    }
    
    // Default to empty tenant if not found
    return "";
}

std::string LDAPAuthenticator::tenantRoleBase(const std::string& tenant,
                                              const std::string& tenant_base) {
    if (tenant.empty() || tenant_base.empty()) return "";
    return "ou=" + escapeDnValue(tenant) + "," + tenant_base;
}

std::string LDAPAuthenticator::escapeDnValue(const std::string& value) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        const bool special = c == ',' || c == '+' || c == '"' || c == '\\' || c == '<' || c == '>' ||
                             c == ';' || c == '=' || (i == 0 && (c == '#' || c == ' ')) ||
                             (i + 1 == value.size() && c == ' ');
        if (c < 0x20 || c == 0x7F) {
            out += '\\';
            out += hex[c >> 4];
            out += hex[c & 0xF];
        } else if (special) {
            out += '\\';
            out += static_cast<char>(c);
        } else {
            out += static_cast<char>(c);
        }
    }
    return out;
}

// Group -> core role, applied on EVERY way out of extractRolesFromGroups.
//
// The core grants admin of the caller's own tenant (root-level create, ACL/role
// admin, permission bypass) to `tenant_admin`, whose bypass cannot cross
// tenants (security review H2); the directory holds the `administrators` GROUP.
// The mapping used to sit only at the end of the function, and the
// tenant-scoped branch — the one every key:secret session takes, since roles
// are resolved within the tenant the credential is bound to — returned early
// and skipped it. Tenant admins on WebDAV then reached the core with no admin
// role at all. The global `system_admin` is NOT granted here, and no tenant
// group confers it either (below).
//
// Reserved names are stripped FIRST (PLAN_security_and_function_gaps.md S1,
// the rule shared with http_bridge and ldap_manager's tenant_access.py):
// system_* in any case or spacing — §6.2's second layer, since the search is
// scoped by directory LAYOUT and layout is configuration — plus tenant_admin,
// erasure_admin and accountability_reader, which a tenant group can only
// forge. Then the alias, so the DERIVED tenant_admin survives. Idempotent, so
// it is also re-applied over a role-cache hit.
std::vector<std::string> finishTenantRoles(std::vector<std::string> roles) {
    for (const auto& r : roles) {
        if (fileengine::tenant_roles::isReservedDirectoryRole(r))
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: stripped reserved role '" +
                             r + "' — a tenant's directory cannot confer it");
    }
    roles = fileengine::tenant_roles::stripReservedDirectoryRoles(roles);
    if (std::find(roles.begin(), roles.end(), "administrators") != roles.end() &&
        std::find(roles.begin(), roles.end(), "tenant_admin") == roles.end()) {
        roles.push_back("tenant_admin");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: mapped 'administrators' group -> 'tenant_admin' role");
    }
    return roles;
}

std::vector<std::string> LDAPAuthenticator::extractRolesFromGroups(LDAP* ld,
                                                                   const std::string& user_dn,
                                                                   const std::string& tenant) {
    std::vector<std::string> roles;

    // Search for groupOfNames entities the user belongs to
    // Using member attribute to find groups that contain this user
    std::string search_filter = "(&(objectClass=groupOfNames)(member=" + escapeLdapFilterValue(user_dn) + "))";
    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Starting group search for user: " + std::string(user_dn));
    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Tenant base: '" + tenant_base_ + "'");
    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: LDAP domain: '" + ldap_domain_ + "'");

    // Based on your information, the groups are under ou=default,ou=tenants,dc=rationalboxes,dc=com
    // So let's make sure we search there specifically
    std::vector<std::string> possible_bases;

    // With a tenant, the ONLY correct base is that tenant's ou. Role cns repeat
    // across tenants (`administrators`, `engineering`, `accounting` all exist
    // under more than one ou), so the widening fallbacks below return a union:
    // a user who is `administrators` in any tenant came back holding it here.
    // The credential is already bound to one tenant (ldap_manager verifies
    // key_id AND tenant), so the roles must be read from that tenant alone.
    const std::string scoped_base = tenantRoleBase(tenant, tenant_base_);
    if (!scoped_base.empty()) {
        const std::string& base = scoped_base;
        LDAPMessage* tres = nullptr;
        const int trc = ldap_search_s(ld, base.c_str(), LDAP_SCOPE_SUBTREE,
                                      search_filter.c_str(), nullptr, false, &tres);
        if (trc == LDAP_SUCCESS) {
            for (LDAPMessage* e = ldap_first_entry(ld, tres); e != nullptr;
                 e = ldap_next_entry(ld, e)) {
                berval** vals = ldap_get_values_len(ld, e, "cn");
                if (!vals) continue;
                if (vals[0]) {
                    std::string role(vals[0]->bv_val, vals[0]->bv_len);
                    std::transform(role.begin(), role.end(), role.begin(), ::tolower);
                    if (!role.empty() &&
                        std::find(roles.begin(), roles.end(), role) == roles.end()) {
                        roles.push_back(role);
                    }
                }
                ldap_value_free_len(vals);
            }
        } else {
            // Fail closed: no roles rather than a directory-wide fallback.
            webdav::warnLog("LDAPAuthenticator::extractRolesFromGroups: tenant-scoped "
                            "search failed for base '" + base + "' rc=" + std::to_string(trc));
        }
        if (tres) ldap_msgfree(tres);
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: tenant-scoped base '" +
                         base + "' yielded " + std::to_string(roles.size()) + " role(s)");
        return finishTenantRoles(std::move(roles));
    }

    // NO TENANT IN HAND, AND STILL NOT A DIRECTORY-WIDE SEARCH.
    //
    // The tenant-scoped branch above returns early and has been correct since
    // 1.9.17. This is the path taken when the caller has no tenant, and it used
    // to widen to the DIRECTORY ROOT, then ou=groups, ou=Group, ou=Roles,
    // ou=role, ou=tenants and ou=users — unioning every base rather than
    // stopping at the first that answered. Deployment-tier groups (system_*)
    // live outside ou=tenants precisely so they are not a tenant's business,
    // and this walked straight over them.
    //
    // One base: the tenant subtree. SUBTREE scope covers every ou=<tenant>
    // beneath it, which is what the widening list was reaching for by accident.
    const std::string scoped_all = fileengine::tenant_roles::roleSearchBase(tenant_base_, ldap_domain_);
    if (scoped_all.empty()) {
        webdav::warnLog("LDAPAuthenticator::extractRolesFromGroups: REFUSING to resolve roles — "
                        "tenant base is unset or equals the directory root ('" + tenant_base_ + "')");
        return roles;
    }
    possible_bases.push_back(scoped_all);

    LDAPMessage* result = nullptr;
    int ldap_result = LDAP_NO_SUCH_OBJECT; // Initialize to error state

    // Try each possible base until we find groups or exhaust options
    for (const std::string& search_base : possible_bases) {
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying search base: '" + search_base + "'");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Using search filter: '" + search_filter + "'");
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: About to call ldap_search_s with base: " + search_base + ", filter: " + search_filter);

        ldap_result = ldap_search_s(
            ld,
            search_base.c_str(),
            LDAP_SCOPE_SUBTREE,
            search_filter.c_str(),
            nullptr,
            false,
            &result
        );

        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: ldap_search_s returned: " + std::to_string(ldap_result) + ", result pointer: " + (result ? "valid" : "NULL"));

        if (ldap_result == LDAP_SUCCESS) {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Group search successful with base: " + search_base);

            // Count entries first to see how many were found
            int total_entries = ldap_count_entries(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total entries found in this base: " + std::to_string(total_entries));

            // Process all entries in this base
            int group_count = 0;
            LDAPMessage* entry = ldap_first_entry(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: ldap_first_entry returned: " + std::string(entry ? "valid entry" : "NULL"));

            while (entry != nullptr) {
                group_count++;
                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing entry " + std::to_string(group_count) + " in base " + search_base);

                // Get the DN of this entry for debugging
                char* entry_dn = ldap_get_dn(ld, entry);
                if (entry_dn) {
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Entry DN: " + std::string(entry_dn));
                    ldap_memfree(entry_dn);
                }

                BerElement* ber = nullptr;
                char* attr = ldap_first_attribute(ld, entry, &ber);
                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: First attribute: " + std::string(attr ? attr : "NULL"));

                // Look for various attributes that might contain the role name
                while (attr != nullptr) {
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing attribute: " + std::string(attr));

                    // Check for common role/group name attributes
                    if (strcmp(attr, "cn") == 0 || strcmp(attr, "ou") == 0 || strcmp(attr, "name") == 0 || strcmp(attr, "gid") == 0) {
                        berval** vals = ldap_get_values_len(ld, entry, attr);
                        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: ldap_get_values_len returned: " + std::string(vals ? "valid values" : "NULL"));

                        if (vals != nullptr) {
                            int val_count = 0;
                            for (int i = 0; vals[i] != nullptr; i++) {
                                val_count++;
                                std::string role_name(vals[i]->bv_val);
                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Value " + std::to_string(i) + " for attribute " + std::string(attr) + ": " + role_name);

                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Found group with role name: " + role_name);

                                // Convert to lowercase for consistency and add to roles
                                std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);
                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Transformed role name to lowercase: " + role_name);

                                // Only add if not already in the list to avoid duplicates
                                bool found = false;
                                for (const std::string& existing_role : roles) {
                                    if (existing_role == role_name) {
                                        found = true;
                                        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Role " + role_name + " already exists in roles list");
                                        break;
                                    }
                                }
                                if (!found) {
                                    roles.push_back(role_name);
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role: " + role_name + " to user, total roles now: " + std::to_string(roles.size()));
                                } else {
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Skipped duplicate role: " + role_name);
                                }
                            }
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processed " + std::to_string(val_count) + " values for attribute " + std::string(attr));
                            ldap_value_free_len(vals);
                        } else {
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: No values found for attribute: " + std::string(attr));
                        }
                    } else {
                        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Skipping attribute (not in target list): " + std::string(attr));
                    }

                    char* next_attr = ldap_next_attribute(ld, entry, ber);
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Next attribute: " + std::string(next_attr ? next_attr : "NULL"));
                    ldap_memfree(attr);
                    attr = next_attr;
                }

                if (ber != nullptr) {
                    ber_free(ber, 0);
                }

                LDAPMessage* next_entry = ldap_next_entry(ld, entry);
                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Next entry: " + std::string(next_entry ? "valid" : "NULL"));
                entry = next_entry;
            }

            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processed " + std::to_string(group_count) + " group(s) in base " + search_base);

            // Continue to other bases to collect all possible roles
            ldap_msgfree(result);
            result = nullptr; // Reset for next iteration
        } else {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Group search failed with base " + search_base + ": " + std::string(ldap_err2string(ldap_result)));
            if (result) {
                ldap_msgfree(result);
                result = nullptr;
            }
        }
    }

    // If we didn't find any roles from any base, try a broader search
    if (roles.empty()) {
        // Try searching with a more generic filter that might catch different group types
        std::string alt_search_filter = "(member=" + escapeLdapFilterValue(user_dn) + ")";
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying alternative search with filter: '" + alt_search_filter + "'");

        // Specifically try the known location again with the broader filter
        // The tenant subtree, not a hard-coded "default". This named ou=default
        // regardless of who was logging in, so a user in another tenant with no
        // roles of their own fell back into default's groups.
        std::string known_location = scoped_all;
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying known location: " + known_location);

        ldap_result = ldap_search_s(
            ld,
            known_location.c_str(),
            LDAP_SCOPE_SUBTREE,
            alt_search_filter.c_str(),
            nullptr,
            false,
            &result
        );

        if (ldap_result == LDAP_SUCCESS) {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search successful in known location: " + known_location);

            int total_entries = ldap_count_entries(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total entries found in alternative search: " + std::to_string(total_entries));

            int group_count = 0;
            LDAPMessage* entry = ldap_first_entry(ld, result);
            while (entry != nullptr) {
                group_count++;

                // Get the group DN to extract potential role name
                char* group_dn = ldap_get_dn(ld, entry);
                if (group_dn) {
                    std::string group_dn_str(group_dn);
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing group DN: " + group_dn_str);

                    // Try to extract role name from DN
                    size_t pos = group_dn_str.find("cn=");
                    if (pos != std::string::npos) {
                        pos += 3; // Skip "cn="
                        size_t end_pos = group_dn_str.find(",", pos);
                        if (end_pos == std::string::npos) {
                            end_pos = group_dn_str.length();
                        }
                        std::string role_name = group_dn_str.substr(pos, end_pos - pos);

                        std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                        // Only add if not already in the list
                        bool found = false;
                        for (const std::string& existing_role : roles) {
                            if (existing_role == role_name) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) {
                            roles.push_back(role_name);
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role from DN: " + role_name + " to user");
                        }
                    }

                    ldap_memfree(group_dn);
                }

                // Also check attributes as before
                BerElement* ber = nullptr;
                char* attr = ldap_first_attribute(ld, entry, &ber);
                while (attr != nullptr) {
                    if (strcmp(attr, "cn") == 0 || strcmp(attr, "ou") == 0 || strcmp(attr, "name") == 0 || strcmp(attr, "gid") == 0) {
                        berval** vals = ldap_get_values_len(ld, entry, attr);
                        if (vals != nullptr) {
                            for (int i = 0; vals[i] != nullptr; i++) {
                                std::string role_name(vals[i]->bv_val);

                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Found group with role name: " + role_name);

                                std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                                bool found = false;
                                for (const std::string& existing_role : roles) {
                                    if (existing_role == role_name) {
                                        found = true;
                                        break;
                                    }
                                }
                                if (!found) {
                                    roles.push_back(role_name);
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role: " + role_name + " to user");
                                }
                            }
                            ldap_value_free_len(vals);
                        }
                    }

                    char* next_attr = ldap_next_attribute(ld, entry, ber);
                    ldap_memfree(attr);
                    attr = next_attr;
                }

                if (ber != nullptr) {
                    ber_free(ber, 0);
                }

                entry = ldap_next_entry(ld, entry);
            }

            ldap_msgfree(result);
        } else {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search failed in known location: " + known_location + ", error: " + std::string(ldap_err2string(ldap_result)));
        }
    }

    // If still no roles found, try a different approach - maybe the groups have different objectClass
    if (roles.empty()) {
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: No roles found with groupOfNames, trying groupMembership/uniqueMember approach");

        // Extract username from user_dn (assuming format like "uid=username,ou=...")
        std::string extracted_username = user_dn;
        size_t uid_start = user_dn.find("uid=");
        if (uid_start != std::string::npos) {
            uid_start += 4; // Skip "uid="
            size_t uid_end = user_dn.find(",", uid_start);
            if (uid_end != std::string::npos) {
                extracted_username = user_dn.substr(uid_start, uid_end - uid_start);
            } else {
                extracted_username = user_dn.substr(uid_start);
            }
        }

        // Try searching for groups using member/uniqueMember attribute instead of member
        const std::string edn2 = escapeLdapFilterValue(user_dn);
        std::string alt_search_filter2 = "(|(member=" + edn2 + ")(uniqueMember=" + edn2 + ")(memberUid=" + escapeLdapFilterValue(extracted_username) + "))";
        std::string search_base2 = "ou=default,ou=tenants," + ldap_domain_;

        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Trying alternative filter: " + alt_search_filter2 + " in base: " + search_base2);

        ldap_result = ldap_search_s(
            ld,
            search_base2.c_str(),
            LDAP_SCOPE_SUBTREE,
            alt_search_filter2.c_str(),
            nullptr,
            false,
            &result
        );

        if (ldap_result == LDAP_SUCCESS) {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search 2 successful");

            int total_entries = ldap_count_entries(ld, result);
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total entries found in alternative search 2: " + std::to_string(total_entries));

            int group_count = 0;
            LDAPMessage* entry = ldap_first_entry(ld, result);
            while (entry != nullptr) {
                group_count++;

                // Get the group DN to extract potential role name
                char* group_dn = ldap_get_dn(ld, entry);
                if (group_dn) {
                    std::string group_dn_str(group_dn);
                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Processing group DN (alt2): " + group_dn_str);

                    // Try to extract role name from DN
                    size_t pos = group_dn_str.find("cn=");
                    if (pos != std::string::npos) {
                        pos += 3; // Skip "cn="
                        size_t end_pos = group_dn_str.find(",", pos);
                        if (end_pos == std::string::npos) {
                            end_pos = group_dn_str.length();
                        }
                        std::string role_name = group_dn_str.substr(pos, end_pos - pos);

                        std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                        // Only add if not already in the list
                        bool found = false;
                        for (const std::string& existing_role : roles) {
                            if (existing_role == role_name) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) {
                            roles.push_back(role_name);
                            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role from DN (alt2): " + role_name + " to user");
                        }
                    }

                    ldap_memfree(group_dn);
                }

                // Also check attributes
                BerElement* ber = nullptr;
                char* attr = ldap_first_attribute(ld, entry, &ber);
                while (attr != nullptr) {
                    if (strcmp(attr, "cn") == 0 || strcmp(attr, "ou") == 0 || strcmp(attr, "name") == 0 || strcmp(attr, "gid") == 0) {
                        berval** vals = ldap_get_values_len(ld, entry, attr);
                        if (vals != nullptr) {
                            for (int i = 0; vals[i] != nullptr; i++) {
                                std::string role_name(vals[i]->bv_val);

                                webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Found group with role name (alt2): " + role_name);

                                std::transform(role_name.begin(), role_name.end(), role_name.begin(), ::tolower);

                                bool found = false;
                                for (const std::string& existing_role : roles) {
                                    if (existing_role == role_name) {
                                        found = true;
                                        break;
                                    }
                                }
                                if (!found) {
                                    roles.push_back(role_name);
                                    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Assigned role (alt2): " + role_name + " to user");
                                }
                            }
                            ldap_value_free_len(vals);
                        }
                    }

                    char* next_attr = ldap_next_attribute(ld, entry, ber);
                    ldap_memfree(attr);
                    attr = next_attr;
                }

                if (ber != nullptr) {
                    ber_free(ber, 0);
                }

                entry = ldap_next_entry(ld, entry);
            }

            ldap_msgfree(result);
        } else {
            webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Alternative search 2 also failed: " + std::string(ldap_err2string(ldap_result)));
        }
    }

    webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups: Total processed groups for user " + user_dn + ", found " + std::to_string(roles.size()) + " roles");
    for (size_t i = 0; i < roles.size(); ++i) {
        webdav::debugLog("LDAPAuthenticator::extractRolesFromGroups:   Role " + std::to_string(i+1) + ": " + roles[i]);
    }

    // If no specific roles found, assign default 'users' role
    if (roles.empty()) {
        roles.push_back("users");
    }

    return finishTenantRoles(std::move(roles));
}

} // namespace webdav