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

#ifndef LDAP_AUTHENTICATOR_H
#define LDAP_AUTHENTICATOR_H

#include <ldap.h>
#include <string>
#include <vector>
#include <memory>
#include <mutex>

#include "circuit_breaker.h"

namespace webdav {

struct UserInfo {
    std::string dn;              // Distinguished Name
    std::string user_id;         // User ID
    std::vector<std::string> roles;  // User roles
    std::string tenant;          // User's tenant
    bool authenticated;          // Whether authentication was successful
};

class LDAPAuthenticator {
public:
    LDAPAuthenticator(
        const std::string& ldap_endpoint,
        const std::string& ldap_domain,
        const std::string& bind_dn,
        const std::string& bind_password,
        const std::string& tenant_base = "",
        const std::string& user_base = "",
        // Read-only replica directory for disconnect fault tolerance
        // (REPLICATION_FAILOVER.md). Empty disables failover.
        const std::string& replica_endpoint = "",
        double failover_cooldown_s = 30.0
    );

    ~LDAPAuthenticator();
    
    // Authenticate user with username and password
    UserInfo authenticateUser(const std::string& username, const std::string& password);

    // Resolve a user's roles WITHOUT a password bind (for key:secret auth, §15):
    // a service-bind search by uid + group-membership role extraction. `authenticated`
    // is true iff the uid exists in the directory. Tenant is host-driven by the
    // caller and passed in so roles are resolved WITHIN it; the returned
    // UserInfo::tenant is still left empty (the caller owns it).
    UserInfo lookupUser(const std::string& username, const std::string& tenant = "");

    
    // Where one tenant's groups live: `ou=<tenant>,<tenant_base>`. Empty when
    // either part is missing, which the caller treats as "no tenant-scoped
    // search is possible" rather than falling back to a directory-wide one.
    static std::string tenantRoleBase(const std::string& tenant,
                                      const std::string& tenant_base);

    // RFC 4514 escaping of an attribute VALUE for an RDN (`ou=<value>`): the
    // DN specials `,+"\<>;=`, a leading '#' or space, a trailing space, NUL and
    // other control bytes. tenantRoleBase runs the tenant through this, so no
    // tenant string can add, end or re-scope an RDN.
    static std::string escapeDnValue(const std::string& value);

private:
    std::string ldap_endpoint_;
    std::string ldap_domain_;
    std::string bind_dn_;
    std::string bind_password_;
    std::string tenant_base_;
    std::string user_base_;
    std::string replica_endpoint_;       // empty => failover disabled
    CircuitBreaker breaker_;             // master availability (guarded by ldap_mutex_)

    mutable std::mutex ldap_mutex_;  // Protect LDAP operations

    // Connect to the master, or fail over to the read-only replica when the master
    // is unreachable (master-only when no replica is configured).
    LDAP* connectToLDAP();

    // Bind a service connection to a specific endpoint; nullptr on failure.
    LDAP* connectToEndpoint(const std::string& endpoint);
    
    // Helper function to search for a user
    UserInfo searchUser(LDAP* ld, const std::string& username);
    
    // Helper function to extract tenant from user's DN
    std::string extractTenantFromUserDN(const std::string& user_dn);
    
    // Helper function to extract roles from user's group memberships
    // Roles held by `user_dn`. With a tenant, ONLY that tenant's ou is searched:
    // role cns repeat across tenants, so a directory-wide search returns a union
    // and a user who is `administrators` in one tenant looks like one everywhere.
    std::vector<std::string> extractRolesFromGroups(LDAP* ld, const std::string& user_dn,
                                                    const std::string& tenant = "");
};

// The last step of role resolution, applied on every way out of
// LDAPAuthenticator::extractRolesFromGroups: maps the `administrators` group to
// the core's `tenant_admin` role and strips deployment-tier (system_*) groups.
// Exposed for the unit tests; see the definition for why it is one function.
std::vector<std::string> finishTenantRoles(std::vector<std::string> roles);

} // namespace webdav

#endif // LDAP_AUTHENTICATOR_H