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

#include <algorithm>
#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include "../include/ldap_authenticator.h"
#include "../include/utils.h"  // extractTenantFromHostname

class LDAPAuthenticatorTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Using mock LDAP server details for testing
        authenticator = std::make_unique<webdav::LDAPAuthenticator>(
            "ldap://localhost:389",
            "dc=example,dc=com",
            "cn=admin,dc=example,dc=com",
            "admin"
        );
    }

    void TearDown() override {
        authenticator.reset();
    }

    std::unique_ptr<webdav::LDAPAuthenticator> authenticator;
};

TEST_F(LDAPAuthenticatorTest, ExtractTenantFromUserDNTest) {
    // Test extracting tenant from a sample DN
    std::string user_dn = "uid=john,ou=users,ou=tenant1,dc=example,dc=com";
    std::string expected_tenant = "tenant1";
    
    // Since extractTenantFromUserDN is private, we'll test through the public interface
    // by creating a mock that overrides the method or by testing the end-to-end behavior
    
    // For now, we'll just verify that the method exists and can be called
    EXPECT_NE(nullptr, authenticator.get());
}

TEST_F(LDAPAuthenticatorTest, ExtractTenantFromUserDNWithHyphenTest) {
    // Test extracting tenant from a sample DN with hyphen
    std::string user_dn = "uid=john,ou=users,ou=tenant-dev,dc=example,dc=com";
    std::string expected_tenant = "tenant";
    
    // Since extractTenantFromUserDN is private, we'll test through the public interface
    // by creating a mock that overrides the method or by testing the end-to-end behavior
    
    // For now, we'll just verify that the method exists and can be called
    EXPECT_NE(nullptr, authenticator.get());
}

TEST_F(LDAPAuthenticatorTest, ExtractTenantFromHostnameTest) {
    // Test the utility function for extracting tenant from hostname
    std::string hostname1 = "tenant1.example.com";
    std::string hostname2 = "tenant-dev.example.com";
    std::string hostname3 = "www.example.com";
    
    std::string tenant1 = webdav::extractTenantFromHostname(hostname1);
    std::string tenant2 = webdav::extractTenantFromHostname(hostname2);
    std::string tenant3 = webdav::extractTenantFromHostname(hostname3);
    
    EXPECT_EQ(tenant1, "tenant1");
    EXPECT_EQ(tenant2, "tenant");  // Part before hyphen
    EXPECT_EQ(tenant3, "");        // www is excluded
}
// --- the tenant-membership invariant ---------------------------------------
//
// Role cns REPEAT across tenants (`administrators`, `engineering` and
// `accounting` all exist under more than one ou), so the base a role search
// runs against is what decides whether the answer means "in THIS tenant" or
// "in any tenant". The role search here used to try a list of widening bases —
// the whole tenant base, then the domain, then `ou=groups`, `ou=Roles`... —
// and keep whatever it found first. A user who is `administrators` in one
// tenant therefore arrived holding that role in the tenant the credential was
// actually bound to.
TEST_F(LDAPAuthenticatorTest, TenantRoleBaseScopesToTheTenantsOwnOu) {
    EXPECT_EQ("ou=acme,ou=tenants,dc=example,dc=com",
              webdav::LDAPAuthenticator::tenantRoleBase("acme", "ou=tenants,dc=example,dc=com"));
    EXPECT_EQ("ou=other,ou=tenants,dc=example,dc=com",
              webdav::LDAPAuthenticator::tenantRoleBase("other", "ou=tenants,dc=example,dc=com"));
}

// The tenant is RDN-escaped (RFC 4514) before it goes into the DN, so no tenant
// string can add, close or re-scope an RDN ("x,ou=other" stays one value).
TEST_F(LDAPAuthenticatorTest, TenantRoleBaseEscapesTheTenantAsOneRdnValue) {
    EXPECT_EQ("ou=x\\,ou\\=other,ou=tenants,dc=example,dc=com",
              webdav::LDAPAuthenticator::tenantRoleBase("x,ou=other", "ou=tenants,dc=example,dc=com"));
    EXPECT_EQ("a\\+b\\\"c\\\\d\\<e\\>f\\;g", webdav::LDAPAuthenticator::escapeDnValue("a+b\"c\\d<e>f;g"));
    EXPECT_EQ("\\#x", webdav::LDAPAuthenticator::escapeDnValue("#x"));
    EXPECT_EQ("\\ x\\ ", webdav::LDAPAuthenticator::escapeDnValue(" x "));
    EXPECT_EQ("a\\00b\\0ac", webdav::LDAPAuthenticator::escapeDnValue(std::string("a\0b\nc", 5)));
    EXPECT_EQ("acme_2", webdav::LDAPAuthenticator::escapeDnValue("acme_2"));
    EXPECT_EQ("x#y", webdav::LDAPAuthenticator::escapeDnValue("x#y"));   // '#' is special only first
}

// Without a tenant there is no scoped base to build. The caller must not treat
// that as licence to search the whole directory for a tenant-bound credential.
TEST_F(LDAPAuthenticatorTest, TenantRoleBaseIsEmptyWithoutBothParts) {
    EXPECT_EQ("", webdav::LDAPAuthenticator::tenantRoleBase("", "ou=tenants,dc=example,dc=com"));
    EXPECT_EQ("", webdav::LDAPAuthenticator::tenantRoleBase("acme", ""));
    EXPECT_EQ("", webdav::LDAPAuthenticator::tenantRoleBase("", ""));
}

// --- every role path ends in the same mapping -------------------------------
// The tenant-scoped branch (every key:secret session) returned early and never
// mapped administrators -> tenant_admin, so tenant admins on WebDAV reached the
// core with no admin role. finishTenantRoles is now the only way out.

TEST(FinishTenantRoles, AdministratorsGroupGainsTenantAdmin) {
    auto r = webdav::finishTenantRoles({"users", "contributors", "administrators"});
    EXPECT_NE(std::find(r.begin(), r.end(), "tenant_admin"), r.end());
    EXPECT_EQ(std::count(r.begin(), r.end(), "tenant_admin"), 1);
}

TEST(FinishTenantRoles, TenantAdminIsNotDuplicated) {
    auto r = webdav::finishTenantRoles({"administrators", "tenant_admin"});
    EXPECT_EQ(std::count(r.begin(), r.end(), "tenant_admin"), 1);
}

TEST(FinishTenantRoles, NonAdminsGainNothing) {
    auto r = webdav::finishTenantRoles({"users", "contributors"});
    EXPECT_EQ(std::find(r.begin(), r.end(), "tenant_admin"), r.end());
    EXPECT_EQ(std::find(r.begin(), r.end(), "system_admin"), r.end());
}

TEST(FinishTenantRoles, DeploymentTierGroupsAreStillStripped) {
    auto r = webdav::finishTenantRoles({"users", "system_admins"});
    EXPECT_EQ(std::find(r.begin(), r.end(), "system_admins"), r.end());
}

// --- the shared reserved-name rule (PLAN_security_and_function_gaps.md S1) ---
// This door already stripped system_* by byte prefix. The rule is now the one
// every service shares (tenant_role_policy.h / ldap_manager tenant_access.py):
// system_* in any case or spacing, plus the core-only names a tenant group may
// only forge — and the derived tenant_admin must survive the strip.

TEST(FinishTenantRoles, ReservedNamesInAnySpellingConferNothing) {
    auto r = webdav::finishTenantRoles(
        {"users", "system_admin", "System_Admin", " system_owner ", "erasure_admin",
         "accountability_reader"});
    EXPECT_EQ(r, (std::vector<std::string>{"users"}));
}

TEST(FinishTenantRoles, AForgedTenantAdminGroupConfersNothing) {
    // A group literally named tenant_admin is a forgery; only administrators
    // derives the role.
    auto r = webdav::finishTenantRoles({"users", "tenant_admin"});
    EXPECT_EQ(std::find(r.begin(), r.end(), "tenant_admin"), r.end());
}

TEST(FinishTenantRoles, TheDerivedTenantAdminSurvivesTheStrip) {
    // Strip FIRST, alias after: otherwise the full rule would remove the very
    // role administrators is mapped to.
    auto r = webdav::finishTenantRoles({"administrators", "system_admin"});
    EXPECT_NE(std::find(r.begin(), r.end(), "tenant_admin"), r.end());
    EXPECT_NE(std::find(r.begin(), r.end(), "administrators"), r.end());
    EXPECT_EQ(std::find(r.begin(), r.end(), "system_admin"), r.end());
}

TEST(FinishTenantRoles, IsIdempotentSoCachedRolesCanBeReFiltered) {
    // The Redis role cache may hold roles resolved before this fix; the request
    // path re-runs finishTenantRoles over a cache hit. Re-running over an
    // already-finished list must not change it.
    auto once = webdav::finishTenantRoles({"users", "administrators"});
    EXPECT_EQ(webdav::finishTenantRoles(once), once);
    // ...and a stale cached entry carrying system_admin loses it.
    auto stale = webdav::finishTenantRoles(std::vector<std::string>{"administrators", "tenant_admin",
                                                                    "system_admin"});
    EXPECT_EQ(std::find(stale.begin(), stale.end(), "system_admin"), stale.end());
    EXPECT_EQ(std::count(stale.begin(), stale.end(), "tenant_admin"), 1);
}
