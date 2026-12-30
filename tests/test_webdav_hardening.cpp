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

// The key:secret verification cache, with ldap_manager's verify and the clock
// replaced. A suspension (PLAN_security_and_function_gaps.md, Phase 2 §1)
// purges the person's credentials; what this door owes it is that a purged
// credential stops within WEBDAV_CRED_VERIFY_CACHE_TTL_SECONDS — and that the
// cache never answers for a tenant the credential was not verified for.

#include <gtest/gtest.h>

#include <cstdlib>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

#include "webdav_hardening.h"

using webdav::HardeningConfig;
using webdav::WebdavHardening;

namespace {

struct FakeLdapManager {
    // (key_id, secret, tenant) triples ldap_manager would accept.
    std::set<std::tuple<std::string, std::string, std::string>> valid;
    int calls = 0;

    WebdavHardening::RemoteVerify verify() {
        return [this](const std::string& k, const std::string& s, const std::string& t,
                      const std::string&, std::string& uid) {
            ++calls;
            if (!valid.count({k, s, t})) return false;
            uid = "throwaway@rationalboxes.com";
            return true;
        };
    }
};

struct FakeClock {
    long now = 1000000;
    WebdavHardening::Clock clock() { return [this] { return now; }; }
};

HardeningConfig cfg(int ttl = 60) {
    HardeningConfig c;
    c.verify_cache_ttl = ttl;
    return c;
}

}  // namespace

TEST(WebdavCredentialCache, AVerifiedCredentialIsCached) {
    FakeLdapManager lm; FakeClock clk;
    lm.valid.insert({"fesk_1", "fesks_1", "default"});
    WebdavHardening h(cfg(), lm.verify(), clk.clock());
    std::string uid;
    ASSERT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
    EXPECT_EQ(uid, "throwaway@rationalboxes.com");
    ASSERT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
    EXPECT_EQ(lm.calls, 1);
}

TEST(WebdavCredentialCache, ARevokedCredentialStopsWithinTheTtl) {
    // The suspend path purges the credential in ldap_manager. A cache hit must
    // not extend the entry, or a busy client would keep it alive indefinitely.
    FakeLdapManager lm; FakeClock clk;
    lm.valid.insert({"fesk_1", "fesks_1", "default"});
    WebdavHardening h(cfg(60), lm.verify(), clk.clock());
    std::string uid;
    ASSERT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
    lm.valid.clear();                             // suspended: credential purged
    clk.now += 30;
    EXPECT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));  // cached
    clk.now += 29;
    EXPECT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));  // still < ttl
    clk.now += 1;                                 // exactly ttl after the verify
    EXPECT_FALSE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
}

TEST(WebdavCredentialCache, TheCacheIsBoundToTheTenantItWasVerifiedFor) {
    // ldap_manager binds a key to ONE tenant. A cache keyed on key+secret alone
    // answered for any Host: verified once on acme's host, the same key was then
    // accepted on default's — ldap_manager never asked.
    FakeLdapManager lm; FakeClock clk;
    lm.valid.insert({"fesk_1", "fesks_1", "acme"});
    WebdavHardening h(cfg(), lm.verify(), clk.clock());
    std::string uid;
    ASSERT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "acme", "", uid));
    EXPECT_FALSE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
    EXPECT_EQ(lm.calls, 2);
}

TEST(WebdavCredentialCache, ARefusalIsNotCached) {
    FakeLdapManager lm; FakeClock clk;
    WebdavHardening h(cfg(), lm.verify(), clk.clock());
    std::string uid;
    EXPECT_FALSE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
    lm.valid.insert({"fesk_1", "fesks_1", "default"});
    EXPECT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
}

TEST(WebdavCredentialCache, ZeroTtlAsksEveryTime) {
    FakeLdapManager lm; FakeClock clk;
    lm.valid.insert({"fesk_1", "fesks_1", "default"});
    WebdavHardening h(cfg(0), lm.verify(), clk.clock());
    std::string uid;
    ASSERT_TRUE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
    lm.valid.clear();
    EXPECT_FALSE(h.verifyCredential("fesk_1", "fesks_1", "default", "", uid));
}

// The cache had no ceiling: every distinct verified key (and every tenant it was
// used on) stayed in memory until the same key came back after expiry.
TEST(WebdavCredentialCache, TheCacheNeverHoldsMoreThanItsCap) {
    FakeLdapManager lm; FakeClock clk;
    HardeningConfig c = cfg(60);
    c.verify_cache_max = 100;
    for (int i = 0; i < 1000; ++i)
        lm.valid.insert({"fesk_" + std::to_string(i), "s", "default"});
    WebdavHardening h(c, lm.verify(), clk.clock());
    std::string uid;
    for (int i = 0; i < 1000; ++i) {
        clk.now += 1;
        ASSERT_TRUE(h.verifyCredential("fesk_" + std::to_string(i), "s", "default", "", uid));
        ASSERT_LE(h.verifyCacheSize(), 100u);
    }
    // The newest is still served from the cache.
    const int before = lm.calls;
    ASSERT_TRUE(h.verifyCredential("fesk_999", "s", "default", "", uid));
    EXPECT_EQ(lm.calls, before);
}

TEST(WebdavCredentialCache, ExpiredEntriesAreSweptBeforeLiveOnesGo) {
    FakeLdapManager lm; FakeClock clk;
    HardeningConfig c = cfg(60);
    c.verify_cache_max = 20;
    for (int i = 0; i < 40; ++i)
        lm.valid.insert({"k" + std::to_string(i), "s", "default"});
    WebdavHardening h(c, lm.verify(), clk.clock());
    std::string uid;
    for (int i = 0; i < 19; ++i) ASSERT_TRUE(h.verifyCredential("k" + std::to_string(i), "s", "default", "", uid));
    clk.now += 61;                                // all 19 expire
    ASSERT_TRUE(h.verifyCredential("k19", "s", "default", "", uid));   // 20th: not full yet
    ASSERT_TRUE(h.verifyCredential("k20", "s", "default", "", uid));   // full: sweep the expired
    EXPECT_EQ(h.verifyCacheSize(), 2u);
    const int before = lm.calls;
    ASSERT_TRUE(h.verifyCredential("k19", "s", "default", "", uid));
    EXPECT_EQ(lm.calls, before);                  // a live entry survived the sweep
}

TEST(WebdavCredentialCache, ConfigCapIsClamped) {
    setenv("WEBDAV_CRED_VERIFY_CACHE_MAX", "3", 1);
    EXPECT_EQ(HardeningConfig::fromEnv().verify_cache_max, 16);
    setenv("WEBDAV_CRED_VERIFY_CACHE_MAX", "nonsense", 1);
    EXPECT_EQ(HardeningConfig::fromEnv().verify_cache_max, 4096);
    unsetenv("WEBDAV_CRED_VERIFY_CACHE_MAX");
    EXPECT_EQ(HardeningConfig::fromEnv().verify_cache_max, 4096);
}

// A non-numeric integer setting used to throw a bare "stoi" naming neither the
// key nor the value (and "60s" silently read as 60). It now names both.
TEST(WebdavHardeningConfig, NonNumericIntegerNamesTheKey) {
    for (const char* key : {"WEBDAV_CRED_VERIFY_CACHE_TTL_SECONDS", "WEBDAV_ROLE_CACHE_TTL_SECONDS",
                            "WEBDAV_SESSION_IP6_PREFIX", "FILEENGINE_REDIS_PORT", "FILEENGINE_REDIS_DB"}) {
        for (const char* bad : {"sixty", "60s", "99999999999999"}) {
            setenv(key, bad, 1);
            try {
                (void)HardeningConfig::fromEnv();
                ADD_FAILURE() << key << "=" << bad << " was accepted";
            } catch (const std::invalid_argument& e) {
                const std::string what = e.what();
                EXPECT_NE(what.find(key), std::string::npos) << what;
                EXPECT_NE(what.find(bad), std::string::npos) << what;
            }
        }
        unsetenv(key);
    }
    setenv("WEBDAV_ROLE_CACHE_TTL_SECONDS", " 120 ", 1);
    EXPECT_EQ(HardeningConfig::fromEnv().role_cache_ttl, 120);
    unsetenv("WEBDAV_ROLE_CACHE_TTL_SECONDS");
    EXPECT_EQ(HardeningConfig::fromEnv().role_cache_ttl, 300);
}

// A malformed CIDR in either list refuses startup, naming the key and entry:
// a lenient read used to widen the LAN exemption to every address.
TEST(WebdavHardeningConfig, MalformedCidrRefusesStartup) {
    for (const char* key : {"WEBDAV_IP_BIND_TRUSTED_CIDRS", "FILEENGINE_TRUSTED_PROXIES"}) {
        for (const char* bad : {"10.0.0.0/4294967296", "10.0.0.0/0x8", "10.0.0.0/33", "fd00::/129", "lan"}) {
            setenv(key, (std::string("127.0.0.1, ") + bad).c_str(), 1);
            try {
                (void)HardeningConfig::fromEnv();
                ADD_FAILURE() << key << "=" << bad << " was accepted";
            } catch (const std::invalid_argument& e) {
                const std::string what = e.what();
                EXPECT_NE(what.find(key), std::string::npos) << what;
                EXPECT_NE(what.find(bad), std::string::npos) << what;
            }
        }
        setenv(key, "127.0.0.1, 10.0.0.0/8 ,fd00::/8", 1);
        EXPECT_EQ(key == std::string("FILEENGINE_TRUSTED_PROXIES") ? HardeningConfig::fromEnv().trusted_proxies.size()
                                                                   : HardeningConfig::fromEnv().trusted_cidrs.size(),
                  3u);
        unsetenv(key);
    }
}

TEST(WebdavTenantMembership, NoRolesInTheTenantIsNoAccess) {
    // Membership in a tenant IS holding a role there (the suspend contract's
    // "not a member" is exactly "no role there"). A role-less identity reaching
    // the core would be handed read-by-default; within the verify-cache window
    // after a suspension that is precisely who arrives.
    EXPECT_FALSE(webdav::rolesAdmitTenant({}));
    EXPECT_TRUE(webdav::rolesAdmitTenant({"users"}));
}

// ── the origin gate (§14), hermetic branches ────────────────────────────────
// Added by the mutation run (W07, W08 survived): nothing exercised gate() at all.
// Redis is pointed at an unreachable port, so the session branch always sees
// "redis unavailable" — the case whose default (fail CLOSED) matters most.
namespace {
HardeningConfig gateCfg(std::vector<std::string> lan, bool failOpen) {
    HardeningConfig c;
    c.gate_enabled = true;
    c.trusted_cidrs = std::move(lan);
    c.fail_open = failOpen;
    c.redis_host = "127.0.0.1";
    c.redis_port = 1;   // nothing listens: the session lookup cannot succeed
    return c;
}
}  // namespace

TEST(WebdavSessionGate, RedisUnavailableFailsClosedByDefault) {
    WebdavHardening h(gateCfg({}, false), nullptr);
    std::string via;
    EXPECT_EQ(h.gate("acme", "alice", "203.0.113.9", via), webdav::GateDecision::Deny);
    EXPECT_EQ(via, "redis_unavailable");
}

TEST(WebdavSessionGate, FailOpenIsAnExplicitOptIn) {
    WebdavHardening h(gateCfg({}, true), nullptr);
    std::string via;
    EXPECT_EQ(h.gate("acme", "alice", "203.0.113.9", via), webdav::GateDecision::Allow);
    EXPECT_EQ(via, "redis_unavailable");
}

TEST(WebdavSessionGate, OnlyAnAddressInsideTheLanCidrsIsExempt) {
    WebdavHardening h(gateCfg({"10.0.0.0/8", "192.168.1.0/24"}, false), nullptr);
    std::string via;
    EXPECT_EQ(h.gate("acme", "alice", "10.1.2.3", via), webdav::GateDecision::Allow);
    EXPECT_EQ(via, "trusted_cidr");
    EXPECT_EQ(h.gate("acme", "alice", "192.168.1.77", via), webdav::GateDecision::Allow);
    // Outside every configured CIDR: no exemption, and Redis is down -> Deny.
    for (const std::string ip : {"203.0.113.9", "192.168.2.1", "11.0.0.1", "", "garbage"}) {
        EXPECT_EQ(h.gate("acme", "alice", ip, via), webdav::GateDecision::Deny) << ip;
        EXPECT_NE(via, "trusted_cidr") << ip;
    }
}
