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

// Hermetic unit tests for PathResolver::resolvePath — the path->UID resolution
// that every WebDAV verb depends on. resolvePath walks the tree via the gRPC
// ListDirectory RPC (matching each segment by name) and caches resolved
// prefixes; it needs no database. We mock GRPCClientWrapper's listDirectory so
// the whole test runs offline with a scripted directory tree.
#include <cstdlib>
#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <utility>
#include "../include/path_resolver.h"
#include "../include/grpc_client_wrapper.h"

using ::testing::_;
using ::testing::Invoke;
using ::testing::Return;
using namespace webdav;

namespace {

fileengine_rpc::ListDirectoryResponse listing(
    std::initializer_list<std::pair<const char*, const char*>> entries) {
    fileengine_rpc::ListDirectoryResponse resp;
    resp.set_success(true);
    for (const auto& entry : entries) {
        auto* e = resp.add_entries();
        e->set_name(entry.first);
        e->set_uid(entry.second);
    }
    return resp;
}

fileengine_rpc::AuthenticationContext auth(const std::string& tenant = "default") {
    fileengine_rpc::AuthenticationContext a;
    a.set_user("tester");
    a.set_tenant(tenant);
    a.add_roles("users");
    return a;
}

// Overrides only the RPCs resolvePath uses (listDirectory for the walk, stat for
// the cache-hit verify path).
class MockGrpc : public GRPCClientWrapper {
public:
    MockGrpc() : GRPCClientWrapper("localhost:50051") {}
    MOCK_METHOD(fileengine_rpc::ListDirectoryResponse, listDirectory,
                (const fileengine_rpc::ListDirectoryRequest&), (override));
    MOCK_METHOD(fileengine_rpc::StatResponse, stat,
                (const fileengine_rpc::StatRequest&), (override));
};

}  // namespace

class PathResolverTest : public ::testing::Test {
protected:
    void SetUp() override {
        grpc_ = std::make_shared<MockGrpc>();
        resolver_ = std::make_unique<PathResolver>(grpc_);
    }
    std::shared_ptr<MockGrpc> grpc_;
    std::unique_ptr<PathResolver> resolver_;
};

TEST_F(PathResolverTest, RootResolvesToEmptyUid) {
    // No RPC needed for the root.
    auto r = resolver_->resolvePath("/", auth());
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(*r, "");
}

TEST_F(PathResolverTest, ResolvesByWalkingTheTree) {
    // Scripted tree:  / -> {MyDocuments=uid-md, Test1=uid-t1};  uid-md -> {Report.txt=uid-rep}
    EXPECT_CALL(*grpc_, listDirectory(_)).WillRepeatedly(Invoke(
        [](const fileengine_rpc::ListDirectoryRequest& req) {
            if (req.uid().empty())     return listing({{"MyDocuments", "uid-md"}, {"Test1", "uid-t1"}});
            if (req.uid() == "uid-md") return listing({{"Report.txt", "uid-rep"}});
            return listing({});
        }));

    EXPECT_EQ(resolver_->resolvePath("/MyDocuments", auth()).value_or("<none>"), "uid-md");
    EXPECT_EQ(resolver_->resolvePath("/Test1", auth()).value_or("<none>"), "uid-t1");
    EXPECT_EQ(resolver_->resolvePath("/MyDocuments/Report.txt", auth()).value_or("<none>"), "uid-rep");
}

TEST_F(PathResolverTest, MissingSegmentReturnsNullopt) {
    EXPECT_CALL(*grpc_, listDirectory(_)).WillRepeatedly(Invoke(
        [](const fileengine_rpc::ListDirectoryRequest& req) {
            if (req.uid().empty()) return listing({{"MyDocuments", "uid-md"}});
            return listing({});  // uid-md has no children
        }));

    EXPECT_FALSE(resolver_->resolvePath("/Nope", auth()).has_value());
    EXPECT_FALSE(resolver_->resolvePath("/MyDocuments/missing.txt", auth()).has_value());
}

TEST_F(PathResolverTest, ListDirectoryFailureReturnsNullopt) {
    fileengine_rpc::ListDirectoryResponse fail;
    fail.set_success(false);
    fail.set_error("permission denied");
    EXPECT_CALL(*grpc_, listDirectory(_)).WillRepeatedly(Return(fail));

    EXPECT_FALSE(resolver_->resolvePath("/anything", auth()).has_value());
}

// Added by the mutation run (W15 survived): every listing above had siblings of
// different lengths, so matching a segment by LENGTH instead of name passed.
TEST_F(PathResolverTest, ASegmentMatchesOnlyTheSiblingWithExactlyThatName) {
    EXPECT_CALL(*grpc_, listDirectory(_)).WillRepeatedly(Invoke(
        [](const fileengine_rpc::ListDirectoryRequest& req) {
            if (req.uid().empty()) return listing({{"Dacs", "uid-dacs"}, {"Docs", "uid-docs"}, {"docs", "uid-lower"}});
            return listing({});
        }));
    EXPECT_EQ(resolver_->resolvePath("/Docs", auth()).value_or("<none>"), "uid-docs");
    EXPECT_EQ(resolver_->resolvePath("/docs", auth("other")).value_or("<none>"), "uid-lower");
    EXPECT_FALSE(resolver_->resolvePath("/Dics", auth("third")).has_value());
    EXPECT_FALSE(resolver_->resolvePath("/..", auth("fourth")).has_value()) << "'..' is a name, never traversal";
}

// Added by the mutation run (W14 survived): the verify-on-hit name check was
// never exercised. A node renamed by another client (or deleted and its uid
// reused) must not keep answering for the old path.
TEST_F(PathResolverTest, ACachedEntryWhoseNodeWasRenamedIsReResolved) {
    int lists = 0;
    std::string rootChildName = "Report.txt";
    EXPECT_CALL(*grpc_, listDirectory(_)).WillRepeatedly(Invoke(
        [&](const fileengine_rpc::ListDirectoryRequest& req) {
            ++lists;
            if (req.uid().empty()) {
                if (rootChildName == "Report.txt") return listing({{"Report.txt", "uid-old"}});
                return listing({{"Renamed.txt", "uid-old"}, {"Report.txt", "uid-new"}});
            }
            return listing({});
        }));
    EXPECT_CALL(*grpc_, stat(_)).WillRepeatedly(Invoke(
        [&](const fileengine_rpc::StatRequest& req) {
            fileengine_rpc::StatResponse r;
            r.set_success(true);
            r.mutable_info()->set_uid(req.uid());
            r.mutable_info()->set_name(req.uid() == "uid-old" ? (rootChildName == "Report.txt" ? "Report.txt" : "Renamed.txt")
                                                              : "Report.txt");
            return r;
        }));
    ASSERT_EQ(resolver_->resolvePath("/Report.txt", auth()).value_or("<none>"), "uid-old");
    const int afterFirst = lists;
    // Unchanged: a verified cache hit, no new listing.
    EXPECT_EQ(resolver_->resolvePath("/Report.txt", auth()).value_or("<none>"), "uid-old");
    EXPECT_EQ(lists, afterFirst);
    // Someone renames it and creates a new Report.txt in its place.
    rootChildName = "Renamed.txt";
    EXPECT_EQ(resolver_->resolvePath("/Report.txt", auth()).value_or("<none>"), "uid-new")
        << "the stale cache entry answered for a node that is no longer at this path";
    EXPECT_GT(lists, afterFirst);
}

TEST_F(PathResolverTest, RemovingASubtreeDropsEverythingCachedBelowItAndNothingBeside) {
    resolver_->createPathMapping("/a", "uid-a", "default");
    resolver_->createPathMapping("/a/b", "uid-b", "default");
    resolver_->createPathMapping("/a/b/c.txt", "uid-c", "default");
    resolver_->createPathMapping("/ab", "uid-ab", "default");          // a sibling sharing the prefix
    resolver_->createPathMapping("/a/b", "uid-other-tenant", "other");  // another tenant's same path
    resolver_->removePathSubtree("/a/", "default");
    EXPECT_EQ(resolver_->resolvePathToUUID("/a", "default"), "");
    EXPECT_EQ(resolver_->resolvePathToUUID("/a/b", "default"), "");
    EXPECT_EQ(resolver_->resolvePathToUUID("/a/b/c.txt", "default"), "");
    EXPECT_EQ(resolver_->resolvePathToUUID("/ab", "default"), "uid-ab");
    EXPECT_EQ(resolver_->resolvePathToUUID("/a/b", "other"), "uid-other-tenant");
    EXPECT_EQ(resolver_->resolveUUIDToPath("uid-c", "default"), "");
    resolver_->removePathSubtree("/", "default");                      // never the whole cache
    EXPECT_EQ(resolver_->resolvePathToUUID("/ab", "default"), "uid-ab");
}

// The path cache had no ceiling: every path any client ever resolved, in every
// tenant, stayed in memory for the life of the process.
TEST(PathResolverBounds, TheCacheKeepsAtMostItsCapAndDropsTheLeastRecentlyUsed) {
    auto grpc = std::make_shared<MockGrpc>();
    PathResolver r(grpc, 50);
    for (int i = 0; i < 500; ++i)
        r.createPathMapping("/f" + std::to_string(i), "uid-" + std::to_string(i), "acme");
    EXPECT_LE(r.size(), 50u);
    EXPECT_EQ(r.resolvePathToUUID("/f499", "acme"), "uid-499");
    EXPECT_EQ(r.resolvePathToUUID("/f0", "acme"), "");
    EXPECT_EQ(r.resolveUUIDToPath("uid-0", "acme"), "");      // the inverse went with it
    EXPECT_EQ(r.resolveUUIDToPath("uid-499", "acme"), "/f499");
}

TEST(PathResolverBounds, AVerifiedHitKeepsAnEntryAlive) {
    auto grpc = std::make_shared<MockGrpc>();
    PathResolver r(grpc, 20);
    r.createPathMapping("/hot", "uid-hot", "default");
    fileengine_rpc::StatResponse st;
    st.set_success(true);
    st.mutable_info()->set_name("hot");
    EXPECT_CALL(*grpc, stat(::testing::_)).WillRepeatedly(::testing::Return(st));
    for (int i = 0; i < 100; ++i) {
        r.createPathMapping("/cold" + std::to_string(i), "c" + std::to_string(i), "default");
        ASSERT_EQ(r.resolvePath("/hot", auth()).value_or("<none>"), "uid-hot");
    }
    EXPECT_LE(r.size(), 20u);
    EXPECT_EQ(r.resolvePathToUUID("/hot", "default"), "uid-hot");
}

TEST(PathResolverBounds, AMovedOrReplacedUidLeavesNoStaleInverse) {
    auto grpc = std::make_shared<MockGrpc>();
    PathResolver r(grpc, 100);
    const std::size_t base = r.size();               // the root mappings
    r.createPathMapping("/a.txt", "uid-1", "t");
    r.createPathMapping("/b.txt", "uid-1", "t");     // moved
    EXPECT_EQ(r.resolvePathToUUID("/a.txt", "t"), "");
    EXPECT_EQ(r.resolveUUIDToPath("uid-1", "t"), "/b.txt");
    r.createPathMapping("/b.txt", "uid-2", "t");     // overwritten with a new uid
    EXPECT_EQ(r.resolveUUIDToPath("uid-1", "t"), "");
    EXPECT_EQ(r.resolveUUIDToPath("uid-2", "t"), "/b.txt");
    EXPECT_EQ(r.size(), base + 1);
}

TEST(PathResolverBounds, TheCapComesFromTheEnvironmentAndIsClamped) {
    setenv("WEBDAV_PATH_CACHE_MAX", "5", 1);
    EXPECT_EQ(PathResolver::maxEntriesFromEnv(), 16u);
    setenv("WEBDAV_PATH_CACHE_MAX", "abc", 1);
    EXPECT_EQ(PathResolver::maxEntriesFromEnv(), 20000u);
    unsetenv("WEBDAV_PATH_CACHE_MAX");
    EXPECT_EQ(PathResolver::maxEntriesFromEnv(), 20000u);
}
