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

#ifndef PATH_RESOLVER_H
#define PATH_RESOLVER_H

#include <string>
#include <cstddef>
#include <list>
#include <unordered_map>
#include <memory>
#include <mutex>
#include <optional>

#include "grpc_client_wrapper.h"

namespace webdav {

class PathResolver {
public:
    // The cache keeps at most `max_entries` paths (all tenants together) and
    // drops the least recently used beyond that. 0 = WEBDAV_PATH_CACHE_MAX from
    // the environment (default 20000). Eviction is always safe: every reader in
    // the request path goes through resolvePath, which re-walks on a miss.
    explicit PathResolver(std::shared_ptr<GRPCClientWrapper> grpc_client,
                          std::size_t max_entries = 0);

    // Paths cached now, and the ceiling (for tests and the metrics endpoint).
    std::size_t size() const;
    std::size_t maxEntries() const { return max_entries_; }
    static std::size_t maxEntriesFromEnv();

    // Resolve a path to a node UID, walking the tree from the root via gRPC
    // ListDirectory when the in-memory cache misses (using the request's auth
    // context for ACL evaluation). Successfully resolved prefixes are cached.
    // Returns:
    //   std::nullopt   - a path segment does not exist (caller should 404/409)
    //   ""             - the root collection
    //   <uuid>         - the resolved node
    // Prefer this over the cache-only resolvePathToUUID: a cache miss there
    // returns "" which is indistinguishable from the root, silently listing the
    // root for any not-yet-cached or non-existent path.
    std::optional<std::string> resolvePath(const std::string& path,
                                           const fileengine_rpc::AuthenticationContext& auth);

    // Resolve a path to a UUID from the in-memory cache only ("" if absent/root).
    std::string resolvePathToUUID(const std::string& path, const std::string& tenant);

    // Resolve a UUID to a path
    std::string resolveUUIDToPath(const std::string& uuid, const std::string& tenant);

    // Create a new path-to-UUID mapping
    bool createPathMapping(const std::string& path, const std::string& uuid, const std::string& tenant);

    // Remove a path-to-UUID mapping
    bool removePathMapping(const std::string& path, const std::string& tenant);

    // Remove `path` and every cached path below it ("/a" drops "/a/b", "/a/b/c",
    // never "/ab"). For DELETE, an overwrite, and the source of a MOVE.
    void removePathSubtree(const std::string& path, const std::string& tenant);

    // Check if a path exists
    bool pathExists(const std::string& path, const std::string& tenant);

    // Get parent UUID from a path
    std::string getParentUUID(const std::string& path, const std::string& tenant);

private:
    std::shared_ptr<GRPCClientWrapper> grpc_client_;

    // In-memory path cache, least recently used first in lru_. Every entry in
    // path_to_uuid_map_ has exactly one node in lru_; uuid_to_path_map_ is its
    // inverse and is kept in step, so neither can outgrow max_entries_.
    struct PathEntry { std::string uuid; std::list<std::string>::iterator lru; };
    std::unordered_map<std::string, PathEntry> path_to_uuid_map_;   // tenant:path -> uuid
    std::unordered_map<std::string, std::string> uuid_to_path_map_; // tenant:uuid -> path
    std::list<std::string> lru_;                                    // tenant:path keys, oldest first
    std::size_t max_entries_;
    mutable std::mutex mutex_;

    // All three take mutex_ already held.
    void touchLocked(std::unordered_map<std::string, PathEntry>::iterator it);
    void eraseLocked(std::unordered_map<std::string, PathEntry>::iterator it,
                     const std::string& tenant);
    void evictLocked();

    // Helper function to get tenant-specific cache key
    std::string getCacheKey(const std::string& path, const std::string& tenant);
};

} // namespace webdav

#endif // PATH_RESOLVER_H