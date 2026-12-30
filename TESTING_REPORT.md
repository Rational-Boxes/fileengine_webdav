# webdav_bridge: test hardening report (short-circuits, mutation, fuzzing)

Branch `test/hardening-mutation-fuzz`, cut from local `main` (3ec4c77), 2026-12-30.
This branch changes only tests, test helpers and test config. Nothing under
`src/` or `include/` was modified (`git diff main -- src include` is empty).

## How to run

```sh
cd build && make -j4 && ctest -LE stress --output-on-failure  # hermetic suites + fuzz + known-bug pins
ctest -L known_bug                                          # the expected-failure pins only
FUZZ_ITERATIONS=1000 FUZZ_SEED=42 ./fuzz_tests              # a longer or different fuzz run
python3 tests/mutation/run_mutations.py [--list] [W03 W07]  # mutation harness (uses build/, -j4)
```

The fuzz targets print their seed and iteration count when they start. Every
failure message carries `FUZZ_SEED=<n> iteration=<i> input=<...>`. The default
seed is 20261230 and the default is 200 iterations per target.

`fuzz_tests` includes an in-process HTTP harness. It runs a real Poco
`HTTPServer` with the production `WebDAVRequestHandlerFactory` on an ephemeral
`127.0.0.1` port, inside the test process, and stops it when the test ends. The
gRPC target is `127.0.0.1:1`, the LDAP target is `ldap://127.0.0.1:1`, and the
credential verifier always refuses. So no core, LDAP, ldap_manager or Redis is
contacted, and no stack service is started.

`tests/test_fuzz.cpp` `#include`s `src/webdav_server.cpp` so it can reach the
anonymous-namespace response helpers (`hrefFor`, `xmlEscape`, `makeEtag`,
`httpDate`, `isoDate`). For that reason the `fuzz_tests` target does not compile
that file a second time.

## Counts

| | ctest entries (`-LE stress`) | gtest cases passed | expected-fail pins |
|---|---|---|---|
| Baseline (main) | 3/3 pass | 91 (webdav_tests 89, service_token_tests 2), plus failover_tests (not gtest) | 0 |
| After | 11/11 pass | 108 (webdav_tests 94, fuzz_tests 12, service_token_tests 2), plus failover_tests | 7 (`known_bug_*`, WILL_FAIL) |

`load_stress` (label `stress`) needs a running bridge and was not run.

## 1. Short-circuit review

| File:line (before) | Problem | Fix | Verified it can fail |
|---|---|---|---|
| `tests/test_failover.cpp` (whole file) | Every check was `assert()`, so it would pass vacuously under any `-DNDEBUG` build. This build dir has an empty build type, so it was latent here. It is the same file as http_bridge's, where it was live. | An unconditional `CHECK` macro counts failures and the program returns 1. Added an explicit cooldown-boundary block. | Old file with a deliberately wrong assertion built `-O3 -DNDEBUG`: printed OK, rc 0. New file: rc 1. |
| `test_webdav.sh` `assert_listing … absent` | The PROPFIND status was thrown away. A 401, 404 or 000 listing has no names in it, so every "absent" assertion passed when the PROPFIND itself failed. | `propfind` records `PROPFIND_CODE`, and `assert_listing` fails unless it is 207. | By reading. A failed PROPFIND now prints `FAIL PROPFIND … -> 401`. |
| `test_webdav.sh` "file with renditions is not a collection" | `grep -q '<D:collection/>'` absence passed on an empty or error body. | Requires `<D:multistatus` first. | By reading. |

Reviewed with no change needed: `tests/test_e2e_soft_delete.sh`, and all compiled gtest sources.
- `test_webdav_server.cpp`'s two `SUCCEED()` tests are honest about what they cover: construction wiring only.
- `tests/test_ldap_auth.cpp` is **not compiled by CMake**. It is a dead manual program whose asserts sit inside `if` branches. It was left alone and is listed under gaps.

## 2. Mutation testing

`tests/mutation/run_mutations.py` uses the same harness as http_bridge, with 19 cases. It
refuses dirty target files, runs one mutant at a time, always restores the original bytes,
and rebuilds the touched targets at the end.

| id | file | mutation | killing tests | first run | after |
|----|------|----------|---------------|-----------|-------|
| W01 | `include/client_ip.h` | an untrusted peer may choose its IP via XFF | `webdav_tests WebdavHardeningTest.*` | KILLED | KILLED |
| W02 | `include/client_ip.h` | left-most (spoofable) XFF hop wins | `webdav_tests WebdavHardeningTest.*` | KILLED | KILLED |
| W03 | `src/webdav_hardening.cpp` | verify cache keyed without the tenant | `webdav_tests WebdavCredentialCache.*` | KILLED | KILLED |
| W04 | `src/webdav_hardening.cpp` | cached verify honoured AT its expiry second | `webdav_tests WebdavCredentialCache.*` | KILLED | KILLED |
| W05 | `src/webdav_hardening.cpp` | `verify_cache_ttl > 0` → `>= 0` | `webdav_tests WebdavCredentialCache.*` | SURVIVED | SURVIVED: **equivalent** |
| W06 | `src/webdav_hardening.cpp` | drop the address-family check in `ipMatchesForSession` | `webdav_tests WebdavHardeningTest.*` | SURVIVED | SURVIVED: **equivalent** |
| W07 | `src/webdav_hardening.cpp` | Redis down opens the session gate | `WebdavSessionGate.*` | **SURVIVED** | KILLED |
| W08 | `src/webdav_hardening.cpp` | any configured LAN CIDR exempts every address | `WebdavSessionGate.*` | **SURVIVED** | KILLED |
| W09 | `include/webdav_hardening.h` | a role-less identity reaches the core | `WebdavTenantMembership.*` | KILLED | KILLED |
| W10 | `src/ldap_authenticator.cpp` | reserved roles not stripped | `FinishTenantRoles.*` | KILLED | KILLED |
| W11 | `src/utils.cpp` | `www` becomes a tenant | `ExtractTenantFromHostname.*` | KILLED | KILLED |
| W12 | `src/utils.cpp` | an IPv4 literal names a tenant | `ExtractTenantFromHostname.*` | KILLED | KILLED |
| W13 | `src/utils.cpp` | hrefs carry raw `#`, `%`, spaces | `EncodePath.*` | KILLED | KILLED |
| W14 | `src/path_resolver.cpp` | a renamed node's stale cache entry is trusted | `PathResolverTest.*` | **SURVIVED** | KILLED |
| W15 | `src/path_resolver.cpp` | segments match by length, not name | `PathResolverTest.*` | **SURVIVED** | KILLED |
| W16 | `src/path_resolver.cpp` | path cache cap off by one | `PathResolverBounds.*` | KILLED | KILLED |
| W17 | `include/tenant_state_policy.h` | a failed tenant-state lookup admits | `TenantStatePolicy.*` | KILLED | KILLED |
| W18 | `src/webdav_server.cpp` | `<` reflected raw into multistatus XML | `fuzz_tests Fuzz.XmlEscape*` | KILLED | KILLED |
| W19 | `src/webdav_server.cpp` | PROPFIND keeps a trailing slash (doubled-slash hrefs) | `webdav_tests *` | SURVIVED | SURVIVED: **gap** |

Result: 15 killed, 4 survived. Two of the survivors are equivalent and one is a known gap.

Equivalent mutants:
- **W05.** With TTL 0 the inserted entry expires at `now`, and a hit needs `expiry > now`, so it is never served. A negative TTL expires in the past. The only difference is a dead entry until the next sweep, which the cap bounds.
- **W06.** Mixed-family pairs still never match without the explicit check. `IPAddress::operator==` compares the family first. The IPv6 mask branch throws on an IPv4 operand, is caught, and falls back to string equality, which is false.

Gap:
- **W19.** The authenticated PROPFIND body has no hermetic test. It needs a fake core (gRPC `FileService`) and a fake LDAP role lookup, because the role cache is Redis-only and compiled out of test builds. Covered only by `test_webdav.sh` (not run).

Tests added for the killed survivors:
- `WebdavSessionGate.RedisUnavailableFailsClosedByDefault`, `.FailOpenIsAnExplicitOptIn`, `.OnlyAnAddressInsideTheLanCidrsIsExempt` (W07, W08). Before this, `gate()` had no test at all.
- `PathResolverTest.ASegmentMatchesOnlyTheSiblingWithExactlyThatName` (W15).
- `PathResolverTest.ACachedEntryWhoseNodeWasRenamedIsReResolved` (W14).

## 3. Fuzzing

`tests/test_fuzz.cpp` plus `tests/fuzz_support.h` (the same helper as http_bridge) use a
seeded `std::mt19937` and add no new dependency. They use the same hostile corpus:
- empty, 100k strings, NUL, invalid UTF-8, lone surrogates
- traversal plain and encoded, `%2e%2e`, absolute paths
- 2^63 and 2^64 as text, NaN and Infinity, deeply nested JSON
- homoglyphs, CRLF, `%zz`

| Target | Iterations (default) | Out-of-range classes | Result |
|---|---|---|---|
| `extractTenantFromHostname` | 200 | hostile corpus, ports, IPv6, uppercase, bare hosts | pass (structural). DN/control characters are pinned (bug 1). |
| `encodePath` (href) round-trip and alphabet | 200 | all bytes, `#`, `%`, `+`, NUL, separators | pass: only unreserved, `/` and `%XX`; `/` count preserved; `xmlEscape(href)` is the identity |
| `urlDecode` | 200 | hostile corpus | pass (never grows, never throws). Invalid escapes are pinned (bug 2). |
| `xmlEscape` (PROPFIND/PROPPATCH reflection) | 200 | markup, entities, CDATA closers | pass: no raw `<>"'`, every `&` starts an entity, round-trips. Control chars are pinned (bug 3). |
| `makeEtag`, `httpDate`, `isoDate` | 1000 | LONG_MIN/MAX, negative, 2^63-1 | pass inside Poco's range (0001–9999). Outside it, pinned (bug 5). |
| `PathResolver::resolvePath` vs an exact-name reference walk | 600 | `..`, `.`, `%2e%2e`, `//`, trailing `/`, homoglyphs, NUL, 100k names, 4 tenants | pass: never traverses, always matches the reference, cache never above its cap |
| `resolveClientIp` | 200 | spoofed XFF, untrusted peers, garbage hops | pass |
| `ipInCidr` / `ipInAnyCidr` | 200 | prefixes -1, 33, 129, 2^32-1, 20 digits, `8x`, NaN | pass. The 2^32+n wrap is pinned (bug 4). |
| `ipMatchesForSession` | 600 | prefixes INT_MIN, -1, 0, 129, 1000, INT_MAX; mapped IPv4; garbage | pass: reflexive, symmetric, family-strict, IPv4 exact |
| `WebdavHardening::verifyCredential` cache vs a reference model | 1000 | 100k secrets, NUL keys, case and space variants, tenant variants, clock jumps, revocations | pass: never answers for another triple, never past TTL |
| `finishTenantRoles` | 200 | `System_Admin`, padded spellings, forged `tenant_admin`, hostile names | pass: no reserved role survives, `tenant_admin` iff `administrators`, idempotent |
| Every verb, unauthenticated, over HTTP (in-process server) | 100 requests | 14 methods, hostile targets (bad escapes, traversal, 9k paths, NUL, overlong UTF-8), hostile Host, 10 Authorization shapes, Depth, Destination, XFF, hostile and XML bodies | pass: always an HTTP answer, nothing but OPTIONS succeeds, no `<D:href>` leaks, door still up. Two defects are pinned (bugs 6, 7). |

Also checked: 1,000 iterations under 14 seeds, all green.

## 4. Product bugs found (pinned, not fixed)

Each is a `DISABLED_KnownBug_*` gtest in `tests/test_fuzz.cpp`, run by a
`known_bug_<name>` ctest entry with `WILL_FAIL TRUE`. The entry flips to failing
when the bug is fixed.

1. **Tenant-from-host admits DN-special and control characters** (`src/utils.cpp`,
   `extractTenantFromHostname`). `x,ou=other.example.com` gives tenant `x,ou=other`,
   and that string is spliced unescaped into `ou=<tenant>,<base>`. NUL, space and
   uppercase pass through too. This is mitigated because ldap_manager verifies the
   credential against the same string first. But the doors disagree with each other:
   http_bridge accepts only plain `[a-z0-9_]` labels and reserves `login`.
2. **`urlDecode` invents bytes for invalid escapes** (`src/utils.cpp`). This is the same
   defect as in http_bridge, and latent here too: request paths go through `Poco::URI`.
3. **`xmlEscape` emits characters XML 1.0 forbids** (`src/webdav_server.cpp`). C0 controls
   other than TAB, LF and CR pass through. A stored name containing `\x01` or `\x1b`
   makes the parent folder's whole multistatus ill-formed.
4. **CIDR prefix wraps modulo 2^32** (`include/client_ip.h`). This is the same code as
   http_bridge, and worse here. `WEBDAV_IP_BIND_TRUSTED_CIDRS` is the LAN exemption from
   the session gate, so a typo'd `/4294967296` or `/0x8` exempts every address and
   silently disables the gate.
5. **Date formatters throw outside 4713 BC–9999 AD** (`src/webdav_server.cpp`,
   `httpDate`/`isoDate`). They throw `Poco::InvalidArgumentException`, and nothing in
   PROPFIND or GET catches it, so one node with an out-of-range timestamp breaks the
   listing of its folder. A millisecond value passed as seconds does not throw but
   renders year 554.
6. **A malformed percent-escape is a 500 to an anonymous client**
   (`src/webdav_server.cpp`). Found by the HTTP fuzz. Every handler builds
   `Poco::URI(request.getURI())` before it authenticates, and COPY/MOVE also build
   `Poco::URI(Destination)`. Poco throws `SyntaxException` on `/a%zz`, `/%` or `/a%2`.
   Nothing catches it, so Poco answers 500 and logs a server fault for what is a client
   error. It should be 400, or 401 with authentication first.
7. **`Authorization: Basic` with no credentials drops the connection**
   (`src/webdav_server.cpp`, `authenticateUser`). Found by the HTTP fuzz. After the
   `substr(0, 5) == "Basic"` test, `substr(6)` throws `std::out_of_range` on the
   five-character header. Poco trims header values, so `Basic ` is the same. The
   request gets no response at all and the socket just closes, on every authenticated
   verb, from any anonymous client. It should be a 401. The process survives (the
   fuzz confirms the door still answers afterwards).

## 5. Gaps and recommendations

- **Not run (needs the stack, which stays stopped):** `test_webdav.sh` and
  `tests/test_e2e_soft_delete.sh`. Their fixes were checked with `bash -n` and by
  reading. `load_stress` (ctest label `stress`) was not run either. The infra
  containers the brief lists (Postgres :5434, OpenLDAP :1389, Redis :6379) were not
  running on this host, so nothing live-infra ran.
- **No hermetic test of any authenticated handler** (PROPFIND body, LOCK, COPY/MOVE, PUT).
  `getTenantState` and the other RPCs on `GRPCClientWrapper` are non-virtual, and roles
  come from LDAP. Two ways in: an in-process fake `FileService` gRPC server plus a
  role-lookup seam, or making the wrapper's methods virtual (a product change, not
  done). Mutant W19 shows what this misses.
- `tests/test_ldap_auth.cpp` is not built and would not fail usefully if it were.
  Delete it or turn it into a gtest.
- `HardeningConfig::fromEnv` uses an unguarded `std::stoi` for several keys. A
  non-numeric `WEBDAV_CRED_VERIFY_CACHE_TTL_SECONDS`, `WEBDAV_ROLE_CACHE_TTL_SECONDS`,
  `WEBDAV_SESSION_IP6_PREFIX`, `FILEENGINE_REDIS_PORT` or `FILEENGINE_REDIS_DB`
  throws at startup. Failing fast is defensible, but only `WEBDAV_CRED_VERIFY_CACHE_MAX`
  is guarded, so the behaviour is inconsistent. Not pinned.
- The verify-cache key is `key \0 secret \0 tenant`. A key containing NUL can collide
  with a different split of the same bytes. This is not exploitable, because the
  attacker would need the same secret bytes. Length-prefixing would remove the
  question.
