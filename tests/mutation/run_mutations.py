#!/usr/bin/env python3
"""Curated mutation harness for webdav_bridge.

Each case names a source file, an exact text that must occur EXACTLY once, the
mutant text, the CMake target to rebuild, and the gtest filter expected to FAIL
against the mutant. The harness applies one mutant at a time in the working
tree, rebuilds only that target in the existing build directory (-j4), runs only
the selected tests, and records KILLED (tests failed), SURVIVED (tests passed)
or INVALID (the mutant did not compile / text not found).

Safety:
  * refuses to start if any target file has uncommitted changes (git diff);
  * always restores the original bytes (try/finally, plus SIGINT/SIGTERM);
  * rebuilds the touched targets at the end so binaries match the source again.

Usage:
  python3 tests/mutation/run_mutations.py              # all cases
  python3 tests/mutation/run_mutations.py M03 M07      # selected ids
  python3 tests/mutation/run_mutations.py --list
Env: BUILD_DIR (default: <repo>/build), JOBS (default 4).
"""
import os
import signal
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.environ.get("BUILD_DIR", os.path.join(REPO, "build"))
JOBS = os.environ.get("JOBS", "4")

# id, file, original, mutant, target, gtest filter, what the mutant breaks
CASES = [
    ("W01", "include/client_ip.h", "if (!isTrustedProxy(peer, trusted)) return peer;  // direct peer can't spoof via XFF", "",
     "webdav_tests", "WebdavHardeningTest.*", "an untrusted peer may choose its IP via XFF"),
    ("W02", "include/client_ip.h", "for (auto it = hops.rbegin(); it != hops.rend(); ++it) {",
     "for (auto it = hops.begin(); it != hops.end(); ++it) {",
     "webdav_tests", "WebdavHardeningTest.*", "left-most (spoofable) XFF hop wins"),
    ("W03", "src/webdav_hardening.cpp", "sha.update(key_id + nul + secret + nul + tenant);",
     "sha.update(key_id + nul + secret);",
     "webdav_tests", "WebdavCredentialCache.*", "one tenant's verify honoured on another tenant's host"),
    ("W04", "src/webdav_hardening.cpp", "if (it->second.expiry > now) {", "if (it->second.expiry >= now) {",
     "webdav_tests", "WebdavCredentialCache.*", "a cached verify honoured AT its expiry second"),
    ("W05", "src/webdav_hardening.cpp", "if (cfg_.verify_cache_ttl > 0) {", "if (cfg_.verify_cache_ttl >= 0) {",
     "webdav_tests", "WebdavCredentialCache.*", "TTL 0 still caches"),
    ("W06", "src/webdav_hardening.cpp", "if (ia.family() != ib.family()) return false;", "",
     "webdav_tests", "WebdavHardeningTest.*", "session IP matched across address families"),
    ("W07", "src/webdav_hardening.cpp",
     "return cfg_.fail_open ? GateDecision::Allow : GateDecision::Deny;  // fail-closed by default",
     "return GateDecision::Allow;",
     "webdav_tests", "WebdavHardeningTest.*:WebdavSessionGate.*", "Redis down opens the session gate"),
    ("W08", "src/webdav_hardening.cpp",
     "if (webdav::ipInAnyCidr(ip, cfg_.trusted_cidrs)) { via = \"trusted_cidr\"; return GateDecision::Allow; }",
     "if (!cfg_.trusted_cidrs.empty()) { via = \"trusted_cidr\"; return GateDecision::Allow; }",
     "webdav_tests", "WebdavHardeningTest.*:WebdavSessionGate.*", "any configured LAN CIDR exempts every address"),
    ("W09", "include/webdav_hardening.h",
     "inline bool rolesAdmitTenant(const std::vector<std::string>& roles) { return !roles.empty(); }",
     "inline bool rolesAdmitTenant(const std::vector<std::string>& roles) { (void)roles; return true; }",
     "webdav_tests", "WebdavTenantMembership.*", "a role-less identity reaches the core"),
    ("W10", "src/ldap_authenticator.cpp", "    roles = fileengine::tenant_roles::stripReservedDirectoryRoles(roles);\n", "",
     "webdav_tests", "FinishTenantRoles.*", "a tenant group named system_admin confers it"),
    ("W11", "src/utils.cpp", "if (subdomain.empty() || subdomain == \"www\") {", "if (subdomain.empty()) {",
     "webdav_tests", "ExtractTenantFromHostname.*:LDAPAuthenticatorTest.*", "www becomes a tenant"),
    ("W12", "src/utils.cpp", "if (subdomain.find_first_not_of(\"0123456789\") == std::string::npos) {", "if (false) {",
     "webdav_tests", "ExtractTenantFromHostname.*:LDAPAuthenticatorTest.*", "an IPv4 literal names a tenant"),
    ("W13", "src/utils.cpp",
     "out += urlEncode(decoded.substr(start, slash == std::string::npos ? std::string::npos : slash - start));",
     "out += decoded.substr(start, slash == std::string::npos ? std::string::npos : slash - start);",
     "webdav_tests", "EncodePath.*", "hrefs carry raw '#', '%', spaces"),
    ("W14", "src/path_resolver.cpp", "if (sresp.success() && sresp.info().name() == base) {", "if (sresp.success()) {",
     "webdav_tests", "PathResolverTest.*:PathResolverBounds.*", "a renamed node's stale cache entry is trusted"),
    ("W15", "src/path_resolver.cpp", "if (entry.name() == segment) {",
     "if (entry.name().size() == segment.size()) {",
     "webdav_tests", "PathResolverTest.*:PathResolverBounds.*", "path segments match by length, not name"),
    ("W16", "src/path_resolver.cpp", "while (path_to_uuid_map_.size() > max_entries_ && !lru_.empty()) {",
     "while (path_to_uuid_map_.size() > max_entries_ + 1 && !lru_.empty()) {",
     "webdav_tests", "PathResolverBounds.*", "path cache cap off by one"),
    ("W17", "include/tenant_state_policy.h", "if (!lookup_succeeded) return false;", "",
     "webdav_tests", "TenantStatePolicy.*", "a failed tenant-state lookup admits"),
    ("W18", "src/webdav_server.cpp", "case '<':  out += \"&lt;\";   break;", "",
     "fuzz_tests", "Fuzz.XmlEscape*:Fuzz.EncodePath*", "'<' reflected raw into multistatus XML"),
    ("W19", "src/webdav_server.cpp", "if (path.size() > 1 && path.back() == '/') path.pop_back();\n    // RFC 4918 §9.1",
     "// RFC 4918 §9.1",
     "webdav_tests", "*", "collection hrefs gain a doubled slash (NO hermetic handler test: expected to survive)"),
    ("W20", "include/client_ip.h", "return v <= max ? v : -1;", "return v;",
     "fuzz_tests", "Fuzz.CidrPrefixIsParsedStrictly", "/33 or /129 is accepted as a CIDR prefix"),
    ("W21", "include/client_ip.h", "if (text.find_first_not_of(\"0123456789\") != std::string::npos) return -1;", "",
     "fuzz_tests", "Fuzz.CidrPrefixIsParsedStrictly", "a non-decimal prefix (0x8, 8x) is read leniently"),
    ("W22", "src/webdav_hardening.cpp", "        if (!webdav::isValidCidr(t, &why))\n            throw", "        if (false)\n            throw",
     "webdav_tests", "WebdavHardeningConfig.*", "a malformed trusted CIDR is accepted at startup"),
    ("W23", "src/webdav_hardening.cpp", "    if (used != v.size())\n        throw", "    if (false)\n        throw",
     "webdav_tests", "WebdavHardeningConfig.*", "a non-numeric integer setting is read leniently"),
    ("W24", "src/utils.cpp", "if (subdomain.find_first_not_of(\"abcdefghijklmnopqrstuvwxyz0123456789_\") != std::string::npos) {",
     "if (false) {", "fuzz_tests", "Fuzz.TenantFromHost*", "a DN-special Host label becomes a tenant"),
    ("W25", "src/ldap_authenticator.cpp", "return \"ou=\" + escapeDnValue(tenant) + \",\" + tenant_base;",
     "return \"ou=\" + tenant + \",\" + tenant_base;",
     "webdav_tests", "LDAPAuthenticatorTest.TenantRoleBase*", "the tenant goes into the DN unescaped"),
    ("W26", "src/webdav_server.cpp", "if (static_cast<unsigned char>(c) < 0x20 && c != '\\t' && c != '\\n' && c != '\\r')",
     "if (false)", "fuzz_tests", "Fuzz.XmlEscape*", "C0 controls reach the multistatus XML"),
    ("W27", "src/webdav_server.cpp", "return std::min(std::max(epoch_seconds, kMin), kMax);", "return epoch_seconds;",
     "fuzz_tests", "Fuzz.DateFormatters*", "an out-of-range timestamp throws from httpDate/isoDate"),
    ("W28", "src/webdav_server.cpp", "        if (!dest.empty()) Poco::URI checkDest(dest);\n", "",
     "fuzz_tests", "Fuzz.InvalidPercentEscapeIs400", "a malformed Destination is a 500 again"),
    ("W29", "src/webdav_server.cpp", "        if (auth_header.size() <= 6) {", "        if (false) {",
     "fuzz_tests", "Fuzz.BareBasicAuthorizationIs401", "bare 'Basic' drops the connection"),
    ("W30", "src/utils.cpp", "std::isxdigit(static_cast<unsigned char>(encoded[i + 2]))) {", "true) {",
     "fuzz_tests", "Fuzz.UrlDecodeKeepsInvalidEscapesLiterally", "urlDecode invents a byte for \"%1z\""),
]


def sh(cmd, cwd, timeout=1800):
    p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=timeout)
    return p.returncode, p.stdout


def dirty(path):
    rc, _ = sh(["git", "diff", "--quiet", "HEAD", "--", path], REPO)
    return rc != 0


def build(target):
    return sh(["make", f"-j{JOBS}", target], BUILD)


def main(argv):
    if "--list" in argv:
        for c in CASES:
            print(f"{c[0]}  {c[1]:32} {c[4]:16} {c[6]}")
        return 0
    wanted = [a for a in argv if not a.startswith("-")]
    cases = [c for c in CASES if not wanted or c[0] in wanted]
    files = sorted({c[1] for c in cases})
    bad = [f for f in files if dirty(f)]
    if bad:
        print("REFUSING: uncommitted changes in " + ", ".join(bad) +
              " (the harness restores files to their committed bytes' state on exit).")
        return 2
    originals = {f: open(os.path.join(REPO, f), "rb").read() for f in files}

    def restore(*_):
        for f, b in originals.items():
            with open(os.path.join(REPO, f), "wb") as fh:
                fh.write(b)
            os.utime(os.path.join(REPO, f), None)   # newer mtime => make rebuilds

    def on_signal(signum, _frame):
        restore()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    results = []
    touched = set()
    try:
        for cid, f, old, new, target, flt, why in cases:
            path = os.path.join(REPO, f)
            src = originals[f].decode()
            if src.count(old) != 1:
                results.append((cid, f, why, target, flt, f"INVALID (text occurs {src.count(old)}x)"))
                continue
            with open(path, "w") as fh:
                fh.write(src.replace(old, new))
            touched.add(target)
            t0 = time.time()
            rc, out = build(target)
            if rc != 0:
                results.append((cid, f, why, target, flt, "INVALID (mutant does not compile)"))
            else:
                rc, out = sh([os.path.join(BUILD, target), f"--gtest_filter={flt}"], BUILD, timeout=600)
                results.append((cid, f, why, target, flt, "KILLED" if rc != 0 else "SURVIVED"))
            print(f"{cid}: {results[-1][-1]}  ({time.time() - t0:.0f}s)  {why}", flush=True)
            with open(path, "wb") as fh:          # restore before the next mutant
                fh.write(originals[f])
            os.utime(path, None)
    finally:
        restore()
        for t in sorted(touched):
            build(t)                               # binaries match the source again

    print("\n| id | file | mutation | killing tests | result |")
    print("|----|------|----------|---------------|--------|")
    for cid, f, why, target, flt, res in results:
        print(f"| {cid} | `{f}` | {why} | `{target} --gtest_filter={flt}` | {res} |")
    killed = sum(r[-1] == "KILLED" for r in results)
    survived = sum(r[-1] == "SURVIVED" for r in results)
    print(f"\nkilled {killed}, survived {survived}, invalid {len(results) - killed - survived}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
