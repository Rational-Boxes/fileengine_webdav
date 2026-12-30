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

// Seeded property fuzzing for the WebDAV door's parsing surface: host -> tenant,
// URL/path encode/decode, href + XML escaping, path resolution, client-IP and
// CIDR matching, the credential-verify cache, role post-processing, and the
// unauthenticated HTTP surface of every verb (an in-process Poco server on an
// ephemeral loopback port; no core, LDAP or Redis is contacted — the gRPC
// target is 127.0.0.1:1 and nothing authenticates).
//
// FUZZ_ITERATIONS / FUZZ_SEED: see fuzz_support.h. Every failure message names
// the seed and iteration.
//
// This translation unit INCLUDES src/webdav_server.cpp so the response helpers
// in its anonymous namespace (hrefFor, xmlEscape, makeEtag, httpDate, isoDate)
// can be exercised directly; the fuzz_tests target therefore does not also
// compile that file.
#include "../src/webdav_server.cpp"

#include "fuzz_support.h"

#include <gmock/gmock.h>

#include <Poco/Net/HTTPServer.h>
#include <Poco/Net/HTTPServerParams.h>
#include <Poco/Net/ServerSocket.h>
#include <Poco/Net/StreamSocket.h>

#include "../include/client_ip.h"
#include "../include/grpc_client_wrapper.h"
#include "../include/ldap_authenticator.h"
#include "../include/path_resolver.h"
#include "../include/tenant_role_policy.h"
#include "../include/utils.h"
#include "../include/webdav_hardening.h"

#include <map>
#include <memory>
#include <set>
#include <sstream>

using webdav::hrefFor;
using webdav::xmlEscape;
using webdav::makeEtag;
using webdav::httpDate;
using webdav::isoDate;

namespace {

bool unreservedOrSlash(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.' || c == '~' || c == '/';
}

bool isHex(char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }

}  // namespace

// ── host -> tenant ──────────────────────────────────────────────────────────

TEST(Fuzz, TenantFromHostIsAPieceOfTheFirstLabelOrNothing) {
    auto g = fuzz::start("extractTenantFromHostname");
    const std::vector<std::string> shapes = {"acme.example.com", "acme-drive.example.com", "www.example.com",
                                             "127.0.0.1", "localhost", "acme.example.com:8088", "[::1]:8088",
                                             "-drive.example.com", "ACME.example.com", "a.b"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string host = g.coin(40) ? g.pick(shapes) : g.hostile(g.pick(shapes));
        FUZZ_TRACE(i, host);
        std::string t;
        ASSERT_NO_THROW(t = webdav::extractTenantFromHostname(host));
        if (t.empty()) continue;
        const std::string noPort = host.substr(0, host.find(':'));
        ASSERT_NE(noPort.find('.'), std::string::npos) << "a bare host produced a tenant";
        std::string label = noPort.substr(0, noPort.find('.'));
        for (char& c : label) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));   // DNS is case-insensitive
        EXPECT_EQ(label.rfind(t, 0), 0u) << "tenant is not a prefix of the (case-folded) first label";
        EXPECT_EQ(t.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_"), std::string::npos);
        EXPECT_EQ(t.find_first_of(".:-"), std::string::npos);
        EXPECT_NE(t, "www");
        EXPECT_NE(t.find_first_not_of("0123456789"), std::string::npos) << "an IPv4 literal became a tenant";
    }
}

// The tenant this function returns goes into an LDAP DN ("ou=<tenant>,<base>",
// now RDN-escaped as well) and is sent to the core and ldap_manager. It used to
// return ANY first label, so "x,ou=other.example.com" gave the tenant
// "x,ou=other". Only a plain [a-z0-9_] label (case-folded) names a tenant now.
TEST(Fuzz, TenantFromHostIsOnlyAPlainLowerCaseLabel) {
    for (const std::string& host : std::vector<std::string>{"x,ou=other.example.com", "a=b.example.com", "a+b.example.com",
                                    std::string("a\0b.example.com", 15), "a b.example.com", "a\\5c.example.com",
                                    "ACME.example.com"}) {
        const std::string t = webdav::extractTenantFromHostname(host);
        EXPECT_TRUE(t.empty() || t.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") == std::string::npos)
            << fuzz::show(host) << " -> tenant " << fuzz::show(t);
    }
    EXPECT_EQ(webdav::extractTenantFromHostname("x,ou=other.example.com"), "");
    EXPECT_EQ(webdav::extractTenantFromHostname("ACME-drive.example.com"), "acme");
    EXPECT_EQ(webdav::extractTenantFromHostname("WWW.example.com"), "");
    EXPECT_EQ(webdav::extractTenantFromHostname("acme_2-drive.example.com:8088"), "acme_2");
}

// ── URL / href encoding ─────────────────────────────────────────────────────

TEST(Fuzz, EncodePathEmitsOnlySafeCharactersAndRoundTrips) {
    auto g = fuzz::start("encodePath/urlDecode");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string path = g.coin() ? "/" + g.hostile("Docs/report #1.odt") : g.hostile("/a/b");
        FUZZ_TRACE(i, path);
        const std::string enc = webdav::encodePath(path);
        for (size_t k = 0; k < enc.size(); ++k) {
            if (enc[k] == '%') {
                ASSERT_TRUE(k + 2 < enc.size() + 0 && isHex(enc[k + 1]) && isHex(enc[k + 2]))
                    << "a bare '%' at " << k;
                k += 2;
                continue;
            }
            ASSERT_TRUE(unreservedOrSlash(enc[k])) << "unsafe byte 0x" << std::hex
                                                   << int(static_cast<unsigned char>(enc[k])) << " at " << std::dec << k;
        }
        // Separators survive one-to-one: a name can never smuggle a '/'.
        EXPECT_EQ(std::count(enc.begin(), enc.end(), '/'), std::count(path.begin(), path.end(), '/'));
        EXPECT_EQ(webdav::urlDecode(enc), path) << "decode(encode(x)) != x";
        // The href goes into XML unchanged by xmlEscape: nothing to escape.
        EXPECT_EQ(xmlEscape(hrefFor(path)), enc);
    }
}

TEST(Fuzz, UrlDecodeNeverGrowsOrThrows) {
    auto g = fuzz::start("urlDecode");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string in = g.hostile("a%20b+c%2F");
        FUZZ_TRACE(i, in);
        std::string out;
        ASSERT_NO_THROW(out = webdav::urlDecode(in));
        EXPECT_LE(out.size(), in.size());
        if (in.find('%') == std::string::npos) {
            std::string plus = in;
            std::replace(plus.begin(), plus.end(), '+', ' ');
            EXPECT_EQ(out, plus);
        }
    }
}

// A '%' followed by two NON-hex characters used to be decoded via strtol as 0
// (or a partial value), so "a%zzb" became "a\0b". It is now kept literally.
TEST(Fuzz, UrlDecodeKeepsInvalidEscapesLiterally) {
    for (const std::string& in : std::vector<std::string>{"a%zzb", "%G1", "%1z", "%-1", "% 1"}) {
        const std::string out = webdav::urlDecode(in);
        EXPECT_EQ(out.find('\0'), std::string::npos) << fuzz::show(in) << " decoded to a NUL";
        EXPECT_EQ(out.find('\x01'), std::string::npos) << fuzz::show(in);
        EXPECT_EQ(out, in) << "an invalid escape is kept as sent";
    }
    EXPECT_EQ(webdav::urlDecode("a%41b%2f"), "aAb/");
    EXPECT_EQ(webdav::urlDecode("100%"), "100%");
}

// ── XML escaping of reflected names ─────────────────────────────────────────

TEST(Fuzz, XmlEscapeLeavesNoMarkupCharacters) {
    auto g = fuzz::start("xmlEscape");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string name = g.hostile("<D:href>&\"'</D:href>]]>");
        FUZZ_TRACE(i, name);
        const std::string esc = xmlEscape(name);
        EXPECT_EQ(esc.find_first_of("<>\"'"), std::string::npos);
        // Every '&' starts one of the five entities.
        for (size_t k = esc.find('&'); k != std::string::npos; k = esc.find('&', k + 1)) {
            const std::string tail = esc.substr(k, 6);
            EXPECT_TRUE(tail.rfind("&amp;", 0) == 0 || tail.rfind("&lt;", 0) == 0 || tail.rfind("&gt;", 0) == 0 ||
                        tail.rfind("&quot;", 0) == 0 || tail.rfind("&apos;", 0) == 0)
                << "stray '&' at " << k;
        }
        std::string back;
        for (size_t k = 0; k < esc.size();) {
            if (esc.compare(k, 5, "&amp;") == 0) { back += '&'; k += 5; }
            else if (esc.compare(k, 4, "&lt;") == 0) { back += '<'; k += 4; }
            else if (esc.compare(k, 4, "&gt;") == 0) { back += '>'; k += 4; }
            else if (esc.compare(k, 6, "&quot;") == 0) { back += '"'; k += 6; }
            else if (esc.compare(k, 6, "&apos;") == 0) { back += '\''; k += 6; }
            else back += esc[k++];
        }
        // Unescaping gives the input back, with each XML-forbidden C0 control
        // replaced by U+FFFD (XmlEscapeReplacesCharactersXmlForbids).
        std::string expect;
        for (char c : name) {
            const unsigned char u = static_cast<unsigned char>(c);
            if (u < 0x20 && c != '\t' && c != '\n' && c != '\r') expect += "\xEF\xBF\xBD";
            else expect += c;
        }
        EXPECT_EQ(back, expect);
    }
}

// XML 1.0 forbids the C0 controls other than TAB/LF/CR in a document at all,
// escaped or not. A stored name holding \x01 or \x1b used to make the whole
// PROPFIND multistatus ill-formed; xmlEscape now replaces them with U+FFFD.
TEST(Fuzz, XmlEscapeReplacesCharactersXmlForbids) {
    for (const std::string& name : std::vector<std::string>{std::string("a\x01" "b"), std::string("esc\x1b[0m"), std::string("nul\0x", 5)}) {
        const std::string esc = xmlEscape(name);
        for (char c : esc) {
            const unsigned char u = static_cast<unsigned char>(c);
            EXPECT_FALSE(u < 0x20 && u != '\t' && u != '\n' && u != '\r')
                << fuzz::show(name) << " left control byte 0x" << std::hex << int(u);
        }
    }
    EXPECT_EQ(xmlEscape(std::string("a\x01" "b")), "a\xEF\xBF\xBD" "b");
    EXPECT_EQ(xmlEscape("tab\there\nnl\r"), "tab\there\nnl\r");
}

TEST(Fuzz, ValidatorsAndDatesAreWellFormedForAnyTimestamp) {
    auto g = fuzz::start("makeEtag/httpDate/isoDate");
    const int n = fuzz::iterations() * 5;
    for (int i = 0; i < n; ++i) {
        const long mtime = g.edgeLong();
        const long size = g.edgeLong();
        FUZZ_TRACE(i, std::to_string(mtime) + " " + std::to_string(size));
        const std::string etag = makeEtag(mtime, size);
        ASSERT_GE(etag.size(), 4u);
        EXPECT_EQ(etag.front(), '"');
        EXPECT_EQ(etag.back(), '"');
        EXPECT_EQ(etag.substr(1, etag.size() - 2).find('"'), std::string::npos);
        EXPECT_EQ(makeEtag(mtime, size), etag) << "not stable";
        // Dates: no throw and no markup over the range Poco can represent
        // (taken as 0001 .. 9999 AD). Outside it they clamp (DateFormattersClampOutsidePocoRange).
        const long lo = -62135596800L /* 0001-01-01 */, hi = 253402300799L;
        const long e = lo + static_cast<long>(static_cast<unsigned long>(mtime) % static_cast<unsigned long>(hi - lo + 1));
        std::string d1, d2;
        ASSERT_NO_THROW(d1 = httpDate(e)) << e;
        ASSERT_NO_THROW(d2 = isoDate(e)) << e;
        EXPECT_EQ(d1.find_first_of("<>&"), std::string::npos);
        EXPECT_EQ(d2.find_first_of("<>&"), std::string::npos);
        if (e >= 0 && e < 253402300800L) EXPECT_EQ(d1.substr(d1.size() - 4), " GMT");
    }
}

// httpDate / isoDate used to throw Poco::InvalidArgumentException for an epoch
// past 9999-12-31 or before 4713 BC, uncaught on the PROPFIND and GET/HEAD
// paths, so one node with an out-of-range timestamp broke its folder's listing.
// They now clamp to 0001-01-01 .. 9999-12-31T23:59:59Z.
TEST(Fuzz, DateFormattersClampOutsidePocoRange) {
    for (const long e : {253402300800L, 9999999999999L * 100, -210866803201L,
                         std::numeric_limits<long>::min() / 1000000, std::numeric_limits<long>::min(),
                         std::numeric_limits<long>::max()}) {
        EXPECT_NO_THROW(httpDate(e)) << e;
        EXPECT_NO_THROW(isoDate(e)) << e;
    }
    EXPECT_EQ(httpDate(std::numeric_limits<long>::max()), httpDate(253402300799L));
    EXPECT_EQ(isoDate(std::numeric_limits<long>::max()), "9999-12-31T23:59:59Z");
    EXPECT_EQ(isoDate(std::numeric_limits<long>::min()), isoDate(-62135596800L));
}

// ── path resolution ─────────────────────────────────────────────────────────

namespace {

class FakeTree : public webdav::GRPCClientWrapper {
public:
    FakeTree() : GRPCClientWrapper("127.0.0.1:1") {}
    // parent uid -> (name -> uid)
    std::map<std::string, std::map<std::string, std::string>> kids;
    std::map<std::string, std::string> nameOf;   // uid -> name
    int lists = 0;

    fileengine_rpc::ListDirectoryResponse listDirectory(const fileengine_rpc::ListDirectoryRequest& req) override {
        ++lists;
        fileengine_rpc::ListDirectoryResponse r;
        auto it = kids.find(req.uid());
        if (it == kids.end()) { r.set_success(false); r.set_error("not a directory"); return r; }
        r.set_success(true);
        for (const auto& [name, uid] : it->second) {
            auto* e = r.add_entries();
            e->set_name(name);
            e->set_uid(uid);
        }
        return r;
    }
    fileengine_rpc::StatResponse stat(const fileengine_rpc::StatRequest& req) override {
        fileengine_rpc::StatResponse r;
        auto it = nameOf.find(req.uid());
        if (it == nameOf.end()) { r.set_success(false); return r; }
        r.set_success(true);
        r.mutable_info()->set_name(it->second);
        r.mutable_info()->set_uid(req.uid());
        return r;
    }
};

fileengine_rpc::AuthenticationContext authFor(const std::string& tenant) {
    fileengine_rpc::AuthenticationContext a;
    a.set_user("fuzzer");
    a.set_tenant(tenant);
    a.add_roles("users");
    return a;
}

// The reference walk: split on '/', skip empty segments, match names exactly.
std::optional<std::string> walk(const FakeTree& t, const std::string& path) {
    std::string cur;
    std::string seg;
    std::istringstream in(path);
    bool any = false;
    while (std::getline(in, seg, '/')) {
        if (seg.empty()) continue;
        any = true;
        auto it = t.kids.find(cur);
        if (it == t.kids.end()) return std::nullopt;
        auto c = it->second.find(seg);
        if (c == it->second.end()) return std::nullopt;
        cur = c->second;
    }
    (void)any;
    return cur;
}

}  // namespace

TEST(Fuzz, PathResolutionIsAnExactNameWalkWithNoTraversal) {
    auto g = fuzz::start("PathResolver::resolvePath");
    auto tree = std::make_shared<FakeTree>();
    // root: Docs/ (with "..", "." literal names deliberately absent), Secret/,
    // and names that look like traversal or encoding but are just names.
    auto add = [&](const std::string& parent, const std::string& name, const std::string& uid, bool dir) {
        tree->kids[parent][name] = uid;
        tree->nameOf[uid] = name;
        if (dir) tree->kids[uid];
    };
    add("", "Docs", "u-docs", true);
    add("", "Secret", "u-secret", true);
    add("u-docs", "a.txt", "u-a", false);
    add("u-docs", "%2e%2e", "u-enc", false);          // a literal name, not "..".
    add("u-docs", "Sub", "u-sub", true);
    add("u-sub", "deep.txt", "u-deep", false);
    add("u-secret", "key.pem", "u-key", false);
    const std::vector<std::string> parts = {"Docs", "Secret", "a.txt", "Sub", "deep.txt", "key.pem", "..", ".",
                                            "%2e%2e", "%2E%2E", "docs", "", "Docs ", "Ｄocs", std::string("a.txt\0", 6)};
    webdav::PathResolver resolver(tree, 64);
    const int n = fuzz::iterations() * 3;
    for (int i = 0; i < n; ++i) {
        std::string path;
        const int segs = g.range(0, 5);
        for (int s = 0; s < segs; ++s) {
            path += g.coin(85) ? "/" : "//";
            path += g.coin(80) ? g.pick(parts) : g.hostile("x");
        }
        if (g.coin(10)) path += "/";
        const std::string tenant = g.coin(80) ? "acme" : g.pick(std::vector<std::string>{"", "default", "other"});
        FUZZ_TRACE(i, tenant + " " + path);
        std::optional<std::string> got;
        ASSERT_NO_THROW(got = resolver.resolvePath(path, authFor(tenant)));
        const auto want = walk(*tree, path);
        ASSERT_EQ(got.has_value(), want.has_value()) << "resolver and the exact-name walk disagree";
        if (got) EXPECT_EQ(*got, *want);
        // ".." is never traversal: "/Docs/../Secret/key.pem" must not reach the key.
        if (path.find("/../") != std::string::npos || path.find("/..") == path.size() - 3)
            EXPECT_NE(got.value_or(""), "u-key") << "'..' climbed to a sibling";
        EXPECT_LE(resolver.size(), 64u) << "the bounded cache grew past its cap";
    }
}

// ── client IP / CIDR ────────────────────────────────────────────────────────

TEST(Fuzz, ClientIpIsThePeerOrAnXffHopAndNeverASpoofFromAnUntrustedPeer) {
    auto g = fuzz::start("resolveClientIp");
    const std::vector<std::string> trusted = {"10.0.0.0/8", "127.0.0.1", "::1"};
    const std::vector<std::string> ips = {"10.0.0.5", "127.0.0.1", "203.0.113.9", "198.51.100.7", "::1",
                                          "fe80::1", "10.999.0.1", "", " ", "garbage", "1.2.3.4"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string peer = g.coin(70) ? g.pick(ips) : g.hostile("10.0.0.5");
        std::string xff;
        const int hops = g.range(0, 5);
        for (int h = 0; h < hops; ++h) xff += (h ? (g.coin() ? "," : ", ") : "") + (g.coin(60) ? g.pick(ips) : g.hostile("9.9.9.9"));
        FUZZ_TRACE(i, peer + " | " + xff);
        const std::string ip = webdav::resolveClientIp(peer, xff, trusted);
        if (!webdav::isTrustedProxy(peer, trusted)) {
            EXPECT_EQ(ip, peer) << "an untrusted peer chose its own client address";
            continue;
        }
        if (ip == peer) continue;
        bool found = false;
        std::stringstream ss(xff);
        std::string h;
        while (std::getline(ss, h, ',')) {   // the resolver trims SP/TAB only
            const size_t a = h.find_first_not_of(" \t"), b = h.find_last_not_of(" \t");
            if (a != std::string::npos && h.substr(a, b - a + 1) == ip) found = true;
        }
        EXPECT_TRUE(found) << "result is neither the peer nor an XFF hop: " << fuzz::show(ip);
        EXPECT_FALSE(webdav::isTrustedProxy(ip, trusted));
    }
}

TEST(Fuzz, CidrMatchingFailsClosedOnGarbage) {
    auto g = fuzz::start("ipInCidr / ipInAnyCidr");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string ip = g.coin(50) ? "10.1.2.3" : g.hostile("10.1.2.3");
        const std::string cidr = g.coin(30)
            ? "10.0.0.0/" + g.pick(std::vector<std::string>{"-1", "33", "99999999999999999999", "", " 8", "8x", "0x8", "NaN", "129", "4294967295", "4294967304"})
            : g.hostile("10.0.0.0/8");
        FUZZ_TRACE(i, ip + " in " + cidr);
        const bool in = webdav::ipInAnyCidr(ip, {cidr});
        EXPECT_EQ(in, webdav::ipInCidr(ip, cidr));
        if (!in) continue;
        Poco::Net::IPAddress a, b;
        EXPECT_TRUE(ip.find_first_not_of(" \t") == std::string::npos || Poco::Net::IPAddress::tryParse(ip, a))
            << "matched an unparseable ip";
        const std::string net = cidr.substr(0, cidr.find('/'));
        EXPECT_TRUE(net.find_first_not_of(" \t") == std::string::npos || Poco::Net::IPAddress::tryParse(net, b))
            << "matched an unparseable network";
        if (cidr.find('/') != std::string::npos && b.family() == Poco::Net::IPAddress::IPv4) {
            const std::string pfx = cidr.substr(cidr.find('/') + 1);
            // Only a 1-3 digit decimal prefix within 0..32 can match at all.
            EXPECT_TRUE(!pfx.empty() && pfx.size() <= 3 && pfx.find_first_not_of("0123456789") == std::string::npos &&
                        std::stoi(pfx) <= 32) << "matched with a malformed prefix " << fuzz::show(pfx);
        }
    }
    // The LAN exemption is an empty list by default: nothing is exempt.
    EXPECT_FALSE(webdav::ipInAnyCidr("10.1.2.3", {}));
}

// The prefix used to be read with std::stoul cast to `unsigned`, so 2^32+n
// wrapped to /n and "0x8" read as 0 — a typo'd WEBDAV_IP_BIND_TRUSTED_CIDRS
// entry exempted every address from the session gate. A malformed prefix now
// matches nothing, and isValidCidr (used by HardeningConfig::fromEnv to refuse
// startup) rejects it.
TEST(Fuzz, CidrPrefixIsParsedStrictly) {
    EXPECT_FALSE(webdav::ipInAnyCidr("203.0.113.9", {"10.0.0.0/4294967296"}));   // was /0
    EXPECT_FALSE(webdav::ipInAnyCidr("10.1.2.3", {"10.0.0.0/4294967304"}));      // was /8
    EXPECT_FALSE(webdav::ipInAnyCidr("203.0.113.9", {"10.0.0.0/0x8"}));          // was /0
    for (const std::string bad : {"10.0.0.0/33", "10.0.0.0/", "10.0.0.0/-1", "10.0.0.0/ 8", "10.0.0.0/8x",
                                  "10.0.0.0/0x8", "10.0.0.0/4294967304", "10.0.0.0/0008", "::/129", "fd00::/1000",
                                  "not-an-ip", "", "/8"}) {
        EXPECT_FALSE(webdav::isValidCidr(bad)) << fuzz::show(bad);
        EXPECT_FALSE(webdav::ipInCidr("10.1.2.3", bad)) << fuzz::show(bad);
    }
    for (const std::string good : {"10.0.0.0/8", "10.0.0.0/0", "10.0.0.0/32", "127.0.0.1", "::1", "fd00::/8", "::/0"})
        EXPECT_TRUE(webdav::isValidCidr(good)) << fuzz::show(good);
    EXPECT_TRUE(webdav::ipInAnyCidr("10.1.2.3", {"10.0.0.0/8"}));
    EXPECT_TRUE(webdav::ipInAnyCidr("fd00::5", {"fd00::/8"}));
}

TEST(Fuzz, SessionIpMatchIsReflexiveSymmetricAndFamilyStrict) {
    auto g = fuzz::start("ipMatchesForSession");
    const std::vector<std::string> ips = {"203.0.113.9", "203.0.113.10", "2001:db8::1", "2001:db8::2",
                                          "2001:db8:1::1", "::ffff:203.0.113.9", "", "garbage", "::1", "127.0.0.1"};
    const int n = fuzz::iterations() * 3;
    for (int i = 0; i < n; ++i) {
        const std::string a = g.coin(70) ? g.pick(ips) : g.hostile("203.0.113.9");
        const std::string b = g.coin(70) ? g.pick(ips) : g.hostile("203.0.113.9");
        const int pfx = static_cast<int>(g.pick(std::vector<long>{-1, 0, 1, 48, 64, 127, 128, 129, 1000,
                                                                  std::numeric_limits<int>::min(),
                                                                  std::numeric_limits<int>::max()}));
        FUZZ_TRACE(i, a + " ~ " + b + " /" + std::to_string(pfx));
        bool ab = false, ba = false;
        ASSERT_NO_THROW(ab = webdav::ipMatchesForSession(a, b, pfx));
        ASSERT_NO_THROW(ba = webdav::ipMatchesForSession(b, a, pfx));
        EXPECT_EQ(ab, ba) << "not symmetric";
        EXPECT_TRUE(webdav::ipMatchesForSession(a, a, pfx)) << "not reflexive";
        Poco::Net::IPAddress ia, ib;
        if (Poco::Net::IPAddress::tryParse(a, ia) && Poco::Net::IPAddress::tryParse(b, ib)) {
            if (ia.family() != ib.family()) EXPECT_FALSE(ab) << "matched across address families";
            if (ia.family() == Poco::Net::IPAddress::IPv4) EXPECT_EQ(ab, ia == ib) << "IPv4 must be exact";
            if (ia.family() == Poco::Net::IPAddress::IPv6 && pfx >= 128) EXPECT_EQ(ab, ia == ib);
        }
    }
}

// ── credential-verify cache ─────────────────────────────────────────────────

TEST(Fuzz, VerifyCacheNeverAnswersForADifferentTripleOrPastItsTtl) {
    auto g = fuzz::start("WebdavHardening::verifyCredential");
    long now = 1'800'000'000L;
    // The "directory": which (key, secret, tenant) triples are live, and as whom.
    std::map<std::tuple<std::string, std::string, std::string>, std::string> live;
    int remoteCalls = 0;
    webdav::HardeningConfig cfg;
    cfg.verify_cache_ttl = 30;
    cfg.verify_cache_max = 16;
    webdav::WebdavHardening h(
        cfg,
        [&](const std::string& k, const std::string& s, const std::string& t, const std::string&, std::string& uid) {
            ++remoteCalls;
            auto it = live.find({k, s, t});
            if (it == live.end()) return false;
            uid = it->second;
            return true;
        },
        [&] { return now; });
    const std::vector<std::string> keys = {"fesk_a", "fesk_b", std::string("fesk_a\0x", 8), "", "FESK_A", "fesk_a "};
    const std::vector<std::string> secrets = {"s1", "s2", "", "s1 ", std::string(100000, 's')};
    const std::vector<std::string> tenants = {"acme", "other", "", "ACME", "acme-drive"};
    live[{"fesk_a", "s1", "acme"}] = "alice";
    live[{"fesk_b", "s2", "other"}] = "bob";
    // Who verified, when — the reference model of what the cache may answer.
    std::map<std::tuple<std::string, std::string, std::string>, long> verifiedAt;
    const int n = fuzz::iterations() * 5;
    for (int i = 0; i < n; ++i) {
        const auto k = g.coin(80) ? g.pick(keys) : g.hostile("fesk_a");
        const auto s = g.coin(80) ? g.pick(secrets) : g.hostile("s1");
        const auto t = g.coin(80) ? g.pick(tenants) : g.hostile("acme");
        if (g.coin(15)) now += g.range(0, 40);
        if (g.coin(3)) {   // revoke / re-grant in the directory
            if (live.count({"fesk_a", "s1", "acme"})) live.erase({"fesk_a", "s1", "acme"});
            else live[{"fesk_a", "s1", "acme"}] = "alice";
        }
        FUZZ_TRACE(i, k + "|" + fuzz::show(s) + "|" + t + " @" + std::to_string(now));
        std::string uid;
        const int before = remoteCalls;
        const bool ok = h.verifyCredential(k, s, t, "203.0.113.9", uid);
        const auto key = std::make_tuple(k, s, t);
        const bool fromCache = remoteCalls == before;
        if (fromCache) {
            // Only possible for THIS exact triple, verified less than TTL ago.
            ASSERT_TRUE(ok) << "a cache miss did not call the remote verify";
            auto it = verifiedAt.find(key);
            ASSERT_NE(it, verifiedAt.end()) << "answered from cache for a triple never verified";
            EXPECT_LT(now - it->second, cfg.verify_cache_ttl) << "served past its TTL";
        } else if (ok) {
            verifiedAt[key] = now;
        } else {
            verifiedAt.erase(key);
        }
        if (ok) {
            EXPECT_FALSE(uid.empty());
            // A uid only ever comes from a triple that was live for that uid.
            EXPECT_TRUE((uid == "alice" && k == "fesk_a" && s == "s1" && t == "acme") ||
                        (uid == "bob" && k == "fesk_b" && s == "s2" && t == "other"))
                << "verified as " << uid << " for a different credential or tenant";
        }
    }
}

// ── role post-processing ────────────────────────────────────────────────────

TEST(Fuzz, FinishedTenantRolesNeverCarryAReservedRole) {
    auto g = fuzz::start("finishTenantRoles");
    const std::vector<std::string> pool = {"users", "administrators", "tenant_admin", "system_admin", "System_Admin",
                                           "SYSTEM_ADMIN", "erasure_admins", "deployment_admin", "contributors",
                                           "file_services", " system_admin", "system_admin ", "systemadmin", ""};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::vector<std::string> roles;
        const int count = g.range(0, 6);
        for (int r = 0; r < count; ++r) roles.push_back(g.coin(80) ? g.pick(pool) : g.hostile("users"));
        std::string shown;
        for (const auto& r : roles) shown += fuzz::show(r) + ",";
        FUZZ_TRACE(i, shown);
        std::vector<std::string> out;
        ASSERT_NO_THROW(out = webdav::finishTenantRoles(roles));
        const bool hadAdmins = std::find(roles.begin(), roles.end(), "administrators") != roles.end();
        // tenant_admin is itself a reserved NAME (a group carrying it is a
        // forgery); the only way out is derived, from "administrators".
        for (const auto& r : out) {
            if (r == "tenant_admin" && hadAdmins) continue;
            EXPECT_FALSE(fileengine::tenant_roles::isReservedDirectoryRole(r)) << "kept reserved role " << fuzz::show(r);
        }
        EXPECT_EQ(std::count(out.begin(), out.end(), "tenant_admin") > 0, hadAdmins)
            << "tenant_admin present without the administrators group, or missing with it";
        // Idempotent: the cached-roles path re-runs it.
        EXPECT_EQ(webdav::finishTenantRoles(out), out);
        // Nothing invented beyond the tenant_admin alias.
        for (const auto& r : out)
            EXPECT_TRUE(r == "tenant_admin" || std::find(roles.begin(), roles.end(), r) != roles.end());
    }
}

// ── the unauthenticated HTTP surface, every verb ────────────────────────────

namespace {

class LiveDoor {
public:
    LiveDoor()
        : grpc_(std::make_shared<webdav::GRPCClientWrapper>("127.0.0.1:1")),
          resolver_(std::make_shared<webdav::PathResolver>(grpc_)),
          ldap_(std::make_shared<webdav::LDAPAuthenticator>("ldap://127.0.0.1:1", "dc=example,dc=com",
                                                            "cn=admin,dc=example,dc=com", "unused")),
          hardening_(std::make_shared<webdav::WebdavHardening>(
              webdav::HardeningConfig{},
              [](const std::string&, const std::string&, const std::string&, const std::string&, std::string&) {
                  return false;   // no credential is ever valid here
              })),
          socket_(Poco::Net::SocketAddress("127.0.0.1", 0)) {
        auto* params = new Poco::Net::HTTPServerParams;
        params->setKeepAlive(false);
        params->setMaxThreads(4);
        server_ = std::make_unique<Poco::Net::HTTPServer>(
            new webdav::WebDAVRequestHandlerFactory(grpc_, resolver_, ldap_, hardening_), socket_, params);
        server_->start();
        port_ = socket_.address().port();
    }
    ~LiveDoor() { server_->stopAll(true); }

    // Raw bytes in, raw bytes out (no client-side validation of the request).
    std::string send(const std::string& raw) {
        Poco::Net::StreamSocket s;
        s.connect(Poco::Net::SocketAddress("127.0.0.1", port_), Poco::Timespan(5, 0));
        s.setReceiveTimeout(Poco::Timespan(10, 0));
        s.sendBytes(raw.data(), static_cast<int>(raw.size()));
        try { s.shutdownSend(); } catch (...) {}
        std::string out;
        char buf[8192];
        try {
            int n;
            while ((n = s.receiveBytes(buf, sizeof buf)) > 0) out.append(buf, static_cast<size_t>(n));
        } catch (const std::exception&) {
            // a reset after a partial answer still leaves `out`
        }
        return out;
    }

private:
    std::shared_ptr<webdav::GRPCClientWrapper> grpc_;
    std::shared_ptr<webdav::PathResolver> resolver_;
    std::shared_ptr<webdav::LDAPAuthenticator> ldap_;
    std::shared_ptr<webdav::WebdavHardening> hardening_;
    Poco::Net::ServerSocket socket_;
    std::unique_ptr<Poco::Net::HTTPServer> server_;
    int port_ = 0;
};

// Whether every '%' in `s` starts a two-hex-digit escape (what Poco::URI needs).
bool escapesValid(const std::string& s) {
    for (size_t k = 0; k < s.size(); ++k) {
        if (s[k] != '%') continue;
        if (k + 2 >= s.size() + 0 || !isHex(s[k + 1]) || !isHex(s[k + 2])) return false;
        k += 2;
    }
    return true;
}

int statusOf(const std::string& resp) {
    if (resp.rfind("HTTP/1.", 0) != 0 || resp.size() < 12) return -1;
    return std::atoi(resp.substr(9, 3).c_str());
}

// Request targets: a valid one, every shape of broken percent-encoding, and the
// generic hostile corpus made request-line safe (no SP/CR/LF, which would only
// exercise Poco's own framing).
std::string target(fuzz::Gen& g) {
    static const std::vector<std::string> shapes = {
        "/", "/Docs/a.txt", "/a%20b", "/a%zz", "/%", "/a%2", "/%%", "/..%2f..%2fetc/passwd", "/%2e%2e/%2e%2e/",
        "/../../etc/passwd", "*", "http://evil.example/x", "//double//slash", "/a?x=%zz", "/a#frag", "/%00",
        "/%C0%AE%C0%AE/", "/%ED%A0%80", "/" + std::string(9000, 'a'),
    };
    std::string t = g.coin(60) ? g.pick(shapes) : "/" + g.hostile("x");
    for (char& c : t)
        if (std::isspace(static_cast<unsigned char>(c))) c = '_';   // keep the request line 3 tokens
    if (t.size() > 12000) t.resize(12000);
    return t;
}

}  // namespace

TEST(Fuzz, EveryVerbAnswersAnUnauthenticatedHostileRequestWithAStatusAndNoContent) {
    auto g = fuzz::start("WebDAVRequestHandler (unauthenticated)");
    LiveDoor door;
    const std::vector<std::string> verbs = {"GET", "HEAD", "PUT", "MKCOL", "DELETE", "PROPFIND", "PROPPATCH",
                                            "COPY", "MOVE", "LOCK", "UNLOCK", "OPTIONS", "BREW", "get"};
    // A bare "Basic" (Poco trims "Basic " to it) used to drop the connection;
    // see BareBasicAuthorizationIs401.
    const std::vector<std::string> auths = {"", "Basic", "Basic x", "Basic =", "Basic !!!!", "Basic Zm9v",   // "foo": no colon
                                            "Basic Zm9vOmJhcg==",                               // "foo:bar"
                                            "Basic " + std::string(20000, 'A'), "Bearer x.y.z", "Digest username=x",
                                            "basic Zm9vOmJhcg=="};
    const int n = std::max(20, fuzz::iterations() / 2);
    std::map<std::string, std::set<int>> seen;   // verb -> statuses, for the failure message
    for (int i = 0; i < n; ++i) {
        const std::string verb = g.pick(verbs);
        const std::string uri = target(g);
        std::string host = g.coin(70) ? g.pick(std::vector<std::string>{"acme-drive.example.com", "localhost:8088",
                                                                        "www.example.com", "127.0.0.1", ""})
                                      : g.hostile("acme.example.com");
        for (char& c : host)
            if (c == '\r' || c == '\n') c = '_';
        if (host.size() > 4000) host.resize(4000);
        const std::string auth = g.pick(auths);
        std::string body = g.coin(30) ? g.hostile("<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>") : "";
        if (body.size() > 20000) body.resize(20000);
        std::string req = verb + " " + uri + " HTTP/1.1\r\nHost: " + host + "\r\n";
        if (!auth.empty()) req += "Authorization: " + auth + "\r\n";
        if (g.coin(30)) req += "Depth: " + g.pick(std::vector<std::string>{"0", "1", "infinity", "-1", "999999999999", ""}) + "\r\n";
        std::string dest;
        if (g.coin(20) || verb == "COPY" || verb == "MOVE") {
            dest = g.coin(50) ? "http://acme-drive.example.com" + target(g) : target(g);
            if (g.coin(10)) dest.clear();
            if (!dest.empty()) req += "Destination: " + dest + "\r\n";
        }
        if (g.coin(10)) req += "X-Forwarded-For: " + g.pick(std::vector<std::string>{"6.6.6.6", "garbage", ""}) + "\r\n";
        req += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        FUZZ_TRACE(i, verb + " " + uri.substr(0, 200) + " host=" + host.substr(0, 80) + " auth=" + auth.substr(0, 40) +
                          " dest=" + dest.substr(0, 120));

        const std::string resp = door.send(req);
        const int st = statusOf(resp);
        seen[verb].insert(st);
        ASSERT_NE(st, -1) << "the connection closed without an HTTP answer (" << resp.size() << " bytes: "
                          << fuzz::show(resp.substr(0, 200)) << ")";
        // No credential is valid here, so nothing may succeed except OPTIONS
        // (capability discovery is unauthenticated by design).
        // A malformed escape is no longer exempt from the checks below: it used
        // to be a 500 (InvalidPercentEscapeIs400). Poco tolerates one in the
        // query, so it is not always a 400 — but it is never a 500.
        if (!escapesValid(uri) || !escapesValid(dest))
            EXPECT_NE(st, 500) << verb << " with a malformed escape";
        if (verb == "OPTIONS") {
            EXPECT_TRUE(st == 200 || st == 204 || st == 400 || st == 401) << "OPTIONS -> " << st;
        } else {
            EXPECT_TRUE(st == 400 || st == 401 || st == 403 || st == 404 || st == 405 || st == 414 ||
                        st == 501 || st == 503)
                << verb << " -> " << st;
            EXPECT_FALSE(st >= 200 && st < 300) << "an unauthenticated " << verb << " succeeded";
        }
        EXPECT_EQ(resp.find("<D:href>"), std::string::npos) << "an unauthenticated answer listed resources";
    }
    // The door is still up after all of that.
    const int st = statusOf(door.send("OPTIONS / HTTP/1.1\r\nHost: acme-drive.example.com\r\nConnection: close\r\n\r\n"));
    EXPECT_TRUE(st == 200 || st == 204) << "door no longer answers OPTIONS: " << st;
}


// Every verb builds Poco::URI(request.getURI()) — and COPY/MOVE also
// Poco::URI(Destination) — before it authenticates, and Poco::URI throws on a
// malformed percent-escape ("/a%zz", "/%", "/a%2"). Uncaught, that was a 500 to
// an anonymous client. handleRequest now parses both first and answers 400.
TEST(Fuzz, InvalidPercentEscapeIs400) {
    LiveDoor door;
    for (const std::string verb : {"GET", "PUT", "DELETE", "PROPFIND", "PROPPATCH", "LOCK", "MKCOL"}) {
        for (const std::string uri : {"/a%zz", "/%", "/a%2"}) {
            const int st = statusOf(door.send(verb + " " + uri +
                                              " HTTP/1.1\r\nHost: acme-drive.example.com\r\n"
                                              "Content-Length: 0\r\nConnection: close\r\n\r\n"));
            EXPECT_EQ(st, 400) << verb << " " << uri << " -> " << st;
        }
    }
    for (const std::string verb : {"COPY", "MOVE"}) {
        const int st = statusOf(door.send(verb + " /a HTTP/1.1\r\nHost: acme-drive.example.com\r\n"
                                                 "Destination: http://acme-drive.example.com/b%zz\r\n"
                                                 "Content-Length: 0\r\nConnection: close\r\n\r\n"));
        EXPECT_EQ(st, 400) << verb << " with a malformed Destination -> " << st;
    }
}

// authenticateUser used to call auth_header.substr(6) on "Basic" (five
// characters; Poco trims "Basic " to it), which threw std::out_of_range: the
// request got NO response and the connection closed. It is now a 401.
TEST(Fuzz, BareBasicAuthorizationIs401) {
    LiveDoor door;
    for (const std::string verb : {"GET", "PUT", "DELETE", "PROPFIND", "LOCK", "MKCOL"}) {
        const std::string resp = door.send(verb + " /x HTTP/1.1\r\nHost: acme-drive.example.com\r\n"
                                                  "Authorization: Basic \r\nContent-Length: 0\r\n"
                                                  "Connection: close\r\n\r\n");
        EXPECT_EQ(statusOf(resp), 401) << verb << ": " << (resp.empty() ? "connection closed, no answer" : resp.substr(0, 40));
    }
}
