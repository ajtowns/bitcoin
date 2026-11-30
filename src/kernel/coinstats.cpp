// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/coinstats.h>

#include <chain.h>
#include <coins.h>
#include <crypto/muhash.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <uint256.h>
#include <util/check.h>
#include <util/log.h>
#include <util/overflow.h>
#include <utxo_snapshot.h>
#include <validation.h>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <utility>
#include <vector>

namespace kernel {

CCoinsStats::CCoinsStats(int block_height, const uint256& block_hash)
    : nHeight(block_height),
      hashBlock(block_hash) {}

// Database-independent metric indicating the UTXO set size
uint64_t GetBogoSize(const CScript& script_pub_key)
{
    return 32 /* txid */ +
           4 /* vout index */ +
           4 /* height + coinbase */ +
           8 /* amount */ +
           2 /* scriptPubKey len */ +
           script_pub_key.size() /* scriptPubKey */;
}

template <typename T>
static void TxOutSer(T& ss, const COutPoint& outpoint, const Coin& coin)
{
    ss << outpoint;
    ss << ((uint32_t{coin.nHeight} << 1) | uint32_t{coin.fCoinBase});
    ss << coin.out;
}

static void ApplyCoinHash(HashWriter& ss, const COutPoint& outpoint, const Coin& coin)
{
    TxOutSer(ss, outpoint, coin);
}

void ApplyCoinHash(MuHash3072& muhash, const COutPoint& outpoint, const Coin& coin)
{
    DataStream ss{};
    TxOutSer(ss, outpoint, coin);
    muhash.Insert(MakeUCharSpan(ss));
}

void RemoveCoinHash(MuHash3072& muhash, const COutPoint& outpoint, const Coin& coin)
{
    DataStream ss{};
    TxOutSer(ss, outpoint, coin);
    muhash.Remove(MakeUCharSpan(ss));
}

static void ApplyCoinHash(std::nullptr_t, const COutPoint& outpoint, const Coin& coin) {}

//! Warning: be very careful when changing this! assumeutxo and UTXO snapshot
//! validation commitments are reliant on the hash constructed by this
//! function.
//!
//! If the construction of this hash is changed, it will invalidate
//! existing UTXO snapshots. This will not result in any kind of consensus
//! failure, but it will force clients that were expecting to make use of
//! assumeutxo to do traditional IBD instead.
//!
//! It is also possible, though very unlikely, that a change in this
//! construction could cause a previously invalid (and potentially malicious)
//! UTXO snapshot to be considered valid.
/** One transaction's coins, in the order the database holds them. */
using CoinGroup = std::vector<std::pair<uint32_t, Coin>>;

/** The hash object for CoinStatsHashType::MMR: frames each transaction's coins
 *  the way a snapshot file holds them -- the txid, the number of coins, then
 *  each coin's output index and itself -- and adds them to the leaf commitment. */
struct SnapshotHasher {
    SnapshotLeaves& leaves;
    DataStream group{};
};

/** Add one transaction's coins to `hash_obj`. The stream hash wants output
 *  indices numerically, where the database orders their VARINT encodings, so
 *  the group is sorted first; the other hashes do not care and pay for it. */
template <typename T>
static void ApplyHash(T& hash_obj, const Txid& hash, CoinGroup& outputs)
{
    std::ranges::sort(outputs, {}, [](const auto& output) { return output.first; });
    for (const auto& [n, coin] : outputs) {
        ApplyCoinHash(hash_obj, COutPoint(hash, n), coin);
    }
}

/** The leaf commitment is over the file's own bytes, so this order is the one
 *  that counts and the group is not sorted. */
static void ApplyHash(SnapshotHasher& hasher, const Txid& hash, CoinGroup& outputs)
{
    hasher.group.clear();
    hasher.group << hash;
    WriteCompactSize(hasher.group, outputs.size());
    for (const auto& [n, coin] : outputs) {
        WriteCompactSize(hasher.group, n);
        hasher.group << coin;
    }
    hasher.leaves.Write(MakeUCharSpan(hasher.group));
}

static void ApplyStats(CCoinsStats& stats, const CoinGroup& outputs)
{
    assert(!outputs.empty());
    stats.nTransactions++;
    for (const auto& output : outputs) {
        const Coin& coin{output.second};
        stats.nTransactionOutputs++;
        if (stats.total_amount.has_value()) {
            stats.total_amount = CheckedAdd(*stats.total_amount, coin.out.nValue);
        }
        stats.nBogoSize += GetBogoSize(coin.out.scriptPubKey);
    }
}

//! Calculate statistics about the unspent transaction output set
template <typename T>
static std::optional<CCoinsStats> ComputeUTXOStats(T hash_obj, const CCoinsViewDB& view, node::BlockManager& blockman, const std::function<void()>& interruption_point)
{
    std::unique_ptr<CCoinsViewCursor> pcursor;
    CBlockIndex* pindex;
    {
        LOCK(::cs_main);
        pcursor = view.Cursor();
        pindex = blockman.LookupBlockIndex(pcursor->GetBestBlock());
    }
    CCoinsStats stats{Assert(pindex)->nHeight, pindex->GetBlockHash()};

    Txid prevkey;
    CoinGroup outputs;
    while (pcursor->Valid()) {
        if (interruption_point) interruption_point();
        COutPoint key;
        Coin coin;
        if (pcursor->GetKey(key) && pcursor->GetValue(coin)) {
            if (!outputs.empty() && key.hash != prevkey) {
                ApplyStats(stats, outputs);
                ApplyHash(hash_obj, prevkey, outputs);
                outputs.clear();
            }
            prevkey = key.hash;
            outputs.emplace_back(key.n, std::move(coin));
            stats.coins_count++;
        } else {
            LogDebug(BCLog::COINDB, "%s: unable to read value", __func__);
            return std::nullopt;
        }
        pcursor->Next();
    }
    if (!outputs.empty()) {
        ApplyStats(stats, outputs);
        ApplyHash(hash_obj, prevkey, outputs);
    }

    FinalizeHash(hash_obj, stats);

    stats.nDiskSize = view.EstimateSize();
    return stats;
}

std::optional<CCoinsStats> ComputeUTXOStats(CoinStatsHashType hash_type, const CCoinsViewDB& view, node::BlockManager& blockman, const std::function<void()>& interruption_point)
{
    return [&]() -> std::optional<CCoinsStats> {
        switch (hash_type) {
        case(CoinStatsHashType::HASH_SERIALIZED): {
            HashWriter ss{};
            return ComputeUTXOStats(ss, view, blockman, interruption_point);
        }
        case(CoinStatsHashType::MMR): {
            SnapshotLeaves leaves;
            SnapshotHasher hasher{leaves};
            return ComputeUTXOStats(hasher, view, blockman, interruption_point);
        }
        case(CoinStatsHashType::MUHASH): {
            MuHash3072 muhash;
            return ComputeUTXOStats(muhash, view, blockman, interruption_point);
        }
        case(CoinStatsHashType::NONE): {
            return ComputeUTXOStats(nullptr, view, blockman, interruption_point);
        }
        } // no default case, so the compiler can warn about missing cases
        AssertUnreachable();
    }();
}

static void FinalizeHash(HashWriter& ss, CCoinsStats& stats)
{
    stats.hashSerialized = ss.GetHash();
}
static void FinalizeHash(MuHash3072& muhash, CCoinsStats& stats)
{
    uint256 out;
    muhash.Finalize(out);
    stats.hashSerialized = out;
}
static void FinalizeHash(SnapshotHasher& hasher, CCoinsStats& stats)
{
    stats.hashSerialized = hasher.leaves.Root();
}
static void FinalizeHash(std::nullptr_t, CCoinsStats& stats) {}

} // namespace kernel
