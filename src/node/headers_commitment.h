// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_HEADERS_COMMITMENT_H
#define BITCOIN_NODE_HEADERS_COMMITMENT_H

#include <kernel/cs_main.h>
#include <sync.h>
#include <uint256.h>
#include <util/mmr.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

class CBlockIndex;
class CChain;
class CChainParams;

namespace node {
class BlockManager;

/** A chunk is this many records with the previous block hash of the first of
 *  them in front. A record is 48 bytes of header plus the transaction count, so
 *  1310 of them and that hash comes to about 64 KiB: the size of a snapshot
 *  store leaf, one message's worth.
 *
 *  The hash in front is what lets a chunk be read without the record before it;
 *  within a chunk, each record's previous block hash is the hash of the record
 *  before it, so the order gives it. */
inline constexpr size_t COMMITMENT_CHUNK_RECORDS{1310};

/** A chunk's hash, and the transactions in it: the sum the commitment folds
 *  along with each chunk hash, and the chain transaction count up to the last
 *  record of the chunk. */
struct Chunk {
    uint256 hash;
    uint64_t tx_count;
};

/** The hash of one chunk, taken the way the snapshot store takes a leaf hash. */
uint256 ChunkHash(std::span<const unsigned char> chunk);

/** The commitment the given chunks fold to. */
Chunk FoldChunks(std::span<const Chunk> chunks);

/** The commitment over the header chain from genesis to `base`: the merkle
 *  mountain range over the chain's chunks, in height order, and the transactions
 *  in them, which is what the chainparams entry's transaction count is. */
Chunk HeadersCommitment(const BlockManager& blockman, const CBlockIndex& base)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** Adds records as they arrive, so one walk over a chain can take a root at
 *  every point the caller cares about rather than walking again for each. */
class HeadersCommitmentBuilder
{
public:
    HeadersCommitmentBuilder();

    /** Add one block's record: version, merkle root, time, bits, nonce, then the
     *  number of transactions as a CompactSize. The previous block hash is the
     *  one header field left out, since the order of the records gives it, and
     *  the transaction count is in because it cannot be taken from the header
     *  while the block index wants it. */
    void Append(const CBlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Add a chunk that the caller has already taken. */
    void AddChunk(const Chunk& chunk);

    /** The commitment to everything added so far. */
    Chunk Root() const;

private:
    util::MMR<uint64_t> m_range;
    /** The chunk being filled: the first record's previous block hash, then the
     *  records, and the transactions in them so far. */
    std::vector<unsigned char> m_chunk;
    uint64_t m_chunk_tx_count{0};
    size_t m_records{0};
};

/** Warn for every assumeutxo chainparams entry the chain has a base block for
 *  and whose committed header hash, or transaction count, does not match. One
 *  walk covers the entries in height order; an entry whose base block is not on
 *  this chain is skipped, since there is nothing to compare against. */
void CheckHeadersCommitments(const CChain& chain, const BlockManager& blockman, const CChainParams& params)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
} // namespace node

#endif // BITCOIN_NODE_HEADERS_COMMITMENT_H
