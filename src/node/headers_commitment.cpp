// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/headers_commitment.h>

#include <chain.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <node/blockstorage.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <util/log.h>

#include <algorithm>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace node {
namespace {
/** A chunk hashes with the tag the UTXO snapshot store hashes its leaves with,
 *  and the range's own nodes with the tag it hashes its branches with: this is
 *  a conformance hash of the same kind, over blocks rather than over the set. */
const std::string LEAF_TAG{"BIP452Leaf"};
const std::string NODE_TAG{"BIP452Branch"};

const HashWriter LEAF_TAG_HASHER{TaggedHash(LEAF_TAG)};
const HashWriter NODE_TAG_HASHER{TaggedHash(NODE_TAG)};

void AppendBytes(std::vector<unsigned char>& out, std::span<const unsigned char> bytes)
{
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/** The chain to `base`, genesis first. */
std::vector<const CBlockIndex*> ChainTo(const CBlockIndex& base)
{
    std::vector<const CBlockIndex*> chain;
    chain.reserve(base.nHeight + 1);
    for (const CBlockIndex* index{&base}; index != nullptr; index = index->pprev) {
        chain.push_back(index);
    }
    std::reverse(chain.begin(), chain.end());
    return chain;
}
} // namespace

uint256 ChunkHash(std::span<const unsigned char> chunk)
{
    HashWriter ss{LEAF_TAG_HASHER};
    ss.write(std::as_bytes(chunk));
    return ss.GetSHA256();
}

HeadersCommitmentBuilder::HeadersCommitmentBuilder() : m_range{NODE_TAG_HASHER} {}

HeadersCommitmentBuilder::HeadersCommitmentBuilder(ChunkSink sink) : m_range{NODE_TAG_HASHER}, m_sink{std::move(sink)} {}

void HeadersCommitmentBuilder::CloseChunk()
{
    m_range.AddNode(ChunkHash(m_chunk), m_chunk_tx_count);
    m_sink(m_chunk);
    m_chunk.clear();
    m_chunk_tx_count = 0;
    m_records = 0;
}

void HeadersCommitmentBuilder::Append(const CBlockIndex& index)
{
    if (m_records == 0) {
        // The chunk leads with the previous block's hash, so that it can be
        // read without the record before it.
        const uint256 prev{index.pprev != nullptr ? index.pprev->GetBlockHash() : uint256{}};
        AppendBytes(m_chunk, MakeUCharSpan(prev));
    }
    DataStream record{};
    record << index.nVersion << index.hashMerkleRoot << index.nTime << index.nBits << index.nNonce;
    // Two bytes, little endian, and not a compact size: a block's smallest
    // possible transaction is 60 bytes and a block weighs 4,000,000, so no
    // block's count can come near what two bytes hold.
    record << static_cast<uint16_t>(index.nTx);
    AppendBytes(m_chunk, MakeUCharSpan(record));
    m_chunk_tx_count += index.nTx;

    if (++m_records == COMMITMENT_CHUNK_RECORDS) CloseChunk();
}

void HeadersCommitmentBuilder::AddChunk(const Chunk& chunk)
{
    m_range.AddNode(chunk.hash, chunk.tx_count);
}

Chunk HeadersCommitmentBuilder::Root() const
{
    // A copy of the pending nodes, with the chunk in progress hashed onto it, so
    // that the walk carries on past the point the root was taken at.
    util::MMR<uint64_t> range{m_range};
    if (m_records != 0) range.AddNode(ChunkHash(m_chunk), m_chunk_tx_count);
    const util::MMR<uint64_t>::Node root{range.Root()};
    return Chunk{root.hash, root.sum};
}

Chunk HeadersCommitmentBuilder::Finish()
{
    // Nothing pending means the last record filled a chunk, which is on the
    // range already.
    if (m_records != 0) CloseChunk();
    return Root();
}

Chunk FoldChunks(std::span<const Chunk> chunks)
{
    HeadersCommitmentBuilder builder;
    for (const Chunk& chunk : chunks) builder.AddChunk(chunk);
    return builder.Root();
}

Chunk HeadersCommitment(const BlockManager& blockman, const CBlockIndex& base)
{
    HeadersCommitmentBuilder builder;
    for (const CBlockIndex* index : ChainTo(base)) builder.Append(*index);
    return builder.Root();
}

Chunk WriteHeaders(AutoFile& file, const CBlockIndex& base)
{
    // The file is written by the same walk that hashes it, so a chunk goes to
    // disk as the bytes the commitment was taken over and the two cannot drift
    // apart.
    HeadersCommitmentBuilder builder{[&file](std::span<const unsigned char> chunk) {
        file.write(std::as_bytes(chunk));
    }};
    for (const CBlockIndex* index : ChainTo(base)) builder.Append(*index);
    return builder.Finish();
}

void CheckHeadersCommitments(const CChain& chain, const BlockManager& blockman, const CChainParams& params)
{
    // The entries this chain has a base block for, lowest first: the walk goes
    // to the highest of them and a root is taken as each is passed.
    std::vector<AssumeutxoData> entries;
    for (const int height : params.GetAvailableSnapshotHeights()) {
        const std::optional<AssumeutxoData> entry{params.AssumeutxoForHeight(height)};
        if (!entry) continue;
        const CBlockIndex* index{blockman.LookupBlockIndex(entry->blockhash)};
        if (index == nullptr || index->nHeight > chain.Height()) continue;
        if (chain[index->nHeight] != index) continue; // a different chain
        entries.push_back(*entry);
    }
    std::ranges::sort(entries, {}, &AssumeutxoData::height);
    if (entries.empty()) return;

    HeadersCommitmentBuilder builder;
    size_t next{0};
    for (int height{0}; next < entries.size(); ++height) {
        builder.Append(*chain[height]);
        while (next < entries.size() && entries[next].height == height) {
            const Chunk commitment{builder.Root()};
            if (commitment.hash != entries[next].hash_headers) {
                LogWarning("[assumeutxo] header commitment for height %d does not match: chainparams has %s, computed %s",
                           entries[next].height, entries[next].hash_headers.ToString(), commitment.hash.ToString());
            }
            if (commitment.tx_count != entries[next].m_chain_tx_count) {
                LogWarning("[assumeutxo] transaction count at height %d does not match: chainparams has %d, computed %d",
                           entries[next].height, entries[next].m_chain_tx_count, commitment.tx_count);
            }
            ++next;
        }
    }
}
} // namespace node
