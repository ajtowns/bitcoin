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
#include <util/fs.h>
#include <util/log.h>
#include <util/result.h>

#include <algorithm>
#include <array>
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

namespace {
/** Walk a header file: for every record in it the header the record holds and
 *  the transactions in that block, and for every closed chunk the bytes the
 *  commitment hashes.
 *
 *  A chunk leads with the hash of the block before its first record, zeros for
 *  the first chunk, since the chain opens at genesis. A record is a header
 *  without its previous block hash, which that hash in front gives it, and the
 *  number of transactions in the block as a compact size. The last chunk holds
 *  fewer records than COMMITMENT_CHUNK_RECORDS unless the count divides.
 *
 *  The end of the file is only an end at a record boundary: bytes left over
 *  from a record, or from a count, are an error, so a truncated file cannot
 *  read as a shorter chain. */
util::Result<void> WalkHeaderFile(AutoFile& file, const fs::path& path, uint64_t size,
                                  const std::function<util::Result<void>(int, const CBlockHeader&, uint64_t)>& on_record,
                                  const std::function<void(std::span<const unsigned char>, uint64_t)>& on_chunk)
{
    uint64_t pos{0};
    const auto read_bytes = [&](std::span<std::byte> out) {
        if (pos + out.size() > size) return false;
        file.read(out);
        pos += out.size();
        return true;
    };

    int height{0};
    uint256 last{}; // the hash of the block before this one: zeros before genesis
    std::vector<unsigned char> chunk;
    chunk.reserve(COMMITMENT_CHUNK_RECORDS * 49 + 32);

    while (pos < size) {
        uint256 lead;
        if (!read_bytes(MakeWritableByteSpan(lead))) {
            return util::Error{Untranslated(strprintf("%s: %d bytes where a chunk's leading hash belongs",
                                                      fs::PathToString(path), size - pos))};
        }
        if (lead != last) {
            return util::Error{Untranslated(strprintf("%s: the chunk at offset %d leads with %s, where the block before it is %s",
                                                      fs::PathToString(path), pos - 32, lead.ToString(), last.ToString()))};
        }
        chunk.clear();
        AppendBytes(chunk, MakeUCharSpan(lead));
        uint64_t chunk_tx_count{0};
        size_t records{0};

        while (records < COMMITMENT_CHUNK_RECORDS && pos < size) {
            std::array<unsigned char, 48> record;
            if (!read_bytes(std::as_writable_bytes(std::span{record}))) {
                return util::Error{Untranslated(strprintf("%s: %d bytes where a record belongs, at height %d",
                                                          fs::PathToString(path), size - pos, height))};
            }
            std::array<unsigned char, 2> count;
            if (!read_bytes(std::as_writable_bytes(std::span{count}))) {
                return util::Error{Untranslated(strprintf("%s: no transaction count after the header at height %d",
                                                          fs::PathToString(path), height))};
            }
            // Two bytes, little endian: the same width the writer uses, and the
            // same bound on what it can hold.
            const uint64_t n_tx{count[0] | (uint64_t{count[1]} << 8)};
            // The chunk's bytes are the bytes the commitment is taken over: the
            // record, and the count as the file writes it.
            AppendBytes(chunk, record);
            AppendBytes(chunk, MakeUCharSpan(count));
            chunk_tx_count += n_tx;

            // The header, rebuilt with the previous block's hash back where the
            // record left it out: version, previous block hash, merkle root,
            // time, bits, nonce.
            CBlockHeader header;
            {
                SpanReader reader{std::span<const unsigned char>{record}};
                reader >> header.nVersion >> header.hashMerkleRoot >> header.nTime >> header.nBits >> header.nNonce;
            }
            header.hashPrevBlock = last;
            if (auto res{on_record(height, header, n_tx)}; !res) return res;
            last = header.GetHash();
            ++height;
            ++records;
        }
        if (records == 0) {
            return util::Error{Untranslated(strprintf("%s: the chunk at offset %d holds no records",
                                                      fs::PathToString(path), pos - 32))};
        }
        on_chunk(chunk, chunk_tx_count);
    }
    return {};
}
} // namespace

util::Result<HeaderChainFile> ReadHeaderFile(const fs::path& path, const std::function<util::Result<void>(int, const CBlockHeader&, uint64_t)>& on_record)
{
    uint64_t size{0};
    try {
        size = fs::file_size(path);
    } catch (const fs::filesystem_error& e) {
        return util::Error{Untranslated(strprintf("Could not read %s: %s", fs::PathToString(path), e.code().message()))};
    }

    AutoFile file{fsbridge::fopen(path, "rb")};
    if (file.IsNull()) return util::Error{Untranslated(strprintf("Could not open %s", fs::PathToString(path)))};

    HeaderChainFile result{{}, {}, -1};
    std::vector<Chunk> chunks;
    {
        try {
            if (auto res{WalkHeaderFile(file, path, size,
                                        [&](int height, const CBlockHeader& header, uint64_t n_tx) -> util::Result<void> {
                                            result.base_blockhash = header.GetHash();
                                            result.height = height;
                                            return on_record(height, header, n_tx);
                                        },
                                        [&](std::span<const unsigned char> bytes, uint64_t tx_count) {
                                            chunks.push_back(Chunk{ChunkHash(bytes), tx_count});
                                        })}; !res) {
                return util::Error{util::ErrorString(res)};
            }
        } catch (const std::ios_base::failure& e) {
            return util::Error{Untranslated(strprintf("Could not read %s: %s", fs::PathToString(path), e.what()))};
        }
    }
    if (result.height < 0) return util::Error{Untranslated(strprintf("%s holds no headers", fs::PathToString(path)))};
    result.commitment = FoldChunks(chunks);
    return result;
}
} // namespace node
