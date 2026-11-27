// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <node/blockstorage.h>
#include <node/headers_commitment.h>
#include <primitives/block.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/fs.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

BOOST_AUTO_TEST_SUITE(headers_commitment_tests)

namespace {
/** The i'th stand-in chunk for the folding cases, and its hash: 10 + i bytes of
 *  i mod 251, so a size and its bytes are the same in either implementation. */
uint256 SyntheticChunkHash(size_t i)
{
    std::vector<unsigned char> chunk(10 + i);
    for (size_t j{0}; j < chunk.size(); ++j) chunk[j] = static_cast<unsigned char>(j % 251);
    return node::ChunkHash(chunk);
}

/** That chunk, with a transaction count of 10 + i so the sums move too. */
node::Chunk SyntheticChunk(size_t i)
{
    return node::Chunk{SyntheticChunkHash(i), 10 + i};
}

std::vector<node::Chunk> SyntheticChunks(size_t count)
{
    std::vector<node::Chunk> chunks;
    chunks.reserve(count);
    for (size_t i{0}; i < count; ++i) chunks.push_back(SyntheticChunk(i));
    return chunks;
}

/** A chunk's bytes, assembled here rather than by the code under test: the
 *  previous block's hash, then the records. */
std::vector<unsigned char> ChunkBytes(const uint256& prev, std::span<const CBlockIndex*> records)
{
    std::vector<unsigned char> chunk;
    const std::span<const unsigned char> prev_bytes{MakeUCharSpan(prev)};
    chunk.insert(chunk.end(), prev_bytes.begin(), prev_bytes.end());
    for (const CBlockIndex* index : records) {
        DataStream record{};
        record << index->nVersion << index->hashMerkleRoot << index->nTime << index->nBits << index->nNonce;
        record << static_cast<uint16_t>(index->nTx);
        const std::span<const unsigned char> bytes{MakeUCharSpan(record)};
        chunk.insert(chunk.end(), bytes.begin(), bytes.end());
    }
    return chunk;
}

/** The transactions in those records, which is what a chunk sums. */
uint64_t ChunkTxCount(std::span<const CBlockIndex*> records)
{
    uint64_t total{0};
    for (const CBlockIndex* index : records) total += index->nTx;
    return total;
}

/** The hash a chunk leads with: the first record's previous block's, zero where
 *  there is none, which is how the chain reaches genesis. */
uint256 LeadingHash(const CBlockIndex* first)
{
    return first->pprev != nullptr ? first->pprev->GetBlockHash() : uint256{};
}

/** A record's bytes: 48 of header without hashPrevBlock, and a two-byte count. */
constexpr size_t RECORD_BYTES{50};

/** Records to fill chunks with, without a chain behind them, and what each of
 *  them hashes to, which the hash in front of a chunk comes from. */
struct SyntheticRecords {
    std::vector<uint256> hashes;
    std::vector<std::unique_ptr<CBlockIndex>> records;
};

SyntheticRecords MakeRecords(size_t count)
{
    SyntheticRecords made{std::vector<uint256>(count), {}};
    made.records.reserve(count);
    for (size_t i{0}; i < count; ++i) {
        auto index{std::make_unique<CBlockIndex>()};
        index->nVersion = 2 + static_cast<int32_t>(i % 3);
        index->hashMerkleRoot = uint256{};
        index->hashMerkleRoot.begin()[0] = static_cast<unsigned char>(i % 251);
        index->nTime = 1231006505 + static_cast<uint32_t>(i);
        index->nBits = 0x207fffff;
        index->nNonce = static_cast<uint32_t>(i);
        index->nTx = static_cast<unsigned int>(1 + i % 7);
        made.hashes[i] = uint256{};
        made.hashes[i].begin()[0] = static_cast<unsigned char>(i % 251 + 1);
        index->phashBlock = &made.hashes[i];
        index->pprev = made.records.empty() ? nullptr : made.records.back().get();
        made.records.push_back(std::move(index));
    }
    return made;
}
} // namespace

/** The fold: a perfect subtree for every set bit of the count, bagged left to
 *  right. The counts cover one, two and three peaks and a node either side of a
 *  peak, and the expected values are mmr_oracle.py's, which takes the root from
 *  that definition rather than from one pending node per level, so the two
 *  implementations have to agree on which way the peaks are bagged. */
BOOST_AUTO_TEST_CASE(fold_of_chunks)
{
    const std::vector<std::pair<size_t, std::string>> cases{
        {1, "1ea671d76f146ea3ab75db30839ab25d6362648725108623108654d45f6c19bf"},
        {2, "903bf7c9d6987f7e2f056d3eb816672c017b5a235cf8f7dffc5e403548fbf808"},
        {3, "b168d90c99d0eb47f81aa8493234076e966d69144bbe115a2ca04c042f7515ce"},
        {4, "8c7677a4331002b2130d57842502eec14cf5f04665a9c849f4543626c52c125e"},
        {5, "968b0ffa73a23d57d5af43b151f485c448f79651a4ca73a866740707c051459b"},
        {6, "faf794172f3bb89e0551f3c5eeb414118225e303e6bbc812ab63df0669bead3b"},
        {7, "5c2a85cf6e03b309c09d70687ccbb4c2118103665b789997280f252a624c6182"},
        {8, "15b6e9eeb6bbb465ee83db602abdf2a4666528a6ba79330df2699c0102dd62eb"},
        {9, "01bfe7c04bb20776d4d20ac057c868764312d95de655ffa8ac2bbe40164b75fb"},
        {1023, "8ef4eb82c9509e4934ed4e8abe3ba9130425ac0e2336729247238f96ec1bfad5"},
        {1024, "6816c8b6b621501c72de49126b846fb14072410fa3c8f740c5d7d7ddcbb4bba7"},
        {1025, "18d10c9ec0dfd4adf4ac0421a2c41e447f413825c5edda6353592fc9e31e64b6"},
        {2047, "788c8f75831017efd008d1b575cec4b5c06e59a67f6ed882c27231a55be742e7"},
        {2048, "bea0dc20eaf3ccfcd906d459a6035bcc2e3d7b12cec14c8bdb8dc1f31cf13caa"},
        {2049, "9e20d78d76909327e8e39e39617540b193f6068d3eef694e5b50103abcd9a3b2"},
        {4095, "c1606ce16e22502d035d801bdca2404c65fdd341568c7dfc15ac1e692419611a"},
        {4096, "e60e50ca75c735c60d11ba7f21e9bf3ccb06f97fb4bac23ee11f20c3244f1acc"},
        {4097, "bfbae142e04f7b576580b4a1dc34499d81ec1edbc81c161e1c830659f87c013b"},
    };
    for (const auto& [count, expected] : cases) {
        BOOST_CHECK_EQUAL(node::FoldChunks(SyntheticChunks(count)).hash.GetHex(), expected);
    }

    // The sum comes back with the root, and it is covered by the hashes: the
    // same chunks with one count raised give a different root.
    const std::vector<node::Chunk> chunks{SyntheticChunks(2)};
    BOOST_CHECK_EQUAL(node::FoldChunks(chunks).tx_count, 10 + 11);
    const uint256 root{node::FoldChunks(chunks).hash};
    std::vector<node::Chunk> raised{chunks};
    raised[1].tx_count += 1;
    BOOST_CHECK_EQUAL(node::FoldChunks(raised).tx_count, 10 + 12);
    BOOST_CHECK(node::FoldChunks(raised).hash != root);

    // No chunks commits to nothing, and the empty root is zero rather than a
    // hash of an empty chunk.
    const std::vector<node::Chunk> none;
    BOOST_CHECK_EQUAL(node::FoldChunks(none).hash.GetHex(), uint256{}.GetHex());
    BOOST_CHECK_EQUAL(node::FoldChunks(none).tx_count, 0);
}

/** The chunk's own layout, and the boundary between chunks: 1310 records fill a
 *  chunk and the next record starts another, which leads with the previous
 *  block's hash rather than continuing the one before. */
BOOST_AUTO_TEST_CASE(chunk_of_records)
{
    LOCK(::cs_main);
    const SyntheticRecords made{MakeRecords(node::COMMITMENT_CHUNK_RECORDS + 1)};
    std::vector<const CBlockIndex*> chain;
    for (const auto& index : made.records) chain.push_back(index.get());

    const std::span<const CBlockIndex*> first_chunk{chain.data(), node::COMMITMENT_CHUNK_RECORDS};
    const std::vector<node::Chunk> one{
        node::Chunk{node::ChunkHash(ChunkBytes(LeadingHash(first_chunk.front()), first_chunk)),
                    ChunkTxCount(first_chunk)}};

    node::HeadersCommitmentBuilder builder;
    for (const CBlockIndex* index : first_chunk) builder.Append(*index);
    BOOST_CHECK_EQUAL(builder.Root().hash.GetHex(), node::FoldChunks(one).hash.GetHex());
    BOOST_CHECK_EQUAL(builder.Root().tx_count, ChunkTxCount(first_chunk));

    // One record too many is a second chunk, not a longer first one.
    const std::span<const CBlockIndex*> second_chunk{chain.data() + node::COMMITMENT_CHUNK_RECORDS, 1};
    const std::vector<node::Chunk> two{
        one.front(),
        node::Chunk{node::ChunkHash(ChunkBytes(LeadingHash(second_chunk.front()), second_chunk)),
                    ChunkTxCount(second_chunk)}};
    builder.Append(*chain[node::COMMITMENT_CHUNK_RECORDS]);
    BOOST_CHECK_EQUAL(builder.Root().hash.GetHex(), node::FoldChunks(two).hash.GetHex());
    BOOST_CHECK_EQUAL(builder.Root().tx_count, ChunkTxCount(first_chunk) + ChunkTxCount(second_chunk));

    // A root taken partway through a chunk is that chunk so far, and the walk
    // carries on from there to the full chunk rather than starting it again.
    const std::span<const CBlockIndex*> shorter{chain.data(), node::COMMITMENT_CHUNK_RECORDS - 1};
    const std::vector<node::Chunk> partway{
        node::Chunk{node::ChunkHash(ChunkBytes(LeadingHash(shorter.front()), shorter)), ChunkTxCount(shorter)}};
    node::HeadersCommitmentBuilder partial;
    for (const CBlockIndex* index : shorter) partial.Append(*index);
    BOOST_CHECK_EQUAL(partial.Root().hash.GetHex(), node::FoldChunks(partway).hash.GetHex());
    BOOST_CHECK_EQUAL(partial.Root().tx_count, ChunkTxCount(shorter));
    BOOST_CHECK(partial.Root().hash != node::FoldChunks(one).hash);
}

/** One block's record is the header's own layout without hashPrevBlock, plus the
 *  transaction count, and the chunk holding only it leads with that block's
 *  previous block hash. Checked against CBlockHeader's serializer, so the field
 *  order and the sizes are not taken on trust from the record's own code. */
BOOST_FIXTURE_TEST_CASE(commitment_of_one_block, TestChain100Setup)
{
    LOCK(::cs_main);
    const CBlockIndex* genesis{m_node.chainman->m_blockman.LookupBlockIndex(
        m_node.chainman->GetConsensus().hashGenesisBlock)};
    BOOST_REQUIRE(genesis);
    const CBlockHeader header{m_node.chainman->GetParams().GenesisBlock()};

    DataStream serialized_header{};
    serialized_header << header;
    const std::span<const std::byte> bytes{serialized_header};
    BOOST_REQUIRE_EQUAL(bytes.size(), 80);

    DataStream record{};
    record.write(bytes.subspan(0, 4));   // version
    record.write(bytes.subspan(36, 44)); // merkle root, time, bits, nonce
    record << static_cast<uint16_t>(genesis->nTx);

    const uint256 prev{LeadingHash(genesis)};
    std::vector<unsigned char> chunk;
    const std::span<const unsigned char> prev_bytes{MakeUCharSpan(prev)};
    chunk.insert(chunk.end(), prev_bytes.begin(), prev_bytes.end());
    const std::span<const unsigned char> record_bytes{MakeUCharSpan(record)};
    chunk.insert(chunk.end(), record_bytes.begin(), record_bytes.end());

    const node::Chunk commitment{node::HeadersCommitment(m_node.chainman->m_blockman, *genesis)};
    BOOST_CHECK_EQUAL(commitment.hash.GetHex(), node::ChunkHash(chunk).GetHex());
    BOOST_CHECK_EQUAL(commitment.tx_count, genesis->nTx);

    // Genesis opens the chain, so the hash in front of its chunk is zero.
    for (const unsigned char byte : prev_bytes) BOOST_CHECK_EQUAL(byte, 0);
}

/** Over a real chain: the walk is from genesis, every block appears once, and
 *  one builder handed the blocks in order gives at every height what folding the
 *  records up to there on their own gives, so a saved point costs no walking
 *  back. */
BOOST_FIXTURE_TEST_CASE(headers_commitment_of_a_chain, TestChain100Setup)
{
    LOCK(::cs_main);
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    BOOST_REQUIRE(tip);
    BOOST_REQUIRE(tip->nHeight >= 100);

    std::vector<const CBlockIndex*> records;
    node::HeadersCommitmentBuilder builder;
    for (int height{0}; height <= tip->nHeight; ++height) {
        const CBlockIndex* index{tip->GetAncestor(height)};
        BOOST_REQUIRE(index);
        records.push_back(index);

        const std::vector<node::Chunk> chunks{
            node::Chunk{node::ChunkHash(ChunkBytes(LeadingHash(records.front()), records)),
                        ChunkTxCount(records)}};
        builder.Append(*index);
        const node::Chunk from_walk{builder.Root()};
        const node::Chunk from_chunks{node::FoldChunks(chunks)};
        const node::Chunk from_chain{node::HeadersCommitment(m_node.chainman->m_blockman, *index)};
        BOOST_CHECK_EQUAL(from_walk.hash.GetHex(), from_chunks.hash.GetHex());
        BOOST_CHECK_EQUAL(from_walk.tx_count, from_chunks.tx_count);
        BOOST_CHECK_EQUAL(from_walk.hash.GetHex(), from_chain.hash.GetHex());
        BOOST_CHECK_EQUAL(from_walk.tx_count, from_chain.tx_count);
    }

    // Every record is in, in order: the same records without the first do not
    // commit to the same thing.
    const std::span<const CBlockIndex*> without_genesis{records.data() + 1, records.size() - 1};
    const std::vector<node::Chunk> other{
        node::Chunk{node::ChunkHash(ChunkBytes(LeadingHash(without_genesis.front()), without_genesis)),
                    ChunkTxCount(without_genesis)}};
    BOOST_CHECK(builder.Root().hash != node::FoldChunks(other).hash);
}

/** The file holds exactly the chunks the commitment folds, in order, opening on
 *  a zero hash. Read back here rather than by the code that wrote it, cut on the
 *  record count and folded, it has to reach the same root: that is what makes a
 *  header file checkable against the chainparams entry by anyone holding it. */
BOOST_AUTO_TEST_CASE(headers_file_of_a_chain)
{
    LOCK(::cs_main);
    // Two full chunks and a short one, so the boundary and the end are both in
    // the file.
    const size_t records{2 * node::COMMITMENT_CHUNK_RECORDS + 7};
    const SyntheticRecords made{MakeRecords(records)};
    std::vector<const CBlockIndex*> chain;
    chain.reserve(records);
    for (const auto& index : made.records) chain.push_back(index.get());

    const fs::path path{fs::temp_directory_path() / "headers_commitment_tests.dat"};
    node::Chunk commitment{};
    {
        AutoFile file{fsbridge::fopen(path, "wb")};
        BOOST_REQUIRE(!file.IsNull());
        commitment = node::WriteHeaders(file, *chain.back());
        BOOST_REQUIRE_EQUAL(file.fclose(), 0);
    }

    std::vector<std::byte> bytes(static_cast<size_t>(fs::file_size(path)));
    {
        AutoFile file{fsbridge::fopen(path, "rb")};
        BOOST_REQUIRE(!file.IsNull());
        file.read(bytes);
        BOOST_REQUIRE_EQUAL(file.fclose(), 0);
    }
    fs::remove(path);

    std::vector<node::Chunk> chunks;
    size_t pos{0};
    size_t at{0};
    while (at < records) {
        const size_t in_chunk{std::min(records - at, node::COMMITMENT_CHUNK_RECORDS)};
        const size_t start{pos};
        if (chunks.empty()) {
            // Genesis opens the chain, so its chunk leads with a zero hash.
            for (size_t i{0}; i < 32; ++i) BOOST_CHECK_EQUAL(std::to_integer<unsigned char>(bytes[i]), 0);
        }
        pos += 32; // the first record's previous block hash
        for (size_t i{0}; i < in_chunk; ++i) {
            pos += RECORD_BYTES;
        }

        const std::span<const CBlockIndex*> in_this_chunk{chain.data() + at, in_chunk};
        const std::vector<unsigned char> expected{ChunkBytes(LeadingHash(in_this_chunk.front()), in_this_chunk)};
        const std::span<const unsigned char> found{MakeUCharSpan(std::span{bytes}.subspan(start, pos - start))};
        BOOST_REQUIRE_EQUAL(expected.size(), found.size());
        BOOST_CHECK_EQUAL_COLLECTIONS(expected.begin(), expected.end(), found.begin(), found.end());
        chunks.push_back(node::Chunk{node::ChunkHash(found), ChunkTxCount(in_this_chunk)});
        at += in_chunk;
    }
    BOOST_CHECK_EQUAL(pos, bytes.size());
    BOOST_CHECK_EQUAL(chunks.size(), 3u);

    const node::Chunk folded{node::FoldChunks(chunks)};
    BOOST_CHECK_EQUAL(folded.hash.GetHex(), commitment.hash.GetHex());
    BOOST_CHECK_EQUAL(folded.tx_count, commitment.tx_count);
}

BOOST_AUTO_TEST_SUITE_END()
