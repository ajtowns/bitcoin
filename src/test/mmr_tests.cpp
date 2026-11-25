// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <util/mmr.h>

#include <hash.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <string>
#include <variant>
#include <vector>

BOOST_AUTO_TEST_SUITE(mmr_tests)

namespace {
const std::string TAG{"TestMMR"};

/** A pair hash, built here rather than by the range: each child's hash and then
 *  its sum. */
uint256 Pair(const uint256& lhs_hash, uint64_t lhs_sum, const uint256& rhs_hash, uint64_t rhs_sum)
{
    HashWriter ss{TaggedHash(TAG)};
    ss << lhs_hash << lhs_sum << rhs_hash << rhs_sum;
    return ss.GetSHA256();
}

/** The same with nothing where the sums would be, which is what a range with no
 *  sums writes. */
uint256 Pair(const uint256& lhs, const uint256& rhs)
{
    HashWriter ss{TaggedHash(TAG)};
    ss << lhs << rhs;
    return ss.GetSHA256();
}

/** A hash that says which node it is. */
uint256 Hash(unsigned char i)
{
    uint256 hash{};
    hash.begin()[0] = i;
    return hash;
}

/** A sum with no way to write it: the concept has to turn it away. */
struct NoSerializer {
    [[maybe_unused]] NoSerializer operator+(const NoSerializer&) const { return {}; }
};
static_assert(!util::Summable<NoSerializer, util::MMRAdd<NoSerializer>>);

/** A sum with no "sum of nothing": an empty range would have no value to hand
 *  back. */
struct NoDefault {
    [[maybe_unused]] explicit NoDefault(uint64_t value) : m_value{value} {}
    [[maybe_unused]] NoDefault operator+(const NoDefault&) const { return *this; }
    uint64_t m_value;
};
template <typename Stream>
[[maybe_unused]] void Serialize(Stream& s, const NoDefault& no_default)
{
    s << no_default.m_value;
}
static_assert(!util::Summable<NoDefault, util::MMRAdd<NoDefault>>);

static_assert(util::Summable<uint64_t, util::MMRAdd<uint64_t>>);
static_assert(util::Summable<std::monostate, util::MMRAdd<std::monostate>>);
} // namespace

/** With no sums, a range is the plain one: a combination writes the two child
 *  hashes and nothing else, so two nodes fold to their pair hash and three to
 *  that hash paired with the third. */
BOOST_AUTO_TEST_CASE(no_sums)
{
    util::MMR<> range{TaggedHash(TAG)};
    BOOST_CHECK_EQUAL(range.Nodes(), 0);
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), uint256{}.GetHex());

    range.AddNode(Hash(1));
    range.AddNode(Hash(2));
    BOOST_CHECK_EQUAL(range.Nodes(), 2);
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), Pair(Hash(1), Hash(2)).GetHex());

    range.AddNode(Hash(3));
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), Pair(Pair(Hash(1), Hash(2)), Hash(3)).GetHex());

    range.Clear();
    BOOST_CHECK_EQUAL(range.Nodes(), 0);
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), uint256{}.GetHex());
}

/** With sums, every combination writes the sum under it as well, and the root
 *  carries the total. */
BOOST_AUTO_TEST_CASE(sums)
{
    util::MMR<uint64_t> range{TaggedHash(TAG)};
    range.AddNode(Hash(1), 5);
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), Hash(1).GetHex());
    BOOST_CHECK_EQUAL(range.Root().sum, 5);

    range.AddNode(Hash(2), 7);
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), Pair(Hash(1), 5, Hash(2), 7).GetHex());
    BOOST_CHECK_EQUAL(range.Root().sum, 12);

    range.AddNode(Hash(3), 1);
    BOOST_CHECK_EQUAL(range.Root().hash.GetHex(), Pair(Pair(Hash(1), 5, Hash(2), 7), 12, Hash(3), 1).GetHex());
    BOOST_CHECK_EQUAL(range.Root().sum, 13);

    // The same nodes and sums added in a different order are a different tree,
    // since the order is what the range commits to.
    util::MMR<uint64_t> other{TaggedHash(TAG)};
    other.AddNode(Hash(2), 7);
    other.AddNode(Hash(1), 5);
    other.AddNode(Hash(3), 1);
    BOOST_CHECK(other.Root().hash != range.Root().hash);
    BOOST_CHECK_EQUAL(other.Root().sum, range.Root().sum);
}

BOOST_AUTO_TEST_SUITE_END()
