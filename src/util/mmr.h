// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_UTIL_MMR_H
#define BITCOIN_UTIL_MMR_H

#include <hash.h>
#include <serialize.h>
#include <uint256.h>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <variant>
#include <vector>

namespace util {
/** The MMR supports being a sum-tree, committing to an aggregate at
 *  each node in the tree. To do that, we need to specify a serializable
 *  type for the data being aggregated, and an aggregation function.
 *  We use monostate for the default case where we don't want to aggregate
 *  anything.
 *
 *  The sum also has to be constructible from nothing (since that is the sum of
 *  an empty range), and copyable, since taking a root copies the range.
 */
template <typename Sum, typename Combine>
concept Summable = std::default_initializable<Sum> &&
                   std::default_initializable<Combine> &&
                   std::copy_constructible<Sum> &&
                   requires(const Sum& lhs, const Sum& rhs, const Combine& combine, HashWriter& writer) {
                       { combine(lhs, rhs) } -> std::same_as<Sum>;
                       Serialize(writer, lhs);
                   };

/** Two sums add. The default, and what a count or an amount wants. */
template <typename SumT>
struct MMRAdd {
    constexpr SumT operator()(const SumT& lhs, const SumT& rhs) const { return lhs + rhs; }
};

/** There is nothing to add. */
template <>
struct MMRAdd<std::monostate> {
    constexpr std::monostate operator()(const std::monostate&, const std::monostate&) const { return {}; }
};

/** Calculate a merkle mountain range.
 *
 *  This data structure is efficient for calculating a merkle root of
 *  an append-only list of entries. Sum-trees are supported, where every
 *  internal node commits to the sum/aggregate of some property/properties
 *  of its leaves; aggregation may be specified explicitly, but defaults
 *  to `operator+`. Entries are specified by their hash and sum, as are
 *  internal nodes.
 *
 *  Combining writes the left child's hash and then its sum, and then the right
 *  child's hash and sum, via the provided hasher. The root is calculated as
 *  CombineNode(Peak_1, CombineNode(Peak_2, CombineNode(..., PeakN) where the
 *  height of peak 1 to n is strictly decreasing.
 */
template <typename Sum = std::monostate, typename Combine = MMRAdd<Sum>>
    requires Summable<Sum, Combine>
class MMR
{
public:
    /** A node of the range: the hash, and the sum under it. */
    struct Node {
        uint256 hash;
        Sum sum;
    };

    explicit MMR(const HashWriter& node_hasher) : m_node_hasher{node_hasher} {}

    /** Add a node below the ones already added. A range with no sums has none to
     *  pass with it, so there is a form without one. */
    void AddNode(uint256 hash)
        requires std::same_as<Sum, std::monostate>
    {
        AddNode(hash, Sum{});
    }

    void AddNode(uint256 hash, Sum sum)
    {
        uint8_t height{0};
        Node node{hash, sum};
        // A node merges with the pending node of the same size, its left sibling,
        // so what is left pending is a perfect subtree for each set bit of the
        // node count.
        while (!m_peaks.empty() && m_peaks.back().height == height) {
            ++height;
            node = CombineNodes(m_peaks.back().node, node);
            m_peaks.pop_back();
        }
        m_peaks.emplace_back(node, height);
        ++m_nodes;
    }

    /** Drop everything added, keeping the tag. */
    void Clear()
    {
        m_peaks.clear();
        m_nodes = 0;
    }

    /** How many nodes have been added. */
    size_t Nodes() const { return m_nodes; }

    /** The root over everything added: its hash, and the sum of the sums added,
     *  or zero for both if nothing has been. */
    Node Root() const
    {
        bool first = true;
        Node root{uint256{}, Sum{}};
        for (const Peak& peak : m_peaks | std::views::reverse) {
            if (first) {
                root = peak.node;
                first = false;
            } else {
                root = CombineNodes(peak.node, root);
            }
        }
        return root;
    }

private:
    /** A pending node of the range: the node, and the height of what is under it. */
    struct Peak {
        Node node;
        uint8_t height;
    };

    Node CombineNodes(const Node& lhs, const Node& rhs) const
    {
        HashWriter ss{m_node_hasher};
        ss << lhs.hash << lhs.sum << rhs.hash << rhs.sum;
        return Node{ss.GetSHA256(), CombineFn(lhs.sum, rhs.sum)};
    }

    static constexpr Combine CombineFn;
    const HashWriter m_node_hasher;

    /** The peaks, largest first: the one at the back is the smallest, and the
     *  next node merges into it if they are the same size. */
    std::vector<Peak> m_peaks;
    size_t m_nodes{0};
};
} // namespace util

#endif // BITCOIN_UTIL_MMR_H
