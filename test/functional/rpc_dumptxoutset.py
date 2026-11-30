#!/usr/bin/env python3
# Copyright (c) 2019-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the generation of UTXO snapshots using `dumptxoutset`.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    sha256sum_file,
)


class DumptxoutsetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def test_dumptxoutset_with_fork(self):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        target_height = node.getblockcount() - 10
        target_hash = node.getblockhash(target_height)

        # Create a fork of two blocks at the target height
        invalid_block = node.getblockhash(target_height + 1)
        node.invalidateblock(invalid_block)
        # Reset mocktime to not regenerate the same blockhash
        node.setmocktime(0)
        self.generate(node, 2)

        # Move back on to actual main chain
        node.reconsiderblock(invalid_block)
        self.wait_until(lambda: node.getbestblockhash() == tip)

        # Use dumptxoutset at the forked height
        out = node.dumptxoutset("txoutset_fork.dat", "rollback", {"rollback": target_height})

        # Verify the snapshot was created at the target height and not the fork tip
        assert_equal(out['base_height'], target_height)
        assert_equal(out['base_hash'], target_hash)

        # Cover the same case as above with an in-memory database
        out_mem = node.dumptxoutset("txoutset_fork_mem.dat", "rollback", {"rollback": target_height, "in_memory": True})
        assert_equal(out_mem['base_height'], target_height)
        assert_equal(out_mem['base_hash'], target_hash)


    def run_test(self):
        """Test a trivial usage of the dumptxoutset RPC command."""
        node = self.nodes[0]
        mocktime = node.getblockheader(node.getblockhash(0))['time'] + 1
        node.setmocktime(mocktime)
        self.generate(node, COINBASE_MATURITY)

        FILENAME = 'txoutset.dat'
        out = node.dumptxoutset(FILENAME, "latest")
        expected_path = node.chain_path / FILENAME

        assert expected_path.is_file()

        assert_equal(out['coins_written'], 100)
        assert_equal(out['base_height'], 100)
        assert_equal(out['path'], str(expected_path))
        # Blockhash should be deterministic based on mocked time.
        assert_equal(
            out['base_hash'],
            '220aee93f0f5409631f35488898258f0930952bd620063cb4d7d87f7c28a8f50')

        # UTXO snapshot hash should be deterministic based on mocked time.
        assert_equal(
            sha256sum_file(str(expected_path)).hex(),
            'e8c59b1bc1f19061c67eb7a392f4ea17eea83af58646ea2909e270546699c36c')

        assert_equal(
            out['txoutset_hash'], '771d773b5c27b6f35f598ce764652a2cf28fbc268341eb1827844e416c629c7d')
        assert_equal(out['nchaintx'], 101)

        # Specifying a path to an existing or invalid file will fail.
        assert_raises_rpc_error(
            -8, '{} already exists'.format(FILENAME),  node.dumptxoutset, FILENAME, "latest")
        invalid_path = node.datadir_path / "invalid" / "path"
        assert_raises_rpc_error(
            -8, "Couldn't open file {}.incomplete for writing".format(invalid_path), node.dumptxoutset, invalid_path, "latest")

        self.log.info("Test that dumptxoutset with unknown dump type fails")
        assert_raises_rpc_error(
            -8, 'Invalid snapshot type "bogus" specified. Please specify "rollback" or "latest"', node.dumptxoutset, 'utxos.dat', "bogus")

        self.log.info("Test that the header records can be dumped on their own")
        headers_file = 'headers.dat'
        headers_out = node.dumptxoutset(headers_path=headers_file, headers_only=True, rollback=100)
        headers_path = node.chain_path / headers_file
        assert headers_path.is_file()
        assert_equal(headers_out['base_height'], 100)
        assert_equal(headers_out['base_hash'], '220aee93f0f5409631f35488898258f0930952bd620063cb4d7d87f7c28a8f50')
        assert_equal(headers_out['headers_path'], str(headers_path))
        assert_equal(headers_out['nchaintx'], 101)
        # No UTXO set was written, so none of its fields are reported.
        assert 'path' not in headers_out
        assert 'coins_written' not in headers_out
        assert 'txoutset_hash' not in headers_out

        # Both are deterministic, from the mocked time the chain was mined at:
        # the commitment over genesis..100, which is what a chainparams entry
        # for a height holds as mmr_hash_headers, and the header file's own bytes,
        # whose first chunk leads with a zero hash because genesis opens it.
        assert_equal(headers_out['headers_hash'], 'e424c3037f17db8b9e1dc7062aa55b8cf1b69729fdfc2f7ab397d7145cb4c119')
        assert_equal(sha256sum_file(str(headers_path)).hex(), 'd5160359e1cf363244711adec64d35fb75d1f9e90c644a1f2f5ccae66fd137a9')
        # 101 records of 50 bytes, behind the 32-byte null genesis prevhash
        assert_equal(headers_path.stat().st_size, 32 + 101 * 50)
        with open(headers_path, 'rb') as f:
            assert_equal(f.read(32), bytes(32))

        self.log.info("Test that the header records can be dumped with the UTXO set")
        both_out = node.dumptxoutset('txoutset_headers.dat', "latest", {'headers_path': 'headers2.dat'})
        assert (node.chain_path / 'txoutset_headers.dat').is_file()
        assert (node.chain_path / 'headers2.dat').is_file()
        assert_equal(both_out['path'], str(node.chain_path / 'txoutset_headers.dat'))
        assert_equal(both_out['headers_path'], str(node.chain_path / 'headers2.dat'))
        # The same chain, at the same base, so the same commitment.
        assert_equal(both_out['headers_hash'], headers_out['headers_hash'])

        self.log.info("Test that the header arguments have to agree with each other")
        assert_raises_rpc_error(
            -8, "headers_only requires headers_path", node.dumptxoutset, headers_only=True, rollback=100)
        assert_raises_rpc_error(
            -8, "headers_only writes no UTXO set: omit path", node.dumptxoutset, 'headers_only.dat', headers_only=True, headers_path='headers3.dat', rollback=100)
        assert_raises_rpc_error(
            -8, "nothing to write", node.dumptxoutset, rollback=100)
        assert_raises_rpc_error(
            -8, '{} already exists'.format(headers_file), node.dumptxoutset, headers_path=headers_file, headers_only=True, rollback=100)

        self.log.info("Testing dumptxoutset with chain fork at target height")
        self.test_dumptxoutset_with_fork()


if __name__ == '__main__':
    DumptxoutsetTest(__file__).main()
