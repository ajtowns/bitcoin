#!/usr/bin/env python3
# Copyright (c) 2021-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test for assumeutxo, a means of quickly bootstrapping a node using
a serialized version of the UTXO set at a certain height, which corresponds
to a hash that has been compiled into bitcoind.

The assumeutxo value generated and used here is committed to in
`CRegTestParams::m_assumeutxo_data` in `src/kernel/chainparams.cpp`.
"""
import contextlib

from dataclasses import dataclass
from pathlib import Path
from test_framework.blocktools import (
        create_block,
)
from test_framework.compressor import (
    compress_amount,
)
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    from_hex,
    MAGIC_BYTES,
    MAX_MONEY,
    msg_block,
    msg_headers,
    ser_varint,
    tx_from_hex,
)
from test_framework.p2p import (
    P2PInterface,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_approx,
    assert_equal,
    assert_not_equal,
    assert_raises_rpc_error,
    dumb_sync_blocks,
    ensure_for,
    sha256sum_file,
    try_rpc,
)
from test_framework.wallet import (
    getnewdestination,
    MiniWallet,
)
from test_framework.blocktools import (
    N_BITS,
    TARGET,
    nbits_str,
    target_str,
)

START_HEIGHT = 199
SNAPSHOT_BASE_HEIGHT = 299
FINAL_HEIGHT = 399
COMPLETE_IDX = {'synced': True, 'best_block_height': FINAL_HEIGHT}


class AssumeutxoTest(BitcoinTestFramework):

    def set_test_params(self):
        """Use the pregenerated, deterministic chain up to height 199."""
        self.num_nodes = 4
        self.rpc_timeout = 120
        self.extra_args = [
            [],
            ["-fastprune", "-prune=1", "-blockfilterindex=1", "-coinstatsindex=1"],
            ["-persistmempool=0","-txindex=1", "-blockfilterindex=1", "-coinstatsindex=1"],
            []
        ]

    def setup_network(self):
        """Start with the nodes disconnected so that one can generate a snapshot
        including blocks the other hasn't yet seen."""
        self.add_nodes(4)
        self.start_nodes(extra_args=self.extra_args)

    def test_invalid_snapshot_scenarios(self, valid_snapshot_path):
        self.log.info("Test different scenarios of loading invalid snapshot files")
        with open(valid_snapshot_path, 'rb') as f:
            valid_snapshot_contents = f.read()
        bad_snapshot_path = valid_snapshot_path + '.mod'
        node = self.nodes[1]

        def expected_error(msg):
            assert_raises_rpc_error(-32603, f"Unable to load UTXO snapshot: {msg}", node.loadtxoutset, bad_snapshot_path)

        self.log.info("  - snapshot file with invalid file magic")
        parsing_error_code = -22
        bad_magic = 0xf00f00f000
        with open(bad_snapshot_path, 'wb') as f:
            f.write(bad_magic.to_bytes(5, "big") + valid_snapshot_contents[5:])
        assert_raises_rpc_error(parsing_error_code, "Unable to parse metadata: Invalid UTXO set snapshot magic bytes. Please check if this is indeed a snapshot file or if you are using an outdated snapshot format.", node.loadtxoutset, bad_snapshot_path)

        self.log.info("  - snapshot file with unsupported version")
        for version in [0, 1, 3]:
            with open(bad_snapshot_path, 'wb') as f:
                f.write(valid_snapshot_contents[:5] + version.to_bytes(2, "little") + valid_snapshot_contents[7:])
            assert_raises_rpc_error(parsing_error_code, f"Unable to parse metadata: Version of snapshot {version} does not match any of the supported versions.", node.loadtxoutset, bad_snapshot_path)

        self.log.info("  - snapshot file with mismatching network magic")
        invalid_magics = [
            # magic, name, real
            [MAGIC_BYTES["mainnet"], "main", True],
            [MAGIC_BYTES["testnet4"], "testnet4", True],
            [MAGIC_BYTES["signet"], "signet", True],
            [0x00000000.to_bytes(4, 'big'), "", False],
            [0xffffffff.to_bytes(4, 'big'), "", False],
        ]
        for [magic, name, real] in invalid_magics:
            with open(bad_snapshot_path, 'wb') as f:
                f.write(valid_snapshot_contents[:7] + magic + valid_snapshot_contents[11:])
            if real:
                assert_raises_rpc_error(parsing_error_code, f"Unable to parse metadata: The network of the snapshot ({name}) does not match the network of this node (regtest).", node.loadtxoutset, bad_snapshot_path)
            else:
                assert_raises_rpc_error(parsing_error_code, "Unable to parse metadata: This snapshot has been created for an unrecognized network. This could be a custom signet, a new testnet or possibly caused by data corruption.", node.loadtxoutset, bad_snapshot_path)

        self.log.info("  - snapshot file referring to a block that is not in the assumeutxo parameters")
        prev_block_hash = self.nodes[0].getblockhash(SNAPSHOT_BASE_HEIGHT - 1)
        bogus_block_hash = "0" * 64  # Represents any unknown block hash
        for bad_block_hash in [bogus_block_hash, prev_block_hash]:
            with open(bad_snapshot_path, 'wb') as f:
                f.write(valid_snapshot_contents[:11] + bytes.fromhex(bad_block_hash)[::-1] + valid_snapshot_contents[43:])

            msg = f"Unable to load UTXO snapshot: assumeutxo block hash in snapshot metadata not recognized (hash: {bad_block_hash}). The following snapshot heights are available: 110, 200, 299."
            assert_raises_rpc_error(-32603, msg, node.loadtxoutset, bad_snapshot_path)

        self.log.info("  - snapshot file with wrong number of coins")
        valid_num_coins = int.from_bytes(valid_snapshot_contents[43:43 + 8], "little")
        for off in [-1, +1]:
            with open(bad_snapshot_path, 'wb') as f:
                f.write(valid_snapshot_contents[:43])
                f.write((valid_num_coins + off).to_bytes(8, "little"))
                f.write(valid_snapshot_contents[43 + 8:])
            expected_error(msg="Bad snapshot - coins left over after deserializing 298 coins." if off == -1 else "Bad snapshot format or truncated snapshot after deserializing 299 coins.")

        self.log.info("  - snapshot file with alternated but parsable UTXO data results in different hash")
        cases = [
            # (content, offset, wrong_hash, custom_message)
            # A 0xff txid sorts last, so putting it first breaks key order.
            [b"\xff" * 32, 0, None, "Bad snapshot - txids are not in key order"],  # wrong outpoint hash
            [(2).to_bytes(1, "little"), 32, None, "Bad snapshot data after deserializing 2 coins."],  # wrong txid coins count
            [b"\xfd\xff\xff", 32, None, "Mismatch in coins count in snapshot metadata and actual snapshot data"],  # txid coins count exceeds coins left
            [b"\x01", 33, "0b0e96fd9a556157a68d9e6fe6e2c7562169c730347565ce0725032f824bea34", None],  # wrong outpoint index
            [b"\x83", 34, "52084c732f760fbcfb804d854815a9145111e93d7c7f3f7bfcb0ade1ea4f6b99", None],  # wrong coin code VARINT
            [b"\x80", 34, "c1a1308fcf04cbb14fc777467eb5e98e77a921b66eac4ad47877d0b6ed7b15b1", None],  # another wrong coin code
            [b"\x84\x58", 34, None, "Bad snapshot data after deserializing 0 coins"],  # wrong coin case with height 364 and coinbase 0
            [
                # compressed txout value + scriptpubkey
                ser_varint(compress_amount(MAX_MONEY + 1)) + ser_varint(0),
                # txid + coins per txid + vout + coin height
                32 + 1 + 1 + 2,
                None,
                "Bad snapshot data after deserializing 0 coins - bad tx out value"
            ],  # Amount exceeds MAX_MONEY
        ]

        for content, offset, wrong_hash, custom_message in cases:
            with open(bad_snapshot_path, "wb") as f:
                # Prior to offset: Snapshot magic, snapshot version, network magic, hash, coins count
                f.write(valid_snapshot_contents[:(5 + 2 + 4 + 32 + 8 + offset)])
                f.write(content)
                f.write(valid_snapshot_contents[(5 + 2 + 4 + 32 + 8 + offset + len(content)):])

            msg = custom_message if custom_message is not None else f"Bad snapshot content hash: expected 106b2c56233e378a824cf0d5ff2be42ed32c72f1605c9be288d00942908a40ac, got {wrong_hash}."
            expected_error(msg)

    def test_headers_not_synced(self, valid_snapshot_path):
        for node in self.nodes[1:]:
            msg = "Unable to load UTXO snapshot: The base block header (0c552ced4721c249a389eb9b08cb8da261cd46f0e7b5f9d064d48f3113406853) must appear in the headers chain. Make sure all headers are syncing, and call loadtxoutset again."
            assert_raises_rpc_error(-32603, msg, node.loadtxoutset, valid_snapshot_path)

    def test_invalid_chainstate_scenarios(self):
        self.log.info("Test different scenarios of invalid snapshot chainstate in datadir")

        self.log.info("  - snapshot chainstate referring to a block that is not in the assumeutxo parameters")
        self.stop_node(0)
        chainstate_snapshot_path = self.nodes[0].chain_path / "chainstate_snapshot"
        chainstate_snapshot_path.mkdir()
        with open(chainstate_snapshot_path / "base_blockhash", 'wb') as f:
            f.write(b'z' * 32)

        def expected_error(log_msg="", error_msg=""):
            with self.nodes[0].assert_debug_log([log_msg]):
                self.nodes[0].assert_start_raises_init_error(expected_msg=error_msg)

        expected_error_msg = "Error: A fatal internal error occurred, see debug.log for details: Assumeutxo data not found for the given blockhash '7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a'."
        error_details = "Assumeutxo data not found for the given blockhash"
        expected_error(log_msg=error_details, error_msg=expected_error_msg)

        # resurrect node again
        (chainstate_snapshot_path / "base_blockhash").unlink()
        chainstate_snapshot_path.rmdir()
        self.start_node(0)

    def test_invalid_mempool_state(self, dump_output_path):
        self.log.info("Test bitcoind should fail when mempool not empty.")
        node=self.nodes[2]
        tx = MiniWallet(node).send_self_transfer(from_node=node)

        assert tx['txid'] in node.getrawmempool()

        # Attempt to load the snapshot on Node 2 and expect it to fail
        msg = "Unable to load UTXO snapshot: Can't activate a snapshot when mempool not empty"
        assert_raises_rpc_error(-32603, msg, node.loadtxoutset, dump_output_path)

        self.restart_node(2, extra_args=self.extra_args[2])

    def test_invalid_file_path(self):
        self.log.info("Test bitcoind should fail when file path is invalid.")
        node = self.nodes[0]
        path = node.datadir_path / node.chain / "invalid" / "path"
        assert_raises_rpc_error(-8, "Couldn't open file {} for reading.".format(path), node.loadtxoutset, path)

    def test_snapshot_with_less_work(self, dump_output_path):
        self.log.info("Test bitcoind should fail when snapshot has less accumulated work than this node.")
        node = self.nodes[0]
        msg = "Unable to load UTXO snapshot: Work does not exceed active chainstate."
        assert_raises_rpc_error(-32603, msg, node.loadtxoutset, dump_output_path)

    def test_snapshot_block_invalidated(self, dump_output_path):
        self.log.info("Test snapshot is not loaded when base block is invalid.")
        node = self.nodes[0]
        # We are testing the case where the base block is invalidated itself
        # and also the case where one of its parents is invalidated.
        for height in [SNAPSHOT_BASE_HEIGHT, SNAPSHOT_BASE_HEIGHT - 1]:
            block_hash = node.getblockhash(height)
            node.invalidateblock(block_hash)
            assert_equal(node.getblockcount(), height - 1)
            msg = "Unable to load UTXO snapshot: The base block header (0c552ced4721c249a389eb9b08cb8da261cd46f0e7b5f9d064d48f3113406853) is part of an invalid chain."
            assert_raises_rpc_error(-32603, msg, node.loadtxoutset, dump_output_path)
            node.reconsiderblock(block_hash)

    def test_snapshot_in_a_divergent_chain(self, dump_output_path):
        n0 = self.nodes[0]
        n3 = self.nodes[3]
        assert_equal(n0.getblockcount(), FINAL_HEIGHT)
        assert_equal(n3.getblockcount(), START_HEIGHT)

        self.log.info("Check importing a snapshot where current chain-tip is not an ancestor of the snapshot block but has less work")
        # Generate a divergent chain in n3 up to 298
        self.generate(n3, nblocks=99, sync_fun=self.no_op)
        assert_equal(n3.getblockcount(), SNAPSHOT_BASE_HEIGHT - 1)

        # Try importing the snapshot and assert its success
        loaded = n3.loadtxoutset(dump_output_path)
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)
        normal, snapshot = n3.getchainstates()["chainstates"]
        assert_equal(normal['blocks'], START_HEIGHT + 99)
        assert_equal(snapshot['blocks'], SNAPSHOT_BASE_HEIGHT)

        # Both states should have the same nBits and target
        assert_equal(normal['bits'], nbits_str(N_BITS))
        assert_equal(normal['bits'], snapshot['bits'])
        assert_equal(normal['target'], target_str(TARGET))
        assert_equal(normal['target'], snapshot['target'])

        # Now lets sync the nodes and wait for the background validation to finish
        self.connect_nodes(0, 3)
        self.sync_blocks(nodes=(n0, n3))
        self.wait_until(lambda: len(n3.getchainstates()['chainstates']) == 1)

    def test_snapshot_not_on_most_work_chain(self, dump_output_path):
        self.log.info("Test snapshot is not loaded when the node knows the headers of another chain with more work.")
        node0 = self.nodes[0]
        node1 = self.nodes[1]
        # Create an alternative chain of 2 new blocks, forking off the main chain at the block before the snapshot block.
        # This simulates a longer chain than the main chain when submitting these two block headers to node 1 because it is only aware of
        # the main chain headers up to the snapshot height.
        parent_block_hash = node0.getblockhash(SNAPSHOT_BASE_HEIGHT - 1)
        block_time = node0.getblock(node0.getbestblockhash())['time'] + 1
        fork_block1 = create_block(int(parent_block_hash, 16), height=SNAPSHOT_BASE_HEIGHT, ntime=block_time)
        fork_block1.solve()
        fork_block2 = create_block(fork_block1.hash_int, height=SNAPSHOT_BASE_HEIGHT + 1, ntime=block_time + 1)
        fork_block2.solve()
        node1.submitheader(fork_block1.serialize().hex())
        node1.submitheader(fork_block2.serialize().hex())
        msg = "A forked headers-chain with more work than the chain with the snapshot base block header exists. Please proceed to sync without AssumeUtxo."
        assert_raises_rpc_error(-32603, msg, node1.loadtxoutset, dump_output_path)
        # Cleanup: submit two more headers of the snapshot chain to node 1, so that it is the most-work chain again and loading
        # the snapshot in future subtests succeeds
        main_block1 = node0.getblock(node0.getblockhash(SNAPSHOT_BASE_HEIGHT + 1), 0)
        main_block2 = node0.getblock(node0.getblockhash(SNAPSHOT_BASE_HEIGHT + 2), 0)
        node1.submitheader(main_block1)
        node1.submitheader(main_block2)

    def test_sync_from_assumeutxo_node(self, snapshot):
        """
        This test verifies that:
        1. An IBD node can sync headers from an AssumeUTXO node at any time.
        2. IBD nodes do not request historical blocks from AssumeUTXO nodes while they are syncing the background-chain.
        3. The assumeUTXO node dynamically adjusts the network services it offers according to its state.
        4. IBD nodes can fully sync from AssumeUTXO nodes after they finish the background-chain sync.
        """
        self.log.info("Testing IBD-sync from assumeUTXO node")
        # Node2 starts clean and loads the snapshot.
        # Node3 starts clean and seeks to sync-up from snapshot_node.
        miner = self.nodes[0]
        snapshot_node = self.nodes[2]
        ibd_node = self.nodes[3]

        # Start test fresh by cleaning up node directories
        for node in (snapshot_node, ibd_node):
            self.stop_node(node.index)
            self.cleanup_folder(node.chain_path)
            self.start_node(node.index, extra_args=self.extra_args[node.index])

        # Sync-up headers chain on snapshot_node to load snapshot
        headers_provider_conn = snapshot_node.add_p2p_connection(P2PInterface())
        headers_provider_conn.wait_for_getheaders()
        msg = msg_headers()
        for block_num in range(1, miner.getblockcount()+1):
            msg.headers.append(from_hex(CBlockHeader(), miner.getblockheader(miner.getblockhash(block_num), verbose=False)))
        headers_provider_conn.send_without_ping(msg)

        # Ensure headers arrived
        default_value = {'status': ''}  # No status
        headers_tip_hash = miner.getbestblockhash()
        self.wait_until(lambda: next(filter(lambda x: x['hash'] == headers_tip_hash, snapshot_node.getchaintips()), default_value)['status'] == "headers-only")
        snapshot_node.disconnect_p2ps()

        # Load snapshot
        snapshot_node.loadtxoutset(snapshot['path'])

        # Connect nodes and verify the ibd_node can sync-up the headers-chain from the snapshot_node
        self.connect_nodes(ibd_node.index, snapshot_node.index)
        snapshot_block_hash = snapshot['base_hash']
        self.wait_until(lambda: next(filter(lambda x: x['hash'] == snapshot_block_hash, ibd_node.getchaintips()), default_value)['status'] == "headers-only")

        # Once the headers-chain is synced, the ibd_node must avoid requesting historical blocks from the snapshot_node.
        # If it does request such blocks, the snapshot_node will ignore requests it cannot fulfill, causing the ibd_node
        # to stall. This stall could last for up to 10 min, ultimately resulting in an abrupt disconnection due to the
        # ibd_node's perceived unresponsiveness.
        ensure_for(duration=3, f=lambda: len(ibd_node.getpeerinfo()[0]['inflight']) == 0)

        # Now disconnect nodes and finish background chain sync
        self.disconnect_nodes(ibd_node.index, snapshot_node.index)
        self.connect_nodes(snapshot_node.index, miner.index)
        self.sync_blocks(nodes=(miner, snapshot_node))
        # Check the base snapshot block was stored and ensure node signals full-node service support
        self.wait_until(lambda: not try_rpc(-1, "Block not available (not fully downloaded)", snapshot_node.getblock, snapshot_block_hash))
        self.wait_until(lambda: 'NETWORK' in snapshot_node.getnetworkinfo()['localservicesnames'])

        # Now that the snapshot_node is synced, verify the ibd_node can sync from it
        self.connect_nodes(snapshot_node.index, ibd_node.index)
        assert 'NETWORK' in ibd_node.getpeerinfo()[0]['servicesnames']
        self.sync_blocks(nodes=(ibd_node, snapshot_node))

    def test_sync_to_most_work_chain_after_background_validation(self):
        """
        After background validation completes, node should be able
        to download and process blocks from peers without the snapshot block in their chain.
        """
        self.log.info("Testing sync to the most-work chain without the snapshot block after background validation")

        forking_node = self.nodes[0]
        snapshot_node = self.nodes[2]  # Has already completed background validation

        self.log.info("Forking node switches to an alternative chain that forks one block before the snapshot block")
        fork_point = SNAPSHOT_BASE_HEIGHT - 1
        forking_node_old_height = forking_node.getblockcount()
        forking_node_old_chainwork = int(forking_node.getblockchaininfo()['chainwork'], 16)
        forking_node.invalidateblock(forking_node.getblockhash(fork_point + 1))

        self.log.info("Mine one more block than original chain to make the new chain have most work")
        self.generate(forking_node, nblocks=(forking_node_old_height - fork_point) + 1, sync_fun=self.no_op)
        assert int(forking_node.getblockchaininfo()['chainwork'], 16) > forking_node_old_chainwork

        self.log.info("Snapshot node should reorg to the most-work chain without the snapshot block")
        self.sync_blocks(nodes=(snapshot_node, forking_node))

    def assert_only_network_limited_service(self, node):
        node_services = node.getnetworkinfo()['localservicesnames']
        assert 'NETWORK' not in node_services
        assert 'NETWORK_LIMITED' in node_services

    @contextlib.contextmanager
    def assert_disk_cleanup(self, node, assumeutxo_used):
        """
        Ensure an assumeutxo node is cleaning up the background chainstate
        """
        msg = []
        if assumeutxo_used:
            # Check that the snapshot actually existed before restart
            assert (node.datadir_path / node.chain / "chainstate_snapshot").exists()
            msg = ["cleaning up unneeded background chainstate"]

        with node.assert_debug_log(msg):
            yield

        assert not (node.datadir_path / node.chain / "chainstate_snapshot").exists()

    def run_test(self):
        """
        Bring up two (disconnected) nodes, mine some new blocks on the first,
        and generate a UTXO snapshot.

        Load the snapshot into the second, ensure it syncs to tip and completes
        background validation when connected to the first.
        """
        n0 = self.nodes[0]
        n1 = self.nodes[1]
        n2 = self.nodes[2]
        n3 = self.nodes[3]

        self.mini_wallet = MiniWallet(n0)

        # Mock time for a deterministic chain
        for n in self.nodes:
            n.setmocktime(n.getblockheader(n.getbestblockhash())['time'])

        # Generate a series of blocks that `n0` will have in the snapshot,
        # but that n1 and n2 don't yet see.
        assert_equal(n0.getblockcount(), START_HEIGHT)
        blocks = {START_HEIGHT: Block(n0.getbestblockhash(), 1, START_HEIGHT + 1)}
        for i in range(100):
            block_tx = 1
            if i % 3 == 0:
                self.mini_wallet.send_self_transfer(from_node=n0)
                block_tx += 1
            self.generate(n0, nblocks=1, sync_fun=self.no_op)
            height = n0.getblockcount()
            hash = n0.getbestblockhash()
            blocks[height] = Block(hash, block_tx, blocks[height-1].chain_tx + block_tx)
            if i == 4:
                # Create a stale block that forks off the main chain before the snapshot.
                temp_invalid = n0.getbestblockhash()
                n0.invalidateblock(temp_invalid)
                stale_hash = self.generateblock(n0, output="raw(aaaa)", transactions=[], sync_fun=self.no_op)["hash"]
                n0.invalidateblock(stale_hash)
                n0.reconsiderblock(temp_invalid)
                stale_block = n0.getblock(stale_hash, 0)


        self.log.info("-- Testing assumeutxo + some indexes + pruning")

        assert_equal(n0.getblockcount(), SNAPSHOT_BASE_HEIGHT)
        assert_equal(n1.getblockcount(), START_HEIGHT)

        self.log.info(f"Creating a UTXO snapshot at height {SNAPSHOT_BASE_HEIGHT}")
        dump_output = n0.dumptxoutset('utxos.dat', "latest")

        self.log.info("Test loading snapshot when the node tip is on the same block as the snapshot")
        assert_equal(n0.getblockcount(), SNAPSHOT_BASE_HEIGHT)
        assert_equal(n0.getblockchaininfo()["blocks"], SNAPSHOT_BASE_HEIGHT)
        self.test_snapshot_with_less_work(dump_output['path'])

        self.log.info("Test loading snapshot when headers are not synced")
        self.test_headers_not_synced(dump_output['path'])

        # In order for the snapshot to activate, we have to ferry over the new
        # headers to n1 and n2 so that they see the header of the snapshot's
        # base block while disconnected from n0.
        for i in range(1, 300):
            block = n0.getblock(n0.getblockhash(i), 0)
            # make n1 and n2 aware of the new header, but don't give them the
            # block.
            n1.submitheader(block)
            n2.submitheader(block)
            n3.submitheader(block)

        # Ensure everyone is seeing the same headers.
        for n in self.nodes:
            assert_equal(n.getblockchaininfo()["headers"], SNAPSHOT_BASE_HEIGHT)

        assert_equal(n0.getblockchaininfo()["blocks"], SNAPSHOT_BASE_HEIGHT)

        def check_dump_output(output):
            assert_equal(
                output['txoutset_hash'],
                "106b2c56233e378a824cf0d5ff2be42ed32c72f1605c9be288d00942908a40ac")
            assert_equal(output["nchaintx"], blocks[SNAPSHOT_BASE_HEIGHT].chain_tx)

        check_dump_output(dump_output)

        # Mine more blocks on top of the snapshot that n1 hasn't yet seen. This
        # will allow us to test n1's sync-to-tip on top of a snapshot.
        self.generate(n0, nblocks=100, sync_fun=self.no_op)

        assert_equal(n0.getblockcount(), FINAL_HEIGHT)
        assert_equal(n1.getblockcount(), START_HEIGHT)

        assert_equal(n0.getblockchaininfo()["blocks"], FINAL_HEIGHT)

        self.log.info("Check that dumptxoutset works for past block heights")
        # rollback defaults to the snapshot base height
        dump_output2 = n0.dumptxoutset('utxos2.dat', "rollback")
        check_dump_output(dump_output2)
        assert_equal(sha256sum_file(dump_output['path']), sha256sum_file(dump_output2['path']))

        # Rollback with specific height
        dump_output3 = n0.dumptxoutset('utxos3.dat', rollback=SNAPSHOT_BASE_HEIGHT)
        check_dump_output(dump_output3)
        assert_equal(sha256sum_file(dump_output['path']), sha256sum_file(dump_output3['path']))

        # The header chain up to the same height, for the load tested at the end.
        # Taken here, while the chain is still the one the entry commits to: a
        # later test reorgs the chain, and a dump taken after that is a file for
        # a different chain, which no entry covers.
        headers_out = n0.dumptxoutset(headers_path='auheaders.dat', headers_only=True, rollback=SNAPSHOT_BASE_HEIGHT)
        headers_file = Path(headers_out['headers_path'])
        headers_base = n0.getblockhash(SNAPSHOT_BASE_HEIGHT)
        assert_equal(headers_out['headers_hash'], '87d2f5243c1aa3a7fa74b077492dfbb2ecb95d6cc2fb0ba317ba23f9acc2553a')

        # Specified height that is not a snapshot height
        prev_snap_height = SNAPSHOT_BASE_HEIGHT - 1
        dump_output4 = n0.dumptxoutset(path='utxos4.dat', rollback=prev_snap_height)
        assert_equal(
            dump_output4['txoutset_hash'],
            "147d1789e3e29a62e3e15b80078b50603afb5e1e70ea07001c94666afbde38df")
        assert_not_equal(sha256sum_file(dump_output['path']), sha256sum_file(dump_output4['path']))

        # Use a hash instead of a height
        prev_snap_hash = n0.getblockhash(prev_snap_height)
        dump_output5 = n0.dumptxoutset('utxos5.dat', rollback=prev_snap_hash)
        assert_equal(sha256sum_file(dump_output4['path']), sha256sum_file(dump_output5['path']))

        self.log.info("Check that the header records of a snapshot base can be dumped without the UTXO set")
        headers_output = n0.dumptxoutset(headers_path='headers.dat', headers_only=True, rollback=SNAPSHOT_BASE_HEIGHT)
        assert_equal(headers_output['base_height'], SNAPSHOT_BASE_HEIGHT)
        # Writing the file has to reach the commitment the chainparams entry for
        # that height carries, which is what a node loading the two together
        # checks: genesis..299 is one chunk, so this is the chunk's own hash.
        assert_equal(
            headers_output['headers_hash'],
            "87d2f5243c1aa3a7fa74b077492dfbb2ecb95d6cc2fb0ba317ba23f9acc2553a")
        headers_file = n0.chain_path / 'headers.dat'
        assert headers_file.is_file()
        with open(headers_file, 'rb') as f:
            headers_bytes = f.read()
        # 300 records of 50 bytes, with the 32-byte null prevhash of genesis
        assert_equal(len(headers_bytes), 32 + 300 * 50)
        assert_equal(headers_bytes[:32], bytes(32))
        # Nothing was read from the UTXO set, so none of its fields are reported.
        assert 'path' not in headers_output
        assert 'coins_written' not in headers_output

        # Ensure n0 is back at the tip
        assert_equal(n0.getblockchaininfo()["blocks"], FINAL_HEIGHT)

        self.test_snapshot_with_less_work(dump_output['path'])
        self.test_invalid_mempool_state(dump_output['path'])
        self.test_invalid_snapshot_scenarios(dump_output['path'])
        self.test_invalid_chainstate_scenarios()
        self.test_invalid_file_path()
        self.test_snapshot_block_invalidated(dump_output['path'])
        self.test_snapshot_not_on_most_work_chain(dump_output['path'])

        # Prune-node sanity check
        assert 'NETWORK' not in n1.getnetworkinfo()['localservicesnames']

        self.log.info(f"Loading snapshot into second node from {dump_output['path']}")
        # This node's tip is on an ancestor block of the snapshot, which should
        # be the normal case
        loaded = n1.loadtxoutset(dump_output['path'])
        assert_equal(loaded['coins_loaded'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)

        self.log.info("Confirm that local services remain unchanged")
        # Since n1 is a pruned node, the 'NETWORK' service flag must always be unset.
        self.assert_only_network_limited_service(n1)

        self.log.info("Check that UTXO-querying RPCs operate on snapshot chainstate")
        snapshot_hash = loaded['tip_hash']
        snapshot_num_coins = loaded['coins_loaded']
        # coinstatsindex might be not caught up yet and is not relevant for this test, so don't use it
        utxo_info = n1.gettxoutsetinfo(use_index=False)
        assert_equal(utxo_info['txouts'], snapshot_num_coins)
        assert_equal(utxo_info['height'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(utxo_info['bestblock'], snapshot_hash)

        self.log.info("Check that getblockchaininfo returns information about the background validation process")
        expected_keys = [
            "snapshotheight",
            "blocks",
            "bestblockhash",
            "mediantime",
            "chainwork",
            "verificationprogress"
        ]
        res = n1.getblockchaininfo()
        assert "backgroundvalidation" in res.keys()
        bv_res = res["backgroundvalidation"]
        assert_equal(sorted(expected_keys), sorted(bv_res.keys()))
        assert_equal(bv_res["snapshotheight"], SNAPSHOT_BASE_HEIGHT)
        assert_equal(bv_res["blocks"], START_HEIGHT)
        assert_equal(bv_res["bestblockhash"], n1.getblockhash(START_HEIGHT))
        block = n1.getblockheader(bv_res["bestblockhash"])
        assert_equal(bv_res["mediantime"], block["mediantime"])
        assert_equal(bv_res["chainwork"], block["chainwork"])
        background_tx_count = n1.getchaintxstats(blockhash=bv_res["bestblockhash"])["txcount"]
        snapshot_tx_count = n1.getchaintxstats(blockhash=snapshot_hash)["txcount"]
        expected_verification_progress = background_tx_count / snapshot_tx_count
        assert_approx(bv_res["verificationprogress"], expected_verification_progress, vspan=0.01)

        # find coinbase output at snapshot height on node0 and scan for it on node1,
        # where the block is not available, but the snapshot was loaded successfully
        coinbase_tx = n0.getblock(snapshot_hash, verbosity=2)['tx'][0]
        assert_raises_rpc_error(-1, "Block not available (not fully downloaded)", n1.getblock, snapshot_hash)
        coinbase_output_descriptor = coinbase_tx['vout'][0]['scriptPubKey']['desc']
        scan_result = n1.scantxoutset('start', [coinbase_output_descriptor])
        assert_equal(scan_result['success'], True)
        assert_equal(scan_result['txouts'], snapshot_num_coins)
        assert_equal(scan_result['height'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(scan_result['bestblock'], snapshot_hash)
        scan_utxos = [(coin['txid'], coin['vout']) for coin in scan_result['unspents']]
        assert (coinbase_tx['txid'], 0) in scan_utxos

        txout_result = n1.gettxout(coinbase_tx['txid'], 0)
        assert_equal(txout_result['scriptPubKey']['desc'], coinbase_output_descriptor)

        def check_tx_counts(final: bool) -> None:
            """Check nTx and nChainTx intermediate values right after loading
            the snapshot, and final values after the snapshot is validated."""
            for height, block in blocks.items():
                tx = n1.getblockheader(block.hash)["nTx"]
                stats = n1.getchaintxstats(nblocks=1, blockhash=block.hash)
                chain_tx = stats.get("txcount", None)
                window_tx_count = stats.get("window_tx_count", None)
                tx_rate = stats.get("txrate", None)
                window_interval = stats.get("window_interval")

                # Intermediate nTx of the starting block should be set, but nTx of
                # later blocks should be 0 before they are downloaded.
                # The window_tx_count of one block is equal to the blocks tx count.
                # If the window tx count is unknown, the value is missing.
                # The tx_rate is calculated from window_tx_count and window_interval
                # when possible.
                if final or height == START_HEIGHT:
                    assert_equal(tx, block.tx)
                    assert_equal(window_tx_count, tx)
                    if window_interval > 0:
                        assert_approx(tx_rate, window_tx_count / window_interval, vspan=0.1)
                    else:
                        assert_equal(tx_rate, None)
                else:
                    assert_equal(tx, 0)
                    assert_equal(window_tx_count, None)

                # Intermediate nChainTx of the starting block and snapshot block
                # should be set, but others should be None until they are downloaded.
                if final or height in (START_HEIGHT, SNAPSHOT_BASE_HEIGHT):
                    assert_equal(chain_tx, block.chain_tx)
                else:
                    assert_equal(chain_tx, None)

        check_tx_counts(final=False)

        normal, snapshot = n1.getchainstates()["chainstates"]
        assert_equal(normal['blocks'], START_HEIGHT)
        assert_equal(normal.get('snapshot_blockhash'), None)
        assert_equal(normal['validated'], True)
        assert_equal(snapshot['blocks'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(snapshot['snapshot_blockhash'], dump_output['base_hash'])
        assert_equal(snapshot['validated'], False)

        assert_equal(n1.getblockchaininfo()["blocks"], SNAPSHOT_BASE_HEIGHT)

        self.log.info("Submit a stale block that forked off the chain before the snapshot")
        # Normally a block like this would not be downloaded, but if it is
        # submitted early before the background chain catches up to the fork
        # point, it winds up in m_blocks_unlinked and triggers a corner case
        # that previously crashed CheckBlockIndex.
        n1.submitblock(stale_block)
        n1.getchaintips()
        n1.getblock(stale_hash)

        self.log.info("Submit a spending transaction for a snapshot chainstate coin to the mempool")
        # spend the coinbase output of the first block that is not available on node1
        spend_coin_blockhash = n1.getblockhash(START_HEIGHT + 1)
        assert_raises_rpc_error(-1, "Block not available (not fully downloaded)", n1.getblock, spend_coin_blockhash)
        prev_tx = n0.getblock(spend_coin_blockhash, 3)['tx'][0]
        prevout = {"txid": prev_tx['txid'], "vout": 0, "scriptPubKey": prev_tx['vout'][0]['scriptPubKey']['hex']}
        privkey = n0.get_deterministic_priv_key().key
        raw_tx = n1.createrawtransaction([prevout], {getnewdestination()[2]: 24.99})
        signed_tx = n1.signrawtransactionwithkey(raw_tx, [privkey], [prevout])['hex']
        signed_txid = tx_from_hex(signed_tx).txid_hex

        assert n1.gettxout(prev_tx['txid'], 0) is not None
        n1.sendrawtransaction(signed_tx)
        assert signed_txid in n1.getrawmempool()
        assert not n1.gettxout(prev_tx['txid'], 0)

        PAUSE_HEIGHT = FINAL_HEIGHT - 40

        self.log.info(f"Sync node up to height {PAUSE_HEIGHT}")
        # During snapshot tip sync, the node must remain in 'limited' mode.
        self.assert_only_network_limited_service(n1)
        dumb_sync_blocks(src=n0, dst=n1, height=PAUSE_HEIGHT)

        self.log.info("Checking that blocks are segmented on disk")
        assert self.has_blockfile(n1, "00000"), "normal blockfile missing"
        assert self.has_blockfile(n1, "00001"), "assumed blockfile missing"
        assert not self.has_blockfile(n1, "00002"), "too many blockfiles"

        # The node must remain in 'limited' mode
        self.assert_only_network_limited_service(n1)

        # Send snapshot block to n1 out of order. This makes the test less
        # realistic because normally the snapshot block is one of the last
        # blocks downloaded, but its useful to test because it triggers more
        # corner cases in ReceivedBlockTransactions() and CheckBlockIndex()
        # setting and testing nChainTx values, and it exposed previous bugs.
        snapshot_hash = n0.getblockhash(SNAPSHOT_BASE_HEIGHT)
        snapshot_block = n0.getblock(snapshot_hash, 0)
        n1.submitblock(snapshot_block)

        self.connect_nodes(0, 1)

        self.log.info(f"Ensuring snapshot chain syncs to tip. ({FINAL_HEIGHT})")
        self.wait_until(lambda: n1.getchainstates()['chainstates'][-1]['blocks'] == FINAL_HEIGHT)
        self.sync_blocks(nodes=(n0, n1))

        self.log.info("Ensuring background validation completes")
        self.wait_until(lambda: len(n1.getchainstates()['chainstates']) == 1)

        # Since n1 is a pruned node, it will not signal NODE_NETWORK after
        # completing the background sync.
        self.assert_only_network_limited_service(n1)

        # Ensure indexes have synced.
        completed_idx_state = {
            'basic block filter index': COMPLETE_IDX,
            'coinstatsindex': COMPLETE_IDX,
        }
        self.wait_until(lambda: n1.getindexinfo() == completed_idx_state)

        self.log.info("Re-check nTx and nChainTx values")
        check_tx_counts(final=True)

        for i in (0, 1):
            n = self.nodes[i]
            self.log.info(f"Restarting node {i} to ensure (Check|Load)BlockIndex passes")
            with self.assert_disk_cleanup(n, i == 1):
                self.restart_node(i, extra_args=self.extra_args[i])

            assert_equal(n.getblockchaininfo()["blocks"], FINAL_HEIGHT)

            chainstate, = n.getchainstates()['chainstates']
            assert_equal(chainstate['blocks'], FINAL_HEIGHT)

            if i != 0:
                # Ensure indexes have synced for the assumeutxo node
                self.wait_until(lambda: n.getindexinfo() == completed_idx_state)


        # Node 2: all indexes + reindex
        # -----------------------------

        self.log.info("-- Testing all indexes + reindex")
        assert_equal(n2.getblockcount(), START_HEIGHT)
        assert 'NETWORK' in n2.getnetworkinfo()['localservicesnames']  # sanity check

        self.log.info(f"Loading snapshot into third node from {dump_output['path']}")
        loaded = n2.loadtxoutset(dump_output['path'])
        assert_equal(loaded['coins_loaded'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)

        # Even though n2 is a full node, it will unset the 'NETWORK' service flag during snapshot loading.
        # This indicates other peers that the node will temporarily not provide historical blocks.
        self.log.info("Check node2 updated the local services during snapshot load")
        self.assert_only_network_limited_service(n2)

        for reindex_arg in ['-reindex=1', '-reindex-chainstate=1']:
            self.log.info(f"Check that restarting with {reindex_arg} will delete the snapshot chainstate")
            self.restart_node(2, extra_args=[reindex_arg, *self.extra_args[2]])
            assert_equal(1, len(n2.getchainstates()["chainstates"]))
            for i in range(1, 300):
                block = n0.getblock(n0.getblockhash(i), 0)
                n2.submitheader(block)
            loaded = n2.loadtxoutset(dump_output['path'])
            assert_equal(loaded['coins_loaded'], SNAPSHOT_BASE_HEIGHT)
            assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)

        normal, snapshot = n2.getchainstates()['chainstates']
        assert_equal(normal['blocks'], START_HEIGHT)
        assert_equal(normal.get('snapshot_blockhash'), None)
        assert_equal(normal['validated'], True)
        assert_equal(snapshot['blocks'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(snapshot['snapshot_blockhash'], dump_output['base_hash'])
        assert_equal(snapshot['validated'], False)

        self.log.info("Check that loading the snapshot again will fail because there is already an active snapshot.")
        msg = "Unable to load UTXO snapshot: Can't activate a snapshot-based chainstate more than once"
        assert_raises_rpc_error(-32603, msg, n2.loadtxoutset, dump_output['path'])

        # Upon restart, the node must stay in 'limited' mode until the background
        # chain sync completes.
        self.restart_node(2, extra_args=self.extra_args[2], wait_for_full_init=False)
        self.assert_only_network_limited_service(n2)

        self.connect_nodes(0, 2)
        self.wait_until(lambda: n2.getchainstates()['chainstates'][-1]['blocks'] == FINAL_HEIGHT)
        self.sync_blocks(nodes=(n0, n2))

        self.log.info("Ensuring background validation completes")
        self.wait_until(lambda: len(n2.getchainstates()['chainstates']) == 1)

        # Once background chain sync completes, the full node must start offering historical blocks again.
        self.wait_until(lambda: {'NETWORK', 'NETWORK_LIMITED'}.issubset(n2.getnetworkinfo()['localservicesnames']))

        completed_idx_state = {
            'basic block filter index': COMPLETE_IDX,
            'coinstatsindex': COMPLETE_IDX,
            'txindex': COMPLETE_IDX,
        }
        self.wait_until(lambda: n2.getindexinfo() == completed_idx_state)

        for i in (0, 2):
            n = self.nodes[i]
            self.log.info(f"Restarting node {i} to ensure (Check|Load)BlockIndex passes")
            with self.assert_disk_cleanup(n, i == 2):
                self.restart_node(i, extra_args=self.extra_args[i])

            assert_equal(n.getblockchaininfo()["blocks"], FINAL_HEIGHT)

            chainstate, = n.getchainstates()['chainstates']
            assert_equal(chainstate['blocks'], FINAL_HEIGHT)

            if i != 0:
                # Ensure indexes have synced for the assumeutxo node
                self.wait_until(lambda: n.getindexinfo() == completed_idx_state)

        self.log.info("Test -reindex-chainstate of an assumeutxo-synced node")
        self.restart_node(2, extra_args=[
            '-reindex-chainstate=1', *self.extra_args[2]])
        assert_equal(n2.getblockchaininfo()["blocks"], FINAL_HEIGHT)
        self.wait_until(lambda: n2.getblockcount() == FINAL_HEIGHT)

        self.log.info("Test -reindex of an assumeutxo-synced node")
        self.restart_node(2, extra_args=['-reindex=1', *self.extra_args[2]])
        self.connect_nodes(0, 2)
        self.wait_until(lambda: n2.getblockcount() == FINAL_HEIGHT)

        self.test_snapshot_in_a_divergent_chain(dump_output['path'])

        # The following test cleans node2 and node3 chain directories.
        self.test_sync_from_assumeutxo_node(snapshot=dump_output)

        self.test_sync_to_most_work_chain_after_background_validation()

        self.test_load_headers_file(n0, headers_file, headers_base, dump_output4, dump_output)

    def test_load_headers_file(self, miner, headers_file, headers_base, other_height, utxo_dump):
        """-assumeutxo loads the two files a node's datadir would otherwise build
        by downloading: -auheaders puts the header chain in the block index, and
        -autxout the UTXO set in the node's own chainstate, both held against the
        assumeutxo commitment in chainparams first. The node then runs on what was
        loaded, in the same run: with only the header chain it has nothing
        connected and waits for the UTXO set, and with the UTXO set that becomes
        its chainstate, with the snapshot's base as its tip."""
        self.log.info("Testing loading a header chain file at startup")

        loaded = self.nodes[3]
        self.stop_node(3)
        self.cleanup_folder(loaded.chain_path)
        # A node with an empty chain directory, so what it has afterwards is what
        # the load put there.

        # The options are all or nothing, and saying so does not read any file.
        loaded.assert_start_raises_init_error(
            extra_args=[f"-auheaders={headers_file}"],
            expected_msg="Error: -auheaders and -autxout only mean something with -assumeutxo.",
            match=ErrorMatch.FULL_TEXT)
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo"],
            expected_msg="Error: -assumeutxo needs -auheaders.",
            match=ErrorMatch.FULL_TEXT)
        # -autxout needs the node in prune mode: the chainstate it writes is one
        # whose blocks have no data, and a node refuses to read that back unless
        # the blocks can read as pruned rather than missing.
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo", f"-auheaders={headers_file}", f"-autxout={utxo_dump['path']}"],
            expected_msg="Error: -autxout needs -prune:",
            match=ErrorMatch.PARTIAL_REGEX)

        # Which snapshot the files have to be is the value of -assumeutxo: a
        # height, or 1 for the highest height the chain commits to. A chain with
        # no snapshot at the height asked for, a value that is not a height, and
        # an entry no header file can be held against are all mistakes in the
        # options, and none of them reads a file.
        self.log.info("Checking the snapshot to load is named by -assumeutxo")
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo=300", f"-auheaders={headers_file}"],
            expected_msg="Error: -assumeutxo: regtest has no snapshot at height 300; its snapshots are at 110, 200, 299",
            match=ErrorMatch.FULL_TEXT)
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo=height", f"-auheaders={headers_file}"],
            expected_msg="Error: -assumeutxo=height is not a snapshot height, and not 1 for the highest",
            match=ErrorMatch.FULL_TEXT)
        # The entry at 110 exists for a unit test's chain and carries no header
        # commitment, so there is nothing to check a header file against.
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo=110", f"-auheaders={headers_file}"],
            expected_msg="Error: -assumeutxo: the snapshot at height 110 has no header commitment, so a header file cannot be checked against it",
            match=ErrorMatch.FULL_TEXT)

        # A file that is not the chain the entry commits to is refused, and the
        # index is left as it was: nothing is accepted until the whole of the file
        # has been checked.
        self.log.info("Checking a file the commitment does not cover is refused and changes nothing")
        # A count after the genesis record: the commitment covers it and no
        # header does, so the file folds to something else while every header in
        # it is still one the accept path is happy with.
        altered = bytearray(headers_file.read_bytes())
        altered[80] = 0x02
        not_the_chain = headers_file.with_name("not-the-chain.dat")
        not_the_chain.write_bytes(altered)
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo", f"-auheaders={not_the_chain}"],
            expected_msg=f"is not the chain committed to at height {SNAPSHOT_BASE_HEIGHT}",
            match=ErrorMatch.PARTIAL_REGEX)

        # Truncated, so it ends in the middle of a record: a file that reads as a
        # shorter chain is not a file that says what it holds.
        truncated = headers_file.with_name("truncated.dat")
        truncated.write_bytes(headers_file.read_bytes()[:100])
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo", f"-auheaders={truncated}"],
            expected_msg="bytes where a record belongs",
            match=ErrorMatch.PARTIAL_REGEX)

        # Neither of those got as far as the index, and neither wrote one either,
        # so a start on the datadir the load was given is a node at genesis.
        self.start_node(3)
        assert_equal(loaded.getblockchaininfo()["headers"], 0)
        assert_equal(loaded.getblockchaininfo()["blocks"], 0)
        self.stop_node(3)

        # A file for another chain is refused for being that, rather than for
        # ending at a block no entry covers: -assumeutxo named the snapshot, and
        # the file has to be it. A header chain to the block before the snapshot
        # is a real chain, and one the entry for 299 does not commit to; the
        # refusal comes before any of it is accepted, so the datadir is still a
        # node at genesis.
        self.log.info("Checking files that are not the snapshot -assumeutxo named are refused")
        lower_out = miner.dumptxoutset(headers_path='headers-lower.dat', headers_only=True, rollback=SNAPSHOT_BASE_HEIGHT - 1)
        lower_headers = Path(lower_out['headers_path'])
        lower_hash = miner.getblockhash(SNAPSHOT_BASE_HEIGHT - 1)
        loaded.assert_start_raises_init_error(
            extra_args=[f"-assumeutxo={SNAPSHOT_BASE_HEIGHT}", f"-auheaders={lower_headers}"],
            expected_msg=f"Error: Loading with -assumeutxo failed: {lower_headers} ends at block {lower_hash} (height {SNAPSHOT_BASE_HEIGHT - 1}), where the snapshot is height {SNAPSHOT_BASE_HEIGHT} at block {headers_base}",
            match=ErrorMatch.FULL_TEXT)
        self.start_node(3)
        assert_equal(loaded.getblockchaininfo()["headers"], 0)
        self.stop_node(3)

        # The header chain on its own leaves nothing to cut over, so the run
        # leaves the node waiting for it: the headers are in the index, nothing is
        # connected, and the node runs rather than stopping. -assumeutxo=1 is the
        # highest height the chain commits to, the same snapshot the bare flag
        # picks, and 299 is that height here.
        self.start_node(3, extra_args=["-assumeutxo=1", f"-auheaders={headers_file}"])

        # The node has the headers and nothing else: no block data to go with
        # them, and a chainstate at genesis.
        assert_equal(loaded.getblockchaininfo()["headers"], SNAPSHOT_BASE_HEIGHT)
        assert_equal(loaded.getblockchaininfo()["blocks"], 0)
        assert_equal(loaded.getbestblockhash(), miner.getblockhash(0))
        # The loaded chain is the tip of the block index and has no data; the
        # active chain is still genesis, since the load brings no coins.
        loaded_tips = [tip for tip in loaded.getchaintips() if tip["height"] == SNAPSHOT_BASE_HEIGHT]
        assert_equal(len(loaded_tips), 1)
        assert_equal(loaded_tips[0]["hash"], headers_base)
        assert_equal(loaded_tips[0]["status"], "headers-only")

        # The UTXO half replaces the chainstate the node runs on, and what it is
        # for is the chain the snapshot's block is on. The one the loads above left
        # is at genesis, which is before that block, so this goes through, and the
        # coins become the node's own chainstate.
        self.log.info("Testing loading a UTXO set file as the node's own chainstate")
        self.stop_node(3)
        self.start_node(3, extra_args=[f"-assumeutxo={SNAPSHOT_BASE_HEIGHT}", f"-auheaders={headers_file}", f"-autxout={utxo_dump['path']}", "-prune=1"])

        # One chainstate, the node's own, at the snapshot's base: a node that had
        # downloaded, validated and pruned everything below it looks like this.
        info = loaded.getblockchaininfo()
        assert_equal(info["headers"], SNAPSHOT_BASE_HEIGHT)
        assert_equal(info["blocks"], SNAPSHOT_BASE_HEIGHT)
        assert_equal(info["bestblockhash"], headers_base)
        assert_equal(info["pruned"], True)
        chain_tips = loaded.getchaintips()
        assert_equal(len(chain_tips), 1)
        assert_equal(chain_tips[0]["height"], SNAPSHOT_BASE_HEIGHT)
        assert_equal(chain_tips[0]["status"], "active")
        # The coins are the set the entry commits to: the hash the dump reported
        # for this height is the hash the loaded chainstate has to have.
        assert_equal(loaded.gettxoutsetinfo()["hash_serialized_3"], utxo_dump["txoutset_hash"])

        # That chainstate now has the snapshot's chain and its block is the tip of
        # it, so a second load has nothing to do: the coins the node is running on
        # are the ones the set would give it, and the chain is already the one the
        # set is for. The load says so and leaves the node running on it.
        self.log.info("Checking a second load into a datadir the node has run on has nothing to do")
        self.stop_node(3)
        self.start_node(3, extra_args=["-assumeutxo", f"-auheaders={headers_file}", f"-autxout={utxo_dump['path']}", "-prune=1"])
        assert f"is an ancestor of the tip at height {SNAPSHOT_BASE_HEIGHT}" in loaded.debug_log_path.read_text()
        info = loaded.getblockchaininfo()
        assert_equal(info["blocks"], SNAPSHOT_BASE_HEIGHT)
        assert_equal(info["bestblockhash"], headers_base)
        assert_equal(loaded.gettxoutsetinfo()["hash_serialized_3"], utxo_dump["txoutset_hash"])
        self.stop_node(3)

        self.log.info("Checking a UTXO set file for another height is refused and changes nothing")
        self.cleanup_folder(loaded.chain_path)
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo", f"-auheaders={headers_file}", f"-autxout={other_height['path']}", "-prune=1"],
            # The heights are what say how far out the file is: 298 for the set,
            # and -assumeutxo picked the snapshot at 299, whose block is what the
            # header file ends at and what the coins would have to be for.
            expected_msg=rf"holds the UTXO set for block .+ \(height {SNAPSHOT_BASE_HEIGHT - 1}\), where the snapshot is height {SNAPSHOT_BASE_HEIGHT} at block {headers_base}",
            match=ErrorMatch.PARTIAL_REGEX)
        # The set was never written, and the load publishes nothing of a file it
        # refuses: what the datadir has is the header chain the entry commits to,
        # which is what loading that file on its own leaves.
        assert_equal((loaded.chain_path / "chainstate.new").exists(), False)
        self.start_node(3)
        assert_equal(loaded.getblockchaininfo()["blocks"], 0)
        assert_equal(loaded.getblockchaininfo()["headers"], SNAPSHOT_BASE_HEIGHT)
        loaded_tips = [tip for tip in loaded.getchaintips() if tip["hash"] == headers_base]
        assert_equal([tip["status"] for tip in loaded_tips], ["headers-only"])
        self.stop_node(3)

        # A chain that has run part of the way to the snapshot's block is one the
        # node has built for itself. The load would take the coins away from it and
        # start the chain again from that block, where what an operator wants is
        # the chainstate gone and the node started again, so it stops instead of
        # cutting over: the height it names is the one the node had reached.
        self.log.info("Checking a chain below the snapshot's block is refused")
        self.start_node(3, extra_args=["-stopatheight=110"])
        # The peer is what the node needs to reach 110, and connect_nodes waits for
        # the connection to be visible: that wait can land on a node that has
        # already stopped, which is the point of the case, so it is not an error.
        try:
            self.connect_nodes(0, 3)
        except Exception:
            pass
        loaded.wait_until_stopped()
        loaded.assert_start_raises_init_error(
            extra_args=["-assumeutxo", f"-auheaders={headers_file}", f"-autxout={utxo_dump['path']}", "-prune=1"],
            expected_msg=f"Error: Loading with -assumeutxo failed: .+ has a chain to height [0-9]+, below the block at height {SNAPSHOT_BASE_HEIGHT} that the snapshot is for: delete the chainstate and start again",
            match=ErrorMatch.PARTIAL_REGEX)

        # While the node is waiting for the chainstate, a peer with a chain does
        # not get blocks pulled from it: what it will run on is the UTXO set it is
        # waiting for, not a chain built from blocks. Headers are not blocks.
        self.log.info("Checking that no block is downloaded while the node waits")
        self.cleanup_folder(loaded.chain_path)
        self.start_node(3, extra_args=["-assumeutxo", f"-auheaders={headers_file}"])
        self.connect_nodes(0, 3)
        self.wait_until(lambda: loaded.getblockchaininfo()["headers"] == miner.getblockchaininfo()["headers"])
        ensure_for(duration=3, f=lambda: loaded.getblockchaininfo()["blocks"] == 0)
        assert_equal(loaded.getbestblockhash(), miner.getblockhash(0))

        # The mempool file is not read while the node waits: the chainstate is at
        # genesis, so every transaction in it would be rejected for spending coins
        # the node does not have yet. The log says so, and the pool is empty.
        assert "Not loading the mempool while the node waits for its snapshot" in loaded.debug_log_path.read_text()
        assert_equal(loaded.getmempoolinfo()["size"], 0)

        # rpc works as it does on any node at genesis, except that a block from
        # outside is not a block this node can use: block 1 builds on genesis, so
        # without the guard in ProcessNewBlock it would be connected and the chain
        # would move off genesis before the snapshot has arrived.
        assert_equal(loaded.submitblock(miner.getblock(miner.getblockhash(1), 0)), "inconclusive")
        assert_equal(loaded.getblockchaininfo()["blocks"], 0)
        assert_equal(loaded.getbestblockhash(), miner.getblockhash(0))

        # A block it is handed while it waits is dropped with it: the node says so
        # in its log and never reads the block, so it has no data for it.
        base_block = miner.getblock(headers_base, 0)
        peer = loaded.add_p2p_connection(P2PInterface())
        with loaded.assert_debug_log(["Unexpected block message received from peer"], unexpected_msgs=["received block"], timeout=10):
            peer.send_without_ping(msg_block(from_hex(CBlock(), base_block)))
        assert_raises_rpc_error(-1, "Block not available", loaded.getblock, headers_base, 0)
        loaded.disconnect_p2ps()
        self.stop_node(3)

        # The set it was waiting for arrives, and the flag goes with the load: the
        # same block is read now rather than dropped, so the node goes on to build
        # its chain from blocks on top of the snapshot's base.
        self.start_node(3, extra_args=["-assumeutxo", f"-auheaders={headers_file}", f"-autxout={utxo_dump['path']}", "-prune=1"])
        assert_equal(loaded.getblockchaininfo()["blocks"], SNAPSHOT_BASE_HEIGHT)
        peer = loaded.add_p2p_connection(P2PInterface())
        with loaded.assert_debug_log(["received block"], unexpected_msgs=["Unexpected block message received from peer"], timeout=10):
            peer.send_without_ping(msg_block(from_hex(CBlock(), base_block)))
        loaded.disconnect_p2ps()
        self.stop_node(3)

@dataclass
class Block:
    hash: str
    tx: int
    chain_tx: int

if __name__ == '__main__':
    AssumeutxoTest(__file__).main()
