"""Offline tests for the derived explorer index, live view and API bounds."""

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import explorer_index as index  # noqa: E402


PROFILE = "ab" * 32
ROOT = "cd" * 32
CURSOR = (2**63 - 1, 2**63 - 1)
ADDRESSES = (
    "testmont1qyqqqqgzqvzq2ps8pqys5zcvp58q7yq3zgfsxp6xum",
    "testmont1qyqqqqgzqvzq8ps8pqys5zcvp58q7yq3zgfsnsep56",
    "testmont1qyqqqqgzqvzq9ps8pqys5zcvp58q7yq3zgfs7trd3t",
    "testmont1qyqqqqgzqvzqfps8pqys5zcvp58q7yq3zgfserdv0k",
    "testmont1qyqqqqgzqvzqgps8pqys5zcvp58q7yq3zgfst6q2e2",
    "testmont1qyqqqqgzqvzqpps8pqys5zcvp58q7yq3zgfsy574mq",
    "testmont1qyqqqqgzqvzqrps8pqys5zcvp58q7yq3zgfsf0ye73",
    "testmont1qyqqqqgzqvzqxps8pqys5zcvp58q7yq3zgfspf58zx",
    "testmont1qyqqqqgzqvzqyps8pqys5zcvp58q7yq3zgfsvjwt8h",
    "testmont1qyqqqqgzqvzqzps8pqys5zcvp58q7yq3zgfsmkflgd",
)


def txid(number):
    return f"{number:064x}"


def header(number):
    return {"timestamp": str(1_000 + 90 * number), "version": 1, "bits": "2100ffff",
            "merkle_root": "ef" * 32, "size_bytes": 200}


def database(directory):
    db = index.open_writer(str(Path(directory) / "explorer.sqlite"), PROFILE)
    with db:
        db.execute("INSERT INTO block VALUES (0,?,NULL,NULL,0)", (ROOT,))
    return db


def add(db, number, parent, txs):
    identifier = txid(10_000 + number)
    index.append(db, number, identifier, parent, header(number), txs)
    return identifier


def coinbase(number, address, atoms=100):
    return (txid(number), 150, True, False, [], [(address, atoms)])


def funding(number, outputs):
    """One confirmed coinbase transaction paying several transparent addresses."""
    return (txid(number), 150, True, False, [], outputs)


def listed(db, limit=index.ADDRESS_PAGE, after=None):
    page = index.list_addresses(db, after, limit)
    return page, {row["address"]: row for row in page["addresses"]}


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def make_db(self):
        db = database(self.temp.name)
        self.addCleanup(db.close)
        return db

    def test_keyset_pagination_is_bounded_complete_and_gap_free(self):
        db = self.make_db()
        parent = ROOT
        for number in range(1, 31):
            parent = add(db, number, parent, [coinbase(number, f"addr{number}")])

        first = index.list_blocks(db, None, None, 12)
        self.assertEqual([int(row["height"]) for row in first["blocks"]],
                         list(range(30, 18, -1)))
        self.assertEqual(set(first), {"blocks", "next_before", "previous_after"})
        self.assertEqual(set(first["blocks"][0]),
                         {"height", "id", "parent", "timestamp", "transaction_count"})
        self.assertEqual(first["next_before"], "19")
        self.assertIsNone(first["previous_after"])
        self.assertEqual(first["blocks"][0]["timestamp"], str(1_000 + 90 * 30))
        self.assertEqual(first["blocks"][0]["transaction_count"], 1)

        seen = []
        cursor = None
        while True:
            page = index.list_blocks(db, cursor, None, 7)
            seen.extend(int(row["height"]) for row in page["blocks"])
            if page["next_before"] is None:
                break
            self.assertLessEqual(int(page["next_before"]), int(page["blocks"][-1]["height"]))
            cursor = int(page["next_before"])
        self.assertEqual(seen, list(range(30, 0, -1)))

        newer = index.list_blocks(db, None, 18, 5)
        self.assertEqual([int(row["height"]) for row in newer["blocks"]],
                         [23, 22, 21, 20, 19])
        self.assertEqual(newer["previous_after"], "23")
        self.assertEqual(newer["next_before"], "19")
        latest = index.list_blocks(db, None, 27, 5)
        self.assertEqual([int(row["height"]) for row in latest["blocks"]], [30, 29, 28])
        self.assertIsNone(latest["previous_after"])

        for before, after, limit in [(-1, None, 5), (None, None, 0), (None, None, 26),
                                     (10, 4, 5), (None, None, 100)]:
            with self.assertRaises(ValueError):
                index.list_blocks(db, before, after, limit)

    def test_reorg_restores_spends_and_unique_address_counts(self):
        db = self.make_db()
        parent = add(db, 1, ROOT, [coinbase(1, "alice")])
        parent = add(db, 2, parent, [(txid(2), 120, False, False, [(txid(1), 0)],
                                     [("alice", 40), ("bob", 60)])])
        third = add(db, 3, parent, [(txid(3), 120, False, False, [(txid(2), 0)],
                                    [("bob", 40)])])
        fourth = add(db, 4, third, [(txid(4), 120, False, False, [(txid(2), 1)],
                                    [("bob", 60)])])

        alice = index.address_summary(db, "alice", 0, CURSOR)
        self.assertEqual((alice["received"], alice["sent"], alice["balance"]),
                         ("140", "140", "0"))
        self.assertEqual((alice["transaction_count"], alice["received_transaction_count"],
                          alice["sent_transaction_count"]), (3, 2, 2))
        self.assertEqual(alice["count_scope"],
                         "confirmed-unique-transactions-including-self-and-change")
        bob = index.address_summary(db, "bob", 0, CURSOR)
        self.assertEqual((bob["received"], bob["sent"], bob["balance"]),
                         ("160", "60", "100"))
        self.assertEqual((bob["transaction_count"], bob["received_transaction_count"],
                          bob["sent_transaction_count"]), (3, 3, 1))

        index.detach(db, 4)
        bob = index.address_summary(db, "bob", 0, CURSOR)
        self.assertEqual((bob["received"], bob["sent"], bob["balance"]), ("100", "0", "100"))
        self.assertEqual((bob["transaction_count"], bob["received_transaction_count"],
                          bob["sent_transaction_count"]), (2, 2, 0))
        self.assertIsNone(db.execute(
            "SELECT spent_by FROM output WHERE id=? AND n=1", (txid(2),)).fetchone()[0])

        add(db, 4, third, [(txid(6), 120, False, False, [(txid(2), 1)],
                            [("bob", 30), ("alice", 30)])])
        bob = index.address_summary(db, "bob", 0, CURSOR)
        self.assertEqual((bob["received"], bob["sent"], bob["balance"]),
                         ("130", "60", "70"))
        self.assertEqual((bob["transaction_count"], bob["received_transaction_count"],
                          bob["sent_transaction_count"]), (3, 3, 1))
        alice = index.address_summary(db, "alice", 0, CURSOR)
        self.assertEqual((alice["received"], alice["sent"], alice["balance"]),
                         ("170", "140", "30"))
        self.assertEqual((alice["transaction_count"], alice["received_transaction_count"],
                          alice["sent_transaction_count"]), (4, 3, 2))

    def test_failed_append_rolls_back_all_index_mutations(self):
        db = self.make_db()
        parent = add(db, 1, ROOT, [coinbase(1, "alice")])
        parent = add(db, 2, parent, [(txid(2), 120, False, False, [(txid(1), 0)],
                                      [("alice", 40), ("bob", 60)])])
        before = index.address_summary(db, "bob", 0, CURSOR)
        with self.assertRaises(ValueError):
            index.append(db, 3, txid(10_003), parent, header(3), [
                (txid(3), 120, False, False, [(txid(999), 0)], [("bob", 60)]),
            ])
        self.assertEqual(index.index_tip(db), (2, parent))
        self.assertEqual(db.execute("SELECT COUNT(*) FROM block").fetchone()[0], 3)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM tx WHERE height=3").fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM movement WHERE height=3").fetchone()[0], 0)
        self.assertEqual(index.address_summary(db, "bob", 0, CURSOR), before)
        self.assertEqual(db.execute(
            "SELECT spent_by FROM output WHERE id=? AND n=0", (txid(1),)).fetchone()[0], txid(2))

    def test_search_cursor_parsing_and_address_pages_are_bounded(self):
        term, offset, before = index.parse_search(
            {"q": ["123"], "offset": ["24"], "before": ["10:2"]})
        self.assertEqual((term, offset, before), ("123", 24, (10, 2)))
        self.assertEqual(index.parse_search({"q": ["0"]}), ("0", 0, CURSOR))
        for params in [{"q": ["1", "2"]}, {"q": ["x" * 65]}, {"q": ["1"], "before": ["1"]},
                       {"q": ["1"], "before": ["1:2:3"]}, {"q": ["1"], "offset": ["-1"]},
                       {"q": ["1"], "unknown": ["1"]}]:
            with self.assertRaises(ValueError):
                index.parse_search(params)

        self.assertEqual(index.parse_history({}), (None, None, index.HISTORY_PAGE))
        self.assertEqual(index.parse_history({"before": ["9"], "limit": ["5"]}),
                         (9, None, 5))
        self.assertEqual(index.parse_history({"after": ["9"], "limit": ["25"]}),
                         (None, 9, 25))
        for params in [{"before": ["9"], "after": ["3"]}, {"limit": ["0"]},
                       {"limit": ["26"]}, {"limit": ["x"]}, {"before": ["-1"]},
                       {"offset": ["2"]}]:
            with self.assertRaises(ValueError):
                index.parse_history(params)

    def test_address_list_orders_by_address_only(self):
        db = self.make_db()
        # Balances deliberately decrease as the addresses ascend.
        add(db, 1, ROOT, [funding(1, [
            (ADDRESSES[0], 100), (ADDRESSES[1], 500), (ADDRESSES[2], 300),
        ])])

        page, rows = listed(db, limit=10)
        self.assertEqual([row["address"] for row in page["addresses"]],
                         list(ADDRESSES[:3]))
        self.assertEqual([row["balance"] for row in page["addresses"]],
                         ["100", "500", "300"])
        self.assertEqual(set(page), {"count_scope", "addresses", "next_after"})
        self.assertEqual(page["count_scope"],
                         "confirmed-unique-transactions-including-self-and-change")
        self.assertIsNone(page["next_after"])
        self.assertEqual(set(page["addresses"][0]), {
            "address", "balance", "received", "sent",
            "tx_count", "received_count", "sent_count",
        })
        for row in rows.values():
            self.assertEqual(int(row["balance"]),
                             int(row["received"]) - int(row["sent"]))
            self.assertEqual((row["tx_count"], row["received_count"], row["sent_count"]),
                             (1, 1, 0))

    def test_address_keyset_pagination_is_complete_and_duplicate_free(self):
        db = self.make_db()
        add(db, 1, ROOT, [funding(1, [(address, 100) for address in ADDRESSES])])

        seen, after, pages = [], None, 0
        while True:
            page = index.list_addresses(db, after, 3)
            self.assertLessEqual(len(page["addresses"]), 3)
            seen.extend(row["address"] for row in page["addresses"])
            if page["next_after"] is None:
                break
            last = page["addresses"][-1]
            self.assertEqual(page["next_after"], last["address"])
            self.assertEqual(index.parse_addresses(
                {"after": [page["next_after"]], "limit": ["3"]}),
                (page["next_after"], 3))
            after = page["next_after"]
            pages += 1
            self.assertLess(pages, 10)

        self.assertEqual(seen, list(ADDRESSES))
        self.assertEqual(len(seen), len(set(seen)))

        first = index.list_addresses(db, None, 2)
        self.assertEqual([row["address"] for row in first["addresses"]],
                         list(ADDRESSES[:2]))
        self.assertEqual(first["next_after"], ADDRESSES[1])
        second = index.list_addresses(db, first["next_after"], 2)
        self.assertEqual([row["address"] for row in second["addresses"]],
                         list(ADDRESSES[2:4]))

    def test_amounts_beyond_signed_64_bit_stay_exact(self):
        db = self.make_db()
        address = ADDRESSES[0]
        received = 2**63 + 12_345
        with db:
            db.execute("INSERT INTO address VALUES (?,?,?,?,?,?)",
                       (address, str(received), "7", 3, 2, 1))

        row = index.list_addresses(db, None, 10)["addresses"][0]
        self.assertEqual(row["received"], str(received))
        self.assertEqual(row["sent"], "7")
        self.assertEqual(row["balance"], str(received - 7))
        self.assertEqual(index.address_summary(db, address, 0, CURSOR)["balance"],
                         str(received - 7))

        # Python integer addition keeps the TEXT totals exact; a signed SQLite
        # INTEGER balance would overflow at this magnitude.
        index.change_total(db, address, 2**63, 0, 1, 1, 0)
        row = index.address_summary(db, address, 0, CURSOR)
        self.assertEqual(row["received"], str(received + 2**63))
        self.assertEqual(row["sent"], "7")
        self.assertEqual(row["balance"], str(received + 2**63 - 7))
        self.assertEqual((row["transaction_count"], row["received_transaction_count"],
                          row["sent_transaction_count"]), (4, 3, 1))

    def test_address_list_reports_confirmed_amounts_and_unique_counts(self):
        db = self.make_db()
        parent = add(db, 1, ROOT, [coinbase(1, "alice")])
        parent = add(db, 2, parent, [(txid(2), 120, False, False, [(txid(1), 0)],
                                     [("alice", 40), ("bob", 60)])])
        parent = add(db, 3, parent, [(txid(3), 120, False, False, [(txid(2), 0)],
                                     [("bob", 40)])])
        add(db, 4, parent, [(txid(4), 120, False, False, [(txid(2), 1)],
                             [("bob", 60)])])

        page, rows = listed(db, limit=10)
        self.assertEqual(set(rows), {"alice", "bob"})
        for name in ("alice", "bob"):
            summary = index.address_summary(db, name, 0, CURSOR)
            row = rows[name]
            self.assertEqual(
                (row["balance"], row["received"], row["sent"]),
                (summary["balance"], summary["received"], summary["sent"]))
            self.assertEqual(
                (row["tx_count"], row["received_count"], row["sent_count"]),
                (summary["transaction_count"], summary["received_transaction_count"],
                 summary["sent_transaction_count"]))
        self.assertEqual((rows["bob"]["balance"], rows["bob"]["tx_count"],
                          rows["bob"]["received_count"], rows["bob"]["sent_count"]),
                         ("100", 3, 3, 1))

    def test_address_list_rolls_back_detached_balances_and_counts(self):
        db = self.make_db()
        parent = add(db, 1, ROOT, [coinbase(1, "alice")])
        parent = add(db, 2, parent, [(txid(2), 120, False, False, [(txid(1), 0)],
                                     [("bob", 60), ("carol", 40)])])
        add(db, 3, parent, [(txid(3), 120, False, False, [(txid(2), 0)],
                             [("dave", 50), ("bob", 10)])])

        _, before = listed(db, limit=10)
        self.assertEqual((before["dave"]["balance"], before["dave"]["tx_count"],
                          before["dave"]["received_count"], before["dave"]["sent_count"]),
                         ("50", 1, 1, 0))
        self.assertEqual((before["bob"]["received"], before["bob"]["sent"],
                          before["bob"]["tx_count"], before["bob"]["sent_count"]),
                         ("70", "60", 2, 1))

        index.detach(db, 3)

        page, after = listed(db, limit=10)
        self.assertNotIn("dave", after)
        self.assertEqual([row["address"] for row in page["addresses"]],
                         ["alice", "bob", "carol"])
        self.assertEqual((after["bob"]["received"], after["bob"]["sent"],
                          after["bob"]["balance"], after["bob"]["tx_count"],
                          after["bob"]["received_count"], after["bob"]["sent_count"]),
                         ("60", "0", "60", 1, 1, 0))
        self.assertIsNone(db.execute(
            "SELECT spent_by FROM output WHERE id=? AND n=0", (txid(2),)).fetchone()[0])

    def test_pending_rows_never_change_the_confirmed_address_list(self):
        db = self.make_db()
        add(db, 1, ROOT, [coinbase(1, "alice")])
        before = index.list_addresses(db, None, 10)
        with db:
            db.execute("INSERT INTO pending VALUES (?,?,?)", (txid(9_999), 500, 0))
        after = index.list_addresses(db, None, 10)
        self.assertEqual(after, before)
        self.assertEqual(after["addresses"][0]["balance"], "100")

    def test_address_page_parameters_are_validated_and_bounded(self):
        self.assertEqual(index.parse_addresses({}),
                         (None, index.ADDRESS_PAGE))
        self.assertEqual(index.parse_addresses(
            {"limit": ["5"], "after": [ADDRESSES[0]]}), (ADDRESSES[0], 5))
        for params in [
            {"limit": ["0"]}, {"limit": ["51"]}, {"limit": ["x"]},
            {"limit": ["1", "2"]}, {"after": ["100:addr"]}, {"after": [""]},
            {"after": ["addr"]}, {"after": ["testmont1" + "q" * 42]},
            {"after": [ADDRESSES[0][:-1] + "q"]},
            {"after": [ADDRESSES[0]], "before": ["2:x"]},
            {"offset": ["24"]}, {"unknown": ["1"]},
        ]:
            with self.assertRaises(ValueError, msg=repr(params)):
                index.parse_addresses(params)

        db = self.make_db()
        add(db, 1, ROOT, [funding(1, [("alpha", 10)])])
        for limit in (0, 51, -1, "1", True, 1.5):
            with self.assertRaises(ValueError, msg=repr(limit)):
                index.list_addresses(db, None, limit)
        for address in ("alpha", "", "testmont1" + "q" * 42, 5):
            with self.assertRaises(ValueError, msg=repr(address)):
                index.list_addresses(db, address, 10)

    def test_schema_migration_only_adds_and_backfills_counters(self):
        path = Path(self.temp.name) / "explorer-index.sqlite"
        address = ADDRESSES[0]
        received = 2**63 + 13
        old = sqlite3.connect(path)
        old.executescript(
            "CREATE TABLE address (id TEXT PRIMARY KEY, received TEXT NOT NULL,"
            " sent TEXT NOT NULL, balance INTEGER NOT NULL DEFAULT 0);"
            "CREATE TABLE movement (address TEXT NOT NULL, height INTEGER NOT NULL,"
            " pos INTEGER NOT NULL, txid TEXT NOT NULL, received TEXT NOT NULL,"
            " sent TEXT NOT NULL, PRIMARY KEY(address,height,pos));"
            f"INSERT INTO address VALUES ('{address}','{received}','50',7);"
            f"INSERT INTO movement VALUES ('{address}',1,0,'tx-1','{2**63}','40');"
            f"INSERT INTO movement VALUES ('{address}',2,1,'tx-2','13','10');")
        old.commit()
        old.close()

        db = index.open_writer(str(path), PROFILE)
        try:
            # The migration only adds the three counters: a stale legacy column
            # stays untouched and is never read, written or indexed on upgrade.
            self.assertEqual(
                [row[1] for row in db.execute("PRAGMA table_info(address)")],
                ["id", "received", "sent", "balance", "tx_count",
                 "received_count", "sent_count"])
            self.assertEqual(
                db.execute("SELECT balance FROM address WHERE id=?", (address,)).fetchone(),
                (7,))
            self.assertEqual(
                db.execute("SELECT received,sent,tx_count,received_count,"
                           "sent_count FROM address WHERE id=?", (address,)).fetchone(),
                (str(received), "50", 2, 2, 2))
            page, rows = listed(db, limit=10)
            self.assertEqual([row["address"] for row in page["addresses"]], [address])
            self.assertEqual(rows[address]["received"], str(received))
            self.assertEqual(rows[address]["balance"], str(received - 50))
            self.assertEqual(index.address_summary(db, address, 0, CURSOR)["balance"],
                             str(received - 50))
        finally:
            db.close()

        again = index.open_writer(str(path), PROFILE)
        try:
            self.assertEqual(
                again.execute("SELECT received,tx_count,received_count,sent_count "
                              "FROM address WHERE id=?", (address,)).fetchone(),
                (str(received), 2, 2, 2))
        finally:
            again.close()

    def test_fresh_schema_has_no_balance_column_or_index(self):
        db = self.make_db()
        self.assertEqual([row[1] for row in db.execute("PRAGMA table_info(address)")],
                         ["id", "received", "sent", "tx_count", "received_count",
                          "sent_count"])
        # Only the implicit primary-key index exists; none references a balance.
        self.assertEqual(db.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='address'"
            " AND sql IS NOT NULL").fetchall(), [])


def stats(tip, number, available=True):
    if not available:
        return {"estimated": True, "available": False, "reason": "insufficient-history",
                "tip": tip, "height": str(number)}
    return {"estimated": True, "available": True,
            "method": "validated-chainwork-over-header-time",
            "tip": tip, "height": str(number), "window_from_height": str(number - 2),
            "sample_blocks": "2", "elapsed_seconds": "180", "minimum_intervals": 2,
            "difficulty": "123456789", "difficulty_scope": "expected-hashes-per-block",
            "average_block_interval_seconds": "90.000", "estimated_hashrate": "1000",
            "estimated_hashrate_human": "1 kH/s",
            "estimated_hashrate_unit": "hashes/second", "note": "Estimate."}


def mempool(count=2, tip=txid(10_004), number=4):
    entries = [{"id": txid(200 + rank), "size_bytes": 200 + rank}
               for rank in range(min(count, index.MEMPOOL_ROWS))]
    return {"unconfirmed": True, "status": "pending", "scope": "local-mempool-view",
            "count": count, "offset": 0, "limit": index.MEMPOOL_ROWS,
            "truncated": count > len(entries), "transactions": entries}


class FakeNode:
    def __init__(self, statistics, pool, tip, number):
        self.documents = {
            "status": {"profile": PROFILE, "read_only": True, "stopped": False,
                       "tip": tip, "height": str(number)},
            "explorer-stats": statistics,
            "explorer-mempool": pool,
        }
        self.calls = []

    def __call__(self, method, params=None):
        self.calls.append((method, params))
        return self.documents[method]


class LiveViewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = database(self.temp.name)
        self.addCleanup(self.db.close)

    def connect(self, node):
        @contextmanager
        def connection():
            yield node
        return connection

    def test_live_snapshot_is_validated_bounded_and_replaced_atomically(self):
        tip = txid(10_004)
        node = FakeNode(stats(tip, 4), mempool(), tip, 4)
        index.refresh_live(self.db, self.connect(node), PROFILE)
        live = index.read_live(self.db, now=time.time())
        self.assertTrue(live["network"]["available"])
        self.assertEqual(live["network"]["tip"], tip)
        self.assertEqual(live["network"]["height"], "4")
        self.assertEqual(live["network"]["sample_blocks"], 2)
        self.assertEqual(live["network"]["estimated_hashrate_human"], "1 kH/s")
        self.assertEqual(live["mempool"]["status"], "unconfirmed")
        self.assertEqual(live["mempool"]["count"], 2)
        self.assertFalse(live["mempool"]["truncated"])
        self.assertEqual(len(live["mempool"]["transactions"]), 2)
        self.assertEqual(live["mempool"]["transactions"][0]["status"], "pending")

        newer = txid(10_005)
        node.documents["status"]["tip"] = newer
        node.documents["status"]["height"] = "5"
        node.documents["explorer-stats"] = stats(newer, 5)
        node.documents["explorer-mempool"] = mempool(1, newer, 5)
        index.refresh_live(self.db, self.connect(node), PROFILE)
        live = index.read_live(self.db, now=time.time())
        self.assertEqual(live["network"]["tip"], newer)
        self.assertEqual(live["mempool"]["node_height"], "5")
        self.assertEqual(live["mempool"]["count"], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 1)

        summary = index.index_summary(self.db)
        self.assertEqual(summary["network"]["tip"], newer)
        self.assertEqual(summary["mempool"]["count"], 1)
        self.assertLessEqual(len(summary["blocks"]), index.HISTORY_PAGE)
        self.assertEqual(set(summary), {"generated_at", "indexed_height", "indexed_tip",
                                        "blocks", "next_before", "network", "mempool"})
        self.assertEqual(set(summary["network"]), {
            "estimated", "available", "observed_at", "age_seconds", "method", "tip", "height",
            "window_from_height", "sample_blocks", "elapsed_seconds",
            "average_block_interval_seconds", "difficulty", "estimated_hashrate",
            "estimated_hashrate_human", "estimated_hashrate_unit",
        })
        self.assertEqual(set(summary["mempool"]), {
            "source", "status", "scope", "observed_at", "age_seconds", "node_tip",
            "node_height", "count", "truncated", "transactions",
        })
        self.assertEqual(set(summary["mempool"]["transactions"][0]),
                         {"id", "size_bytes", "status"})

    def test_reorged_statistics_cannot_mix_with_a_newer_mempool_view(self):
        tip = txid(10_004)
        node = FakeNode(stats(tip, 4), mempool(), tip, 4)
        index.refresh_live(self.db, self.connect(node), PROFILE)
        node.documents["status"]["tip"] = txid(10_005)
        node.documents["status"]["height"] = "5"
        with self.assertRaises(ValueError):
            index.refresh_live(self.db, self.connect(node), PROFILE)
        live = index.read_live(self.db, now=time.time())
        self.assertEqual(live["network"]["height"], "4")
        self.assertEqual(live["mempool"]["count"], 2)

    def test_failed_write_keeps_the_previous_snapshot(self):
        tip = txid(10_004)
        node = FakeNode(stats(tip, 4), mempool(), tip, 4)
        index.refresh_live(self.db, self.connect(node), PROFILE)
        self.db.execute(
            "CREATE TRIGGER fail_pending BEFORE INSERT ON pending "
            "BEGIN SELECT RAISE(ABORT, 'injected'); END")
        self.db.commit()
        newer = txid(10_005)
        node.documents["status"]["tip"] = newer
        node.documents["status"]["height"] = "5"
        node.documents["explorer-stats"] = stats(newer, 5)
        node.documents["explorer-mempool"] = mempool(1, newer, 5)
        with self.assertRaises(sqlite3.DatabaseError):
            index.refresh_live(self.db, self.connect(node), PROFILE)
        self.db.execute("DROP TRIGGER fail_pending")
        self.db.commit()
        live = index.read_live(self.db, now=time.time())
        self.assertEqual(live["network"]["tip"], tip)
        self.assertEqual(live["mempool"]["count"], 2)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 2)

    def test_invalid_live_documents_are_rejected_without_partial_rows(self):
        tip = txid(10_004)
        node = FakeNode(stats(tip, 4), mempool(), tip, 4)
        index.refresh_live(self.db, self.connect(node), PROFILE)
        base = stats(tip, 4)

        for mutate in [
            lambda doc: doc.update({"estimated_hashrate": 1000}),
            lambda doc: doc.update({"difficulty": "1e5"}),
            lambda doc: doc.update({"average_block_interval_seconds": "90.1234"}),
            lambda doc: doc.update({"estimated_hashrate_human": "1 kH/s\n"}),
            lambda doc: doc.update({"sample_blocks": "3"}),
            lambda doc: doc.update({"estimated": False}),
        ]:
            document = json.loads(json.dumps(base))
            mutate(document)
            with self.assertRaises(ValueError):
                index.stats_document(document)

        for pool in [
            {**mempool(), "unconfirmed": False},
            {**mempool(), "status": "confirmed"},
            {**mempool(), "count": 1},
            {**mempool(), "truncated": True},
            {**mempool(), "transactions": [{"id": txid(1), "size_bytes": 0}]},
            {**mempool(), "count": 26, "transactions": [
                {"id": txid(300 + rank), "size_bytes": 10} for rank in range(25)]},
            {**mempool(), "transactions": [{"id": txid(1), "size_bytes": 1, "address": "x"}] * 2},
        ]:
            with self.assertRaises(ValueError):
                index.mempool_document(pool, tip, 4)

        unavailable = index.stats_document(stats(tip, 2, available=False))
        self.assertFalse(unavailable["available"])

        index.refresh_live(self.db, self.connect(FakeNode(
            stats(tip, 2, available=False), mempool(0, tip, 2), tip, 2)), PROFILE)
        live = index.read_live(self.db, now=time.time())
        self.assertFalse(live["network"]["available"])
        self.assertEqual(live["network"]["reason"], "insufficient-history")
        self.assertEqual(live["mempool"]["count"], 0)


if __name__ == "__main__":
    unittest.main()
