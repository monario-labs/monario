"""Index the validated testnet and serve bounded, read-only explorer lookups."""

import argparse
import json
import re
import socket
import socketserver
import sqlite3
import sys
import time
from collections import defaultdict
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from publish import PeerRPC, block_header, hash_id, height, read_tip, TESTNET_ADDRESS


PAGE = 24
RPC_PAGE = 64
HISTORY_PAGE = 12
MAX_HISTORY_PAGE = 25
ADDRESS_PAGE = 24
MAX_ADDRESS_PAGE = 50
MEMPOOL_ROWS = 24
LIVE_INTERVAL = 5.0
MAX_ROWS = 5_000_000 // 9
MAX_AMOUNT = 2_100_000_000_000_000
MAX_ATOMS = 5_000_000
DECIMAL = re.compile(r"0|[1-9][0-9]{0,18}")
BIG_DECIMAL = re.compile(r"0|[1-9][0-9]{0,79}")
INTERVAL = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,3})?")
HASHRATE_LABEL = re.compile(r"(?:0|[1-9][0-9]{0,2})(?:\.[0-9]{1,2})? (?:[kMGTPE]?H/s)")
STATS_REASONS = frozenset(("insufficient-history", "no-elapsed-time", "insufficient-work"))
COUNT_SCOPE = "confirmed-unique-transactions-including-self-and-change"
ADDRESS_COLUMNS = ("tx_count", "received_count", "sent_count")
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
SCHEMA = """
CREATE TABLE IF NOT EXISTS profile (id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS index_state (singleton INTEGER PRIMARY KEY CHECK (singleton=1), reorganizing INTEGER NOT NULL);
INSERT OR IGNORE INTO index_state VALUES (1,0);
CREATE TABLE IF NOT EXISTS block (height INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL,
 parent TEXT, header TEXT, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tx (id TEXT PRIMARY KEY, height INTEGER NOT NULL REFERENCES block ON DELETE CASCADE,
 pos INTEGER NOT NULL, bytes INTEGER NOT NULL, coinbase INTEGER NOT NULL, shielded INTEGER NOT NULL,
 ins INTEGER NOT NULL, outs INTEGER NOT NULL, UNIQUE(height, pos));
CREATE TABLE IF NOT EXISTS output (id TEXT NOT NULL REFERENCES tx ON DELETE CASCADE, n INTEGER NOT NULL,
 address TEXT, atoms INTEGER NOT NULL, spent_by TEXT, PRIMARY KEY(id,n));
CREATE INDEX IF NOT EXISTS spends ON output(spent_by);
CREATE TABLE IF NOT EXISTS input (id TEXT NOT NULL REFERENCES tx ON DELETE CASCADE, n INTEGER NOT NULL,
 prev_id TEXT NOT NULL, prev_n INTEGER NOT NULL, PRIMARY KEY(id,n));
CREATE TABLE IF NOT EXISTS address (id TEXT PRIMARY KEY, received TEXT NOT NULL, sent TEXT NOT NULL,
 tx_count INTEGER NOT NULL, received_count INTEGER NOT NULL, sent_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS movement (address TEXT NOT NULL, height INTEGER NOT NULL REFERENCES block ON DELETE CASCADE,
 pos INTEGER NOT NULL, txid TEXT NOT NULL, received TEXT NOT NULL, sent TEXT NOT NULL,
 PRIMARY KEY(address,height,pos));
CREATE INDEX IF NOT EXISTS movement_height ON movement(height);
CREATE TABLE IF NOT EXISTS live (singleton INTEGER PRIMARY KEY CHECK (singleton=1),
 observed_at TEXT NOT NULL, node_tip TEXT NOT NULL, node_height INTEGER NOT NULL,
 mempool_count INTEGER NOT NULL, mempool_truncated INTEGER NOT NULL,
 stats_available INTEGER NOT NULL, stats_reason TEXT,
 stats_tip TEXT, stats_height INTEGER, sample_blocks INTEGER, window_from INTEGER,
 elapsed_seconds INTEGER, average_interval TEXT, difficulty TEXT, hashrate TEXT, hashrate_human TEXT);
CREATE TABLE IF NOT EXISTS pending (id TEXT PRIMARY KEY, size_bytes INTEGER NOT NULL, rank INTEGER NOT NULL UNIQUE);
"""


def migrate_address_schema(db):
    """Upgrade an existing index without a rebuild.

    Older files only stored received/sent atomically. Add the confirmed
    transaction counters and backfill them from the authoritative movement rows.
    Monetary totals stay in their exact decimal TEXT form: no derived balance is
    stored, cast or indexed because SQLite INTEGER arithmetic is signed 64-bit.
    This migration only adds and backfills the three counters. A stale balance
    column left by an earlier revision is neither required nor removed: it may
    remain in place, and is never read, written or indexed here. Everything runs
    in the caller's transaction so a crash leaves the previous schema intact.
    """
    columns = {row[1] for row in db.execute("PRAGMA table_info(address)")}
    missing = [name for name in ADDRESS_COLUMNS if name not in columns]
    for name in missing:
        db.execute(f"ALTER TABLE address ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0")
    if missing:
        db.execute(
            "UPDATE address SET tx_count=(SELECT COUNT(*) FROM movement "
            "WHERE movement.address=address.id),"
            "received_count=(SELECT COUNT(*) FROM movement WHERE movement.address=address.id "
            "AND movement.received<>'0'),"
            "sent_count=(SELECT COUNT(*) FROM movement WHERE movement.address=address.id "
            "AND movement.sent<>'0')")


def open_writer(path, profile):
    db = sqlite3.connect(path, timeout=4)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    with db:
        migrate_address_schema(db)
        row = db.execute("SELECT id FROM profile").fetchone()
        if row is None:
            db.execute("INSERT INTO profile VALUES (?)", (profile,))
        elif row[0] != profile:
            raise ValueError("index profile mismatch")
    return db


@contextmanager
def peer_rpc(token, port):
    with socket.create_connection(("127.0.0.1", port), timeout=4) as connection:
        connection.sendall(token)
        if connection.recv(1) != b"\0":
            raise ValueError("peer authentication failed")
        with connection.makefile("rb") as stream:
            yield PeerRPC(connection, stream).query


def index_tip(db):
    return db.execute("SELECT height,id FROM block ORDER BY height DESC LIMIT 1").fetchone()


def block_id(query, number):
    return hash_id(query("explorer-hash", {"height": str(number)})["id"])


def field_number(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid index numeric field")
    return value


def field_list(value, count):
    if not isinstance(value, list) or len(value) != count:
        raise ValueError("invalid index list length")
    return value


def transparent_address(value):
    if not isinstance(value, str) or len(value) != 51 or not TESTNET_ADDRESS.fullmatch(value):
        return False
    prefix, encoded = value[:8], value[9:]
    words = [ALPHABET.index(letter) for letter in encoded]
    checksum = 1
    expand = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    for word in expand + words:
        top = checksum >> 25
        checksum = ((checksum & 0x1ffffff) << 5) ^ word
        for index, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> index) & 1:
                checksum ^= generator
    encoding = 0
    for word in words[:-6]:
        encoding = (encoding << 5) | word
    return checksum == 0x2bc830a3 and encoding & 15 == 0 and encoding >> 164 in (256, 257)


def tx_pages(query, block, position):
    base = {"id": block, "network": "test", "position": position}
    page = query("explorer-transaction", {**base, "offset": 0})
    identifier = hash_id(page["id"])
    input_count = field_number(page["input_count"], MAX_ROWS)
    output_count = field_number(page["output_count"], MAX_ROWS)
    size = field_number(page["size_bytes"], 5_000_000)
    if type(page["coinbase"]) is not bool or type(page["shielded"]) is not bool:
        raise ValueError("invalid transaction type")
    if (position == 0) != page["coinbase"] or (page["coinbase"] and input_count):
        raise ValueError("invalid coinbase position")
    inputs, outputs = [], []
    for offset in range(0, max(1, input_count, output_count), RPC_PAGE):
        if offset:
            page = query("explorer-transaction", {**base, "offset": offset})
        if (page["id"], page["input_count"], page["output_count"]) != (identifier, input_count, output_count):
            raise ValueError("index transaction changed while reading")
        for point in field_list(page["inputs"], min(RPC_PAGE, max(0, input_count - offset))):
            inputs.append((hash_id(point["id"]), field_number(point["n"], 2**32 - 1)))
        for entry in field_list(page["outputs"], min(RPC_PAGE, max(0, output_count - offset))):
            address = entry["address"]
            if address is not None and not transparent_address(address):
                raise ValueError("invalid indexed address")
            atoms = height(entry["atoms"])
            if atoms > MAX_AMOUNT:
                raise ValueError("invalid indexed amount")
            outputs.append((address, atoms))
    return identifier, size, position == 0, page["shielded"], inputs, outputs


def change_total(db, address, received, sent, tx_count=0, received_count=0, sent_count=0):
    before = db.execute(
        "SELECT received,sent,tx_count,received_count,sent_count FROM address WHERE id=?",
        (address,)).fetchone()
    if before is None:
        a = b = total = got = spent = 0
    else:
        a, b = map(int, before[:2])
        total, got, spent = before[2:]
    a, b = a + received, b + sent
    total, got, spent = total + tx_count, got + received_count, spent + sent_count
    if (a < 0 or b < 0 or b > a or total < 0 or got < 0 or spent < 0
            or got > total or spent > total):
        raise ValueError("address index value conservation failure")
    if not (a or b or total or got or spent):
        db.execute("DELETE FROM address WHERE id=?", (address,))
    else:
        db.execute("INSERT INTO address (id,received,sent,tx_count,received_count,"
                   "sent_count) VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                   "received=excluded.received,sent=excluded.sent,"
                   "tx_count=excluded.tx_count,received_count=excluded.received_count,"
                   "sent_count=excluded.sent_count",
                   (address, str(a), str(b), total, got, spent))


def append(db, number, identifier, parent, header, txs):
    with db:
        if index_tip(db) != (number - 1, parent):
            raise ValueError("block does not extend the index")
        db.execute("INSERT INTO block VALUES (?,?,?,?,?)",
                   (number, identifier, parent, json.dumps(header), len(txs)))
        for pos, (txid, size, coinbase, shielded, inputs, outputs) in enumerate(txs):
            db.execute("INSERT INTO tx VALUES (?,?,?,?,?,?,?,?)",
                       (txid, number, pos, size, coinbase, shielded, len(inputs), len(outputs)))
            movements = defaultdict(lambda: [0, 0])
            for n, (prev_id, prev_n) in enumerate(inputs):
                row = db.execute("SELECT address,atoms FROM output WHERE id=? AND n=? AND spent_by IS NULL",
                                 (prev_id, prev_n)).fetchone()
                if row is None:
                    raise ValueError("public input is missing from the index")
                recipient, atoms = row
                db.execute("UPDATE output SET spent_by=? WHERE id=? AND n=?", (txid, prev_id, prev_n))
                db.execute("INSERT INTO input VALUES (?,?,?,?)", (txid, n, prev_id, prev_n))
                if recipient is not None:
                    movements[recipient][1] += atoms
            db.executemany("INSERT INTO output VALUES (?,?,?,?,NULL)",
                           ((txid, n, owner, atoms) for n, (owner, atoms) in enumerate(outputs)))
            for recipient, atoms in outputs:
                if recipient is not None:
                    movements[recipient][0] += atoms
            for recipient, (received, sent) in movements.items():
                change_total(db, recipient, received, sent, 1,
                             int(received > 0), int(sent > 0))
                db.execute("INSERT INTO movement VALUES (?,?,?,?,?,?)",
                           (recipient, number, pos, txid, str(received), str(sent)))


def detach(db, number):
    if number <= 0:
        raise ValueError("cannot detach the testnet anchor")
    with db:
        if index_tip(db)[0] != number:
            raise ValueError("can only detach the indexed tip")
        rows = db.execute("SELECT address,received,sent FROM movement WHERE height=? ORDER BY pos DESC",
                          (number,))
        for address, received, sent in rows:
            change_total(db, address, -int(received), -int(sent), -1,
                         -int(received != "0"), -int(sent != "0"))
        db.execute("UPDATE output SET spent_by=NULL WHERE spent_by IN (SELECT id FROM tx WHERE height=?)", (number,))
        db.execute("DELETE FROM block WHERE height=?", (number,))


def stats_document(document):
    """Reduce a node estimate document to the bounded fields we persist."""
    if not isinstance(document, dict) or document.get("estimated") is not True:
        raise ValueError("invalid network estimate")
    available = document.get("available")
    if type(available) is not bool:
        raise ValueError("invalid network estimate")
    tip = hash_id(document.get("tip"))
    number = height(document.get("height"))
    if not available:
        reason = document.get("reason")
        if reason not in STATS_REASONS:
            raise ValueError("invalid network estimate")
        return {"available": False, "reason": reason, "tip": tip, "height": number}
    if document.get("method") != "validated-chainwork-over-header-time":
        raise ValueError("invalid network estimate")
    window_from = height(document.get("window_from_height"))
    sample_blocks = height(document.get("sample_blocks"))
    elapsed = height(document.get("elapsed_seconds"))
    if sample_blocks < 2 or window_from >= number or sample_blocks != number - window_from or elapsed < 1:
        raise ValueError("invalid network estimate")
    average = document.get("average_block_interval_seconds")
    if not isinstance(average, str) or not INTERVAL.fullmatch(average):
        raise ValueError("invalid network estimate")
    difficulty = document.get("difficulty")
    hashrate = document.get("estimated_hashrate")
    human = document.get("estimated_hashrate_human")
    if (not isinstance(difficulty, str) or not BIG_DECIMAL.fullmatch(difficulty) or difficulty == "0"
            or not isinstance(hashrate, str) or not BIG_DECIMAL.fullmatch(hashrate)
            or not isinstance(human, str) or not HASHRATE_LABEL.fullmatch(human)
            or document.get("estimated_hashrate_unit") != "hashes/second"):
        raise ValueError("invalid network estimate")
    return {"available": True, "tip": tip, "height": number, "window_from": window_from,
            "sample_blocks": sample_blocks, "elapsed": elapsed, "average_interval": average,
            "difficulty": difficulty, "hashrate": hashrate, "hashrate_human": human}


def mempool_document(document, tip, number):
    """Validate the node's local mempool page before it reaches the web tier."""
    if (not isinstance(document, dict) or document.get("unconfirmed") is not True
            or document.get("status") != "pending" or document.get("scope") != "local-mempool-view"):
        raise ValueError("invalid mempool view")
    count = field_number(document.get("count"), 1_000_000)
    if document.get("offset") != 0 or document.get("limit") != MEMPOOL_ROWS:
        raise ValueError("invalid mempool view")
    entries = document.get("transactions")
    if not isinstance(entries, list) or len(entries) > MEMPOOL_ROWS or len(entries) > count:
        raise ValueError("invalid mempool view")
    transactions, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"id", "size_bytes"}:
            raise ValueError("invalid mempool view")
        identifier = hash_id(entry["id"])
        size = field_number(entry["size_bytes"], MAX_ATOMS)
        if size < 1 or identifier in seen:
            raise ValueError("invalid mempool view")
        seen.add(identifier)
        transactions.append({"id": identifier, "size_bytes": size})
    truncated = document.get("truncated")
    if type(truncated) is not bool or truncated != (count > len(transactions)):
        raise ValueError("invalid mempool view")
    return {"tip": tip, "height": number, "count": count, "truncated": truncated,
            "transactions": transactions}


def refresh_live(db, connect, profile):
    """Atomically replace the bounded live snapshot; keep the old one on failure."""
    with connect() as call:
        tip, number = read_tip(call, profile)
        stats = stats_document(call("explorer-stats"))
        mempool = mempool_document(call("explorer-mempool", {"offset": 0, "limit": MEMPOOL_ROWS}),
                                   tip, number)
        if read_tip(call, profile) != (tip, number):
            raise ValueError("node tip changed during refresh")
    if stats["tip"] != tip or stats["height"] != number:
        raise ValueError("network statistics changed during refresh")
    observed = datetime.now(timezone.utc).isoformat()
    with db:
        db.execute("DELETE FROM pending")
        db.executemany("INSERT INTO pending VALUES (?,?,?)",
                       ((item["id"], item["size_bytes"], rank)
                        for rank, item in enumerate(mempool["transactions"])))
        db.execute(
            "INSERT INTO live (singleton,observed_at,node_tip,node_height,mempool_count,"
            "mempool_truncated,stats_available,stats_reason,stats_tip,stats_height,sample_blocks,"
            "window_from,elapsed_seconds,average_interval,difficulty,hashrate,hashrate_human) "
            "VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(singleton) DO UPDATE SET observed_at=excluded.observed_at,"
            "node_tip=excluded.node_tip,node_height=excluded.node_height,"
            "mempool_count=excluded.mempool_count,mempool_truncated=excluded.mempool_truncated,"
            "stats_available=excluded.stats_available,stats_reason=excluded.stats_reason,"
            "stats_tip=excluded.stats_tip,stats_height=excluded.stats_height,"
            "sample_blocks=excluded.sample_blocks,window_from=excluded.window_from,"
            "elapsed_seconds=excluded.elapsed_seconds,average_interval=excluded.average_interval,"
            "difficulty=excluded.difficulty,hashrate=excluded.hashrate,"
            "hashrate_human=excluded.hashrate_human",
            (observed, tip, number, mempool["count"], int(mempool["truncated"]),
             int(stats["available"]), stats.get("reason"), stats["tip"], stats["height"],
             stats.get("sample_blocks"), stats.get("window_from"), stats.get("elapsed"),
             stats.get("average_interval"), stats.get("difficulty"), stats.get("hashrate"),
             stats.get("hashrate_human")))


def read_live(db, now=None):
    row = db.execute(
        "SELECT observed_at,node_tip,node_height,mempool_count,mempool_truncated,"
        "stats_available,stats_reason,stats_tip,stats_height,sample_blocks,window_from,"
        "elapsed_seconds,average_interval,difficulty,hashrate,hashrate_human "
        "FROM live WHERE singleton=1").fetchone()
    if row is None:
        return None
    (observed, node_tip, node_height, count, truncated, available, reason, stats_tip,
     stats_height, sample_blocks, window_from, elapsed, average, difficulty, hashrate,
     hashrate_human) = row
    try:
        stamp = datetime.fromisoformat(observed)
    except (TypeError, ValueError):
        return None
    age = max(0, int((time.time() if now is None else now) - stamp.timestamp()))
    network = {"estimated": True, "available": bool(available), "observed_at": observed,
               "age_seconds": age, "method": "validated-chainwork-over-header-time"}
    if available:
        network.update({"tip": stats_tip, "height": str(stats_height),
                        "window_from_height": str(window_from),
                        "sample_blocks": sample_blocks, "elapsed_seconds": str(elapsed),
                        "average_block_interval_seconds": average,
                        "difficulty": difficulty, "estimated_hashrate": hashrate,
                        "estimated_hashrate_human": hashrate_human,
                        "estimated_hashrate_unit": "hashes/second"})
    else:
        network.update({"reason": reason, "tip": stats_tip, "height": str(stats_height)})
    pending = db.execute("SELECT id,size_bytes FROM pending ORDER BY rank LIMIT ?",
                         (MEMPOOL_ROWS,)).fetchall()
    return {
        "network": network,
        "mempool": {
            "source": "mempool", "status": "unconfirmed", "scope": "local-mempool-view",
            "observed_at": observed, "age_seconds": age, "node_tip": node_tip,
            "node_height": str(node_height), "count": count, "truncated": bool(truncated),
            "transactions": [{"id": identifier, "size_bytes": size, "status": "pending"}
                             for identifier, size in pending],
        },
    }


def reconcile(db, connect, profile, budget=16):
    # Renew the authenticated RPC session once per block (the node caps requests
    # per connection). A large block renews before reaching that cap.
    with connect() as call:
        _, target = read_tip(call, profile)
        root = block_id(call, 0)
    with db:
        if index_tip(db) is None:
            db.execute("INSERT INTO block VALUES (0,?,NULL,NULL,0)", (root,))
        elif db.execute("SELECT id FROM block WHERE height=0").fetchone() != (root,):
            raise ValueError("index root mismatch")
    for _ in range(budget):
        number, current = index_tip(db)
        with connect() as call:
            _, target = read_tip(call, profile)
            selected = block_id(call, number) if number <= target else None
            if current != selected:
                with db:
                    db.execute("UPDATE index_state SET reorganizing=1 WHERE singleton=1 AND reorganizing=0")
                detach(db, number)
                continue
            with db:
                db.execute("UPDATE index_state SET reorganizing=0 WHERE singleton=1 AND reorganizing=1")
            if number == target:
                return True
            key = block_id(call, number + 1)
            meta = call("block", {"id": key})
            data = call("block-transactions", {"id": key, "network": "test"})
        if meta["parent"] != current or height(meta["height"]) != number + 1:
            raise ValueError("indexed block parent changed")
        header = block_header(data.get("header"))
        header["commitment"] = hash_id(meta["commitment"])
        count = field_number(data["transaction_count"], MAX_ROWS)
        if count < 1:
            raise ValueError("a block requires its coinbase")
        txs = []
        with connect() as call:
            for position in range(count):
                txs.append(tx_pages(call, key, position))
            if block_id(call, number + 1) != key:
                raise ValueError("selected block changed during indexing")
        append(db, number + 1, key, current, header, txs)
    return False


def bounded_rpc(token, port):
    """Rotate connections below the server request quota without losing the block cursor."""
    @contextmanager
    def connect():
        from contextlib import ExitStack
        with ExitStack() as stack:
            requests = 0
            query = None
            def call(method, params=None):
                nonlocal query, requests
                if requests % 200 == 0:
                    stack.close()
                    query = stack.enter_context(peer_rpc(token, port))
                requests += 1
                return query(method, params)
            yield call
    return connect


def read_block(db, record, offset):
    number, identifier, parent, header, count = record
    items = db.execute("SELECT id FROM tx WHERE height=? AND pos>=? ORDER BY pos LIMIT ?",
                       (number, offset, PAGE))
    return {"type": "block", "id": identifier, "height": str(number), "parent": parent,
            "header": json.loads(header) if header is not None else None,
            "transaction_count": count, "transactions": [item[0] for item in items]}


def read_tx(db, record, offset):
    identifier, number, position, size, coinbase, shielded, ins, outs = record
    inputs = db.execute("SELECT i.prev_id,i.prev_n,o.address,o.atoms FROM input i JOIN output o "
                        "ON o.id=i.prev_id AND o.n=i.prev_n WHERE i.id=? AND i.n>=? ORDER BY i.n LIMIT ?",
                        (identifier, offset, PAGE))
    outputs = db.execute("SELECT n,address,atoms,spent_by FROM output WHERE id=? AND n>=? ORDER BY n LIMIT ?",
                         (identifier, offset, PAGE))
    block, = db.execute("SELECT id FROM block WHERE height=?", (number,)).fetchone()
    return {"type": "transaction", "id": identifier, "height": str(number), "block": block,
            "position": position, "size_bytes": size, "coinbase": bool(coinbase), "shielded": bool(shielded),
            "input_count": ins, "output_count": outs,
            "inputs": [{"id": tx, "n": n, "address": a, "atoms": str(value)} for tx, n, a, value in inputs],
            "outputs": [{"n": n, "address": a, "atoms": str(value), "spent_by": spent} for n, a, value, spent in outputs]}


def address_summary(db, term, offset, before):
    amounts = db.execute(
        "SELECT received,sent,tx_count,received_count,sent_count FROM address WHERE id=?",
        (term,)).fetchone()
    received, sent = map(int, amounts[:2]) if amounts else (0, 0)
    total, received_count, sent_count = amounts[2:] if amounts else (0, 0, 0)
    rows = db.execute("SELECT height,pos,txid,received,sent FROM movement WHERE address=? AND (height,pos)<(?,?) "
                      "ORDER BY height DESC,pos DESC LIMIT ?", (term, *before, PAGE + 1)).fetchall()
    return {"type": "address", "id": term, "received": str(received), "sent": str(sent),
            "balance": str(received - sent),
            "transaction_count": total,
            "received_transaction_count": received_count,
            "sent_transaction_count": sent_count,
            "count_scope": COUNT_SCOPE,
            "next": ":".join(map(str, rows[PAGE - 1][:2])) if len(rows) > PAGE else None,
            "transactions": [{"height": str(h), "id": tx, "received": r, "sent": s} for h, _, tx, r, s in rows[:PAGE]]}


def address_page_row(record):
    identifier, received, sent, total, received_count, sent_count = record
    return {"address": identifier, "balance": str(int(received) - int(sent)),
            "received": received, "sent": sent,
            "tx_count": total, "received_count": received_count, "sent_count": sent_count}


def list_addresses(db, after, limit):
    """Keyset pagination on the address primary key in ascending order.

    Balances are derived per row from the exact TEXT totals with Python
    arbitrary-precision integers; they are never stored or used for ordering.
    """
    if type(limit) is not int or not 1 <= limit <= MAX_ADDRESS_PAGE:
        raise ValueError("invalid address page")
    if after is not None and not transparent_address(after):
        raise ValueError("invalid address page")
    columns = "id,received,sent,tx_count,received_count,sent_count"
    query = f"SELECT {columns} FROM address "
    arguments = (limit + 1,)
    if after is not None:
        query += "WHERE id>? "
        arguments = (after, limit + 1)
    rows = db.execute(query + "ORDER BY id ASC LIMIT ?", arguments).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    addresses = [address_page_row(row) for row in rows]
    following = addresses[-1]["address"] if more and addresses else None
    return {"count_scope": COUNT_SCOPE, "addresses": addresses, "next_after": following}


def lookup(db, term, offset, before):
    by_height = DECIMAL.fullmatch(term)
    if by_height or len(term) == 64:
        if not by_height:
            hash_id(term)
        key = field_number(int(term), 2**63 - 1) if by_height else term
        record = db.execute("SELECT * FROM block WHERE height=?" if by_height else "SELECT * FROM block WHERE id=?",
                            (key,)).fetchone()
        if record is not None:
            return read_block(db, record, offset)
        if by_height:
            return None
        record = db.execute("SELECT * FROM tx WHERE id=?", (term,)).fetchone()
        return read_tx(db, record, offset) if record is not None else None
    if not transparent_address(term):
        raise ValueError("invalid explorer search")
    return address_summary(db, term, offset, before)


def block_row(record):
    number, identifier, parent, header, count = record
    timestamp = None
    if header is not None:
        parsed = json.loads(header)
        timestamp = parsed["timestamp"]
        height(timestamp)
    return {"height": str(number), "id": identifier, "parent": parent,
            "timestamp": timestamp, "transaction_count": count}


def list_blocks(db, before, after, limit):
    """Keyset pagination on the block height primary key; no offsets or scans."""
    if not 1 <= limit <= MAX_HISTORY_PAGE or (before is not None and after is not None):
        raise ValueError("invalid block page")
    if any(cursor is not None and (type(cursor) is not int or not 0 <= cursor <= 2**63 - 1)
           for cursor in (before, after)):
        raise ValueError("invalid block page")
    if after is not None:
        rows = db.execute("SELECT height,id,parent,header,count FROM block WHERE height>? AND height>0 "
                          "ORDER BY height ASC LIMIT ?", (after, limit + 1)).fetchall()
        more_newer = len(rows) > limit
        rows = rows[:limit][::-1]
        blocks = [block_row(row) for row in rows]
        previous = str(int(blocks[0]["height"])) if more_newer else None
        following = str(int(blocks[-1]["height"])) if blocks and int(blocks[-1]["height"]) > 1 else None
        return {"blocks": blocks, "next_before": following, "previous_after": previous}
    query = "SELECT height,id,parent,header,count FROM block "
    if before is not None:
        query += "WHERE height<? AND height>0 "
        arguments = (before, limit + 1)
    else:
        query += "WHERE height>0 "
        arguments = (limit + 1,)
    rows = db.execute(query + "ORDER BY height DESC LIMIT ?", arguments).fetchall()
    more_older = len(rows) > limit
    rows = rows[:limit]
    blocks = [block_row(row) for row in rows]
    following = None
    if blocks:
        lowest = int(blocks[-1]["height"])
        following = str(lowest) if more_older or lowest > 1 else None
    previous = str(int(blocks[0]["height"])) if before is not None and blocks else None
    return {"blocks": blocks, "next_before": following, "previous_after": previous}


def index_summary(db):
    tip = index_tip(db)
    if tip is None:
        raise ValueError("index empty")
    page = list_blocks(db, None, None, HISTORY_PAGE)
    live = read_live(db) or {}
    return {"generated_at": datetime.now(timezone.utc).isoformat(),
            "indexed_height": str(tip[0]), "indexed_tip": tip[1],
            "blocks": page["blocks"], "next_before": page["next_before"],
            "network": live.get("network"), "mempool": live.get("mempool")}



def parse_search(params):
    if set(params) - {"q", "offset", "before"} or any(len(v) != 1 for v in params.values()):
        raise ValueError("invalid query")
    term = params["q"][0]
    if not 1 <= len(term) <= 64:
        raise ValueError("invalid search")
    raw_offset = params.get("offset", ["0"])[0]
    raw_cursor = params.get("before", ["9223372036854775807:9223372036854775807"])[0]
    slots = raw_cursor.split(":")
    if (len(slots) != 2 or not all(DECIMAL.fullmatch(x) for x in slots)
            or not DECIMAL.fullmatch(raw_offset)):
        raise ValueError("invalid page cursor")
    offset = field_number(int(raw_offset), MAX_ROWS)
    before = tuple(field_number(int(x), 2**63 - 1) for x in slots)
    return term, offset, before


def parse_history(params):
    if set(params) - {"before", "after", "limit"} or any(len(v) != 1 for v in params.values()):
        raise ValueError("invalid block page")
    raw_limit = params.get("limit", [str(HISTORY_PAGE)])[0]
    if not DECIMAL.fullmatch(raw_limit):
        raise ValueError("invalid block page")
    limit = field_number(int(raw_limit), MAX_HISTORY_PAGE)
    if limit < 1:
        raise ValueError("invalid block page")

    def cursor(name):
        raw = params.get(name)
        if raw is None:
            return None
        if not DECIMAL.fullmatch(raw[0]):
            raise ValueError("invalid block page")
        return field_number(int(raw[0]), 2**63 - 1)

    before, after = cursor("before"), cursor("after")
    if before is not None and after is not None:
        raise ValueError("invalid block page")
    return before, after, limit


def parse_addresses(params):
    if set(params) - {"after", "limit"} or any(len(v) != 1 for v in params.values()):
        raise ValueError("invalid address page")
    raw_limit = params.get("limit", [str(ADDRESS_PAGE)])[0]
    if not DECIMAL.fullmatch(raw_limit):
        raise ValueError("invalid address page")
    limit = field_number(int(raw_limit), MAX_ADDRESS_PAGE)
    if limit < 1:
        raise ValueError("invalid address page")
    raw = params.get("after")
    if raw is None:
        return None, limit
    if not transparent_address(raw[0]):
        raise ValueError("invalid address page")
    return raw[0], limit


def serve(path, endpoint):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                u = urlsplit(self.path)
                if len(self.path) > 512 or u.path not in (
                        "/api/search", "/api/summary", "/api/blocks", "/api/addresses"):
                    self.respond(404, {"error": "not-found"})
                    return
                params = parse_qs(u.query, strict_parsing=True, max_num_fields=4)
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
                    db.execute("PRAGMA query_only=ON")
                    db.execute("BEGIN")
                    tip = index_tip(db)
                    if tip is None or db.execute("SELECT reorganizing FROM index_state").fetchone() != (0,):
                        self.respond(503, {"error": "indexing"})
                        return
                    if u.path == "/api/summary":
                        if params:
                            raise ValueError("invalid query")
                        self.respond(200, index_summary(db))
                        return
                    if u.path == "/api/blocks":
                        before, after, limit = parse_history(params)
                        page = list_blocks(db, before, after, limit)
                        self.respond(200, {"indexed_height": str(tip[0]), "indexed_tip": tip[1], **page})
                        return
                    if u.path == "/api/addresses":
                        after, limit = parse_addresses(params)
                        page = list_addresses(db, after, limit)
                        self.respond(200, {"indexed_height": str(tip[0]), "indexed_tip": tip[1],
                                           "limit": limit, **page})
                        return
                    term, offset, before = parse_search(params)
                    result = lookup(db, term, offset, before)
                if result is None:
                    self.respond(404, {"error": "not-found"})
                    return
                self.respond(200, {"indexed_height": str(tip[0]), "indexed_tip": tip[1], "result": result})
            except (sqlite3.Error, json.JSONDecodeError):
                self.respond(503, {"error": "indexing"})
            except (ValueError, KeyError):
                self.respond(400, {"error": "invalid-query"})

        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, _format, *_args):
            # Reverse proxy retains operational metrics without writing search terms.
            pass

        def respond(self, status, result):
            body = json.dumps(result, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    if endpoint.exists():
        if not endpoint.is_socket() or endpoint.is_symlink():
            raise ValueError("invalid search socket path")
        endpoint.unlink()
    with socketserver.UnixStreamServer(str(endpoint), Handler) as server:
        endpoint.chmod(0o666)
        try:
            server.serve_forever()
        finally:
            endpoint.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("sync", "serve"))
    parser.add_argument("--path", required=True, type=Path)
    parser.add_argument("--port", type=int)
    parser.add_argument("--socket", type=Path)
    parser.add_argument("--profile")
    parser.add_argument("--token-file", type=Path)
    args = parser.parse_args()
    if args.mode == "serve":
        if args.socket is None:
            parser.error("serve requires --socket")
        serve(args.path, args.socket)
        return
    if not args.port or args.token_file is None:
        parser.error("sync requires --port and --token-file")
    profile = hash_id(args.profile)
    with args.token_file.open("rb") as stream:
        token = bytes.fromhex(hash_id(stream.read(67).strip().decode("ascii")))
    db = open_writer(args.path, profile)
    connect = bounded_rpc(token, args.port)
    last_live = 0.0
    live_error = False
    while True:
        try:
            synced = reconcile(db, connect, profile)
            now = time.monotonic()
            if now - last_live >= LIVE_INTERVAL:
                try:
                    refresh_live(db, connect, profile)
                    live_error = False
                except (ValueError, KeyError, OSError, sqlite3.Error):
                    if not live_error:
                        print("Explorer live view waiting for node statistics.", file=sys.stderr)
                    live_error = True
                last_live = now
            time.sleep(5 if synced else .25)
        except (ValueError, KeyError, OSError, sqlite3.Error):
            print("Explorer index waiting for its validated replica.", file=sys.stderr)
            time.sleep(5)


if __name__ == "__main__":
    main()
