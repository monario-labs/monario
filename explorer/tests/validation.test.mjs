import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../explorer-validation.js", import.meta.url), "utf8");
const explorerSource = readFileSync(new URL("../explorer.js", import.meta.url), "utf8");
const document = {
  createElement(tag) {
    return {
      tagName: tag,
      className: "",
      dataset: {},
      children: [],
      _text: "",
      set textContent(value) {
        this._text = String(value);
        this.children = [];
      },
      get textContent() {
        return this._text + this.children.map(child => child.textContent).join("");
      },
      append(...nodes) {
        for (const node of nodes) this.children.push(node);
      },
      replaceChildren(...nodes) {
        this._text = "";
        this.children = [];
        this.append(...nodes);
      },
      addEventListener() {},
    };
  },
};
const context = vm.createContext({ window: {}, document, console });
vm.runInContext(source, context);
const live = context.window.MonarioLive;

const TIP = "a".repeat(64);
const NOW = "2026-11-29T12:00:00+00:00";

function hashFor(height) {
  return String(height).padStart(64, "0");
}

function network(overrides = {}) {
  return {
    estimated: true, available: true, method: "validated-chainwork-over-header-time",
    observed_at: NOW, age_seconds: 3, tip: TIP, height: "10", window_from_height: "4",
    sample_blocks: 6, elapsed_seconds: "540", difficulty: "123456789",
    average_block_interval_seconds: "90.000", estimated_hashrate: "1234567",
    estimated_hashrate_human: "1.23 MH/s", estimated_hashrate_unit: "hashes/second",
    ...overrides,
  };
}

function mempool(overrides = {}) {
  return {
    source: "mempool", status: "unconfirmed", scope: "local-mempool-view",
    observed_at: NOW, age_seconds: 2, node_tip: TIP, node_height: "10",
    count: 2, truncated: false,
    transactions: [
      {id: "b".repeat(64), size_bytes: 250, status: "pending"},
      {id: "c".repeat(64), size_bytes: 300, status: "pending"},
    ],
    ...overrides,
  };
}

function block(height, overrides = {}) {
  return {
    height: String(height), id: hashFor(height),
    parent: height === 0 ? null : hashFor(height - 1),
    timestamp: String(1_000 + 90 * height), transaction_count: 2,
    ...overrides,
  };
}

function summary(overrides = {}) {
  return {
    generated_at: NOW, indexed_height: "10", indexed_tip: TIP,
    blocks: [block(10), block(9), block(8)], next_before: "8",
    network: network(), mempool: mempool(),
    ...overrides,
  };
}

test("accepts a bounded, fully labelled summary", () => {
  assert.equal(live.validSummary(summary()), true);
  assert.equal(live.validSummary(summary({network: null, mempool: null})), true);
  assert.equal(live.validSummary(summary({
    network: network({available: false, reason: "insufficient-history"}),
  })), true);
});

test("rejects browser-computed or unbounded network fields", () => {
  const invalid = [
    {estimated: false},
    {estimated_hashrate: 1234567},
    {difficulty: "1e9"},
    {difficulty: "1".repeat(81)},
    {average_block_interval_seconds: "90.1234"},
    {estimated_hashrate_human: "1.234 MH/s"},
    {estimated_hashrate_human: "1 MH/s\n"},
    {estimated_hashrate_unit: "MH/s"},
    {sample_blocks: 7},
    {window_from_height: "11"},
    {elapsed_seconds: "0"},
    {age_seconds: -1},
    {method: "browser"},
    {available: false, reason: "trust-me"},
    {tip: "A".repeat(64)},
  ];
  for (const overrides of invalid) {
    assert.equal(live.validNetwork(network(overrides)), false, JSON.stringify(overrides));
  }
  assert.equal(live.validNetwork(network({age_seconds: 121})), true);
});

test("mempool status must stay unconfirmed and entries bounded", () => {
  assert.equal(live.validMempool(mempool()), true);
  const many = Array.from({length: 24}, (_, index) => ({
    id: index.toString(16).padStart(64, "0"), size_bytes: 100 + index, status: "pending",
  }));
  assert.equal(live.validMempool(mempool({count: 40, transactions: many, truncated: true})), true);
  for (const overrides of [
    {status: "confirmed"},
    {scope: "chain"},
    {count: 3},
    {truncated: true},
    {transactions: [{id: "b".repeat(64), size_bytes: 0, status: "pending"},
                    {id: "c".repeat(64), size_bytes: 1, status: "pending"}]},
    {transactions: [{id: "b".repeat(64), size_bytes: 1},
                    {id: "c".repeat(64), size_bytes: 1, status: "pending"}]},
    {transactions: [{id: "b".repeat(64), size_bytes: 1, status: "pending", address: "x"},
                    {id: "c".repeat(64), size_bytes: 1, status: "pending"}]},
    {transactions: [
      {id: "b".repeat(64), size_bytes: 1, status: "pending"},
      {id: "b".repeat(64), size_bytes: 2, status: "pending"},
    ]},
    {transactions: many, truncated: false},
  ]) {
    assert.equal(live.validMempool(mempool(overrides)), false, JSON.stringify(overrides));
  }
});

test("history validation rejects unsorted, future and oversized pages", () => {
  assert.equal(live.validHistoryBlock(block(10), "10"), true);
  assert.equal(live.validHistoryBlock(block(11), "10"), false);
  assert.equal(live.validHistoryBlock(block(10, {transaction_count: 0}), "10"), false);
  assert.equal(live.validSummary(summary({blocks: [block(9), block(10)]})), false);
  assert.equal(live.validSummary(summary({blocks: Array.from({length: 13}, (_, i) => block(13 - i))})), false);
  assert.equal(live.validSummary(summary({next_before: "9"})), false);
  assert.equal(live.validSummary(summary({next_before: "7"})), false);
  assert.equal(live.validBlockPage({
    indexed_height: "10", indexed_tip: TIP, blocks: [block(10), block(9)],
    next_before: "9", previous_after: "10",
  }), true);
  assert.equal(live.validBlockPage({
    indexed_height: "40", indexed_tip: TIP,
    blocks: Array.from({length: 26}, (_, i) => block(40 - i)),
    next_before: "15", previous_after: null,
  }), false);
});

test("network rendering shows only server values with estimate labels", () => {
  const panel = document.createElement("div");
  live.renderNetwork(panel, network({difficulty: "999", estimated_hashrate_human: "42 H/s"}));
  const text = panel.textContent;
  assert.match(text, /Estimated hashrate/);
  assert.match(text, /42 H\/s/);
  assert.match(text, /999/);
  assert.match(text, /Estimated|estimated/);
  assert.match(text, /90\.000 s/);
  assert.match(text, /6 block intervals/);
  assert.doesNotMatch(text, /1\.23 MH\/s/);

  const unavailable = document.createElement("div");
  live.renderNetwork(unavailable, network({available: false, reason: "insufficient-history"}));
  assert.match(unavailable.textContent, /Not enough validated history/);
});

test("mempool rendering never presents pending entries as confirmed", () => {
  const panel = document.createElement("div");
  live.renderMempool(panel, mempool());
  const text = panel.textContent;
  assert.match(text, /2 unconfirmed transactions/);
  assert.match(text, /Unconfirmed/);
  assert.match(text, /b{64}/);
  const details = panel.children.find(child => child.tagName === "details");
  assert.ok(details);
  assert.equal(details.children[0].tagName, "summary");
  assert.match(text, /not in a block/);
  assert.doesNotMatch(text, /confirmed transaction history/);

  const truncated = document.createElement("div");
  const many = Array.from({length: 24}, (_, index) => ({
    id: index.toString(16).padStart(64, "0"), size_bytes: 100 + index, status: "pending",
  }));
  live.renderMempool(truncated, mempool({count: 40, transactions: many, truncated: true}));
  assert.match(truncated.textContent, /Showing the first 24 of 40/);
});

test("history rendering caps rows and keeps heights as lookup terms", () => {
  const list = document.createElement("div");
  const rows = [block(10), block(9), block(8)];
  assert.equal(live.renderHistory(list, rows), 3);
  assert.equal(list.children.length, 3);
  assert.deepEqual(list.children.map(row => row.children[0].dataset.term), ["10", "9", "8"]);
  assert.match(list.textContent, /#10/);
  assert.match(list.textContent, /2 transactions/);
  assert.match(list.textContent, /2026|1970/);
});

const BODY = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function addressFor(n) {
  return "testmont1" + BODY.repeat(2).slice(0, 39) + BODY[n % BODY.length];
}

function addressRow(n, overrides = {}) {
  return {
    address: addressFor(n), balance: "150000000", received: "250000000",
    sent: "100000000", tx_count: 3, received_count: 2, sent_count: 1,
    ...overrides,
  };
}

function addressPage(overrides = {}) {
  return {
    indexed_height: "10", indexed_tip: TIP, limit: 24,
    count_scope: "confirmed-unique-transactions-including-self-and-change",
    addresses: [addressRow(1), addressRow(2)], next_after: null,
    ...overrides,
  };
}

test("address pages are bounded, address-ordered and internally consistent", () => {
  assert.equal(live.validAddressPage(addressPage()), true);
  assert.equal(live.validAddressPage(addressPage({addresses: []})), true);
  const rows = [addressRow(1), addressRow(2)];
  assert.equal(live.validAddressPage(addressPage({
    limit: 2, addresses: rows, next_after: rows[1].address,
  })), true);
  assert.equal(live.validAddressRow(addressRow(3)), true);
  assert.equal(live.validAddressRow(addressRow(3, {
    received: "9223372036854775813", sent: "50", balance: "9223372036854775763",
  })), true);
  assert.equal(live.atomAmount("9223372036854775763"),
    "92,233,720,368.54775763 MONAR");

  // Ordering follows the address, not the balance magnitude.
  assert.equal(live.validAddressPage(addressPage({
    addresses: [
      addressRow(1, {balance: "100000000", received: "200000000"}),
      addressRow(2, {balance: "900000000", received: "1000000000"}),
    ],
  })), true);

  for (const overrides of [
    {limit: 0},
    {limit: 51},
    {count_scope: "chain"},
    {addresses: "nope"},
    {addresses: [addressRow(1)], limit: 0},
    {addresses: [addressRow(1), addressRow(2), addressRow(3)], limit: 2},
    {addresses: [addressRow(1, {balance: "100000001", received: "200000000"}),
                 addressRow(2)]},
    {addresses: [addressRow(2), addressRow(1)]},
    {addresses: [addressRow(1), addressRow(1)]},
    {addresses: [addressRow(1, {balance: "1"})]},
    {addresses: [addressRow(1, {received_count: 4})]},
    {addresses: [addressRow(1, {sent_count: 4})]},
    {addresses: [addressRow(1, {extra: 1})]},
    {addresses: [addressRow(1, {address: "testmont1<script>"})]},
    {addresses: [addressRow(1, {address: "testmont1" + "b".repeat(40)})]},
    {limit: 2, addresses: rows, next_after: rows[0].address},
    {limit: 2, addresses: rows, next_after: "nope"},
    {addresses: [addressRow(1)], next_after: addressRow(1).address},
  ]) {
    assert.equal(live.validAddressPage(addressPage(overrides)), false,
      JSON.stringify(overrides));
  }
  assert.equal(live.validAddressRow(addressRow(1, {balance: "-1"})), false);
  assert.equal(live.validAddressRow(addressRow(1, {tx_count: -1})), false);
});

test("address rendering links rows and writes only through textContent", () => {
  const list = document.createElement("div");
  const rows = [addressRow(1), addressRow(2)];
  assert.equal(live.renderAddresses(list, rows), 2);
  assert.equal(list.children.length, 2);

  const text = list.textContent;
  assert.match(text, new RegExp(rows[0].address));
  assert.match(text, new RegExp(rows[1].address));
  assert.match(text, /1\.5 MONAR/);
  assert.match(text, /2\.5 MONAR/);
  assert.match(text, /3 confirmed transactions/);
  assert.match(text, /Received in 2 transactions · Sent from 1 transaction/);
  assert.deepEqual(list.children.map(row => row.children[0].dataset.term),
    rows.map(row => row.address));

  const walk = node => [node, ...node.children.flatMap(walk)];
  for (const node of walk(list)) {
    assert.equal(node.innerHTML, undefined, "renderer must not write innerHTML");
  }
  for (const browserSource of [source, explorerSource]) {
    assert.equal(browserSource.includes("innerHTML"), false);
    assert.equal(browserSource.includes("insertAdjacentHTML"), false);
    assert.equal(browserSource.includes("outerHTML"), false);
  }
  assert.equal(live.atomAmount("0"), "0 MONAR");
  assert.equal(live.atomAmount("150000000"), "1.5 MONAR");
});
