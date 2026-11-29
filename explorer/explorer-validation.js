/*
 * Validation and presentation for server-computed explorer data.
 *
 * Hashrate, difficulty and block-interval estimates are calculated only by the
 * validating node. This module rejects malformed documents and formats the
 * values it was given; it never derives an estimate from block bytes, headers,
 * timestamps or difficulty targets in the browser.
 */
"use strict";

(function (global) {
  const HASH = /^[0-9a-f]{64}$/;
  const U64 = /^(0|[1-9][0-9]{0,19})$/;
  const BIG = /^(0|[1-9][0-9]{0,79})$/;
  const INTERVAL = /^(0|[1-9][0-9]{0,5})(\.[0-9]{1,3})?$/;
  const HASHRATE = /^(0|[1-9][0-9]{0,2})(\.[0-9]{1,2})? (?:[kMGTPE]?H\/s)$/;
  const ADDRESS = /^testmont1[023456789acdefghjklmnpqrstuvwxyz]{40,60}$/;
  const REASONS = new Set(["insufficient-history", "no-elapsed-time", "insufficient-work"]);
  const MAX_HISTORY = 25;
  const MAX_MEMPOOL = 24;
  const MAX_ADDRESSES = 50;
  const MAX_ROWS = 5_000_000;
  const MAX_COUNT = Number.MAX_SAFE_INTEGER;
  const STALE_SECONDS = 120;
  const METHOD = "validated-chainwork-over-header-time";
  const COUNT_SCOPE = "confirmed-unique-transactions-including-self-and-change";

  function matches(pattern, value) {
    return typeof value === "string" && !/[\r\n]/.test(value) && pattern.test(value);
  }

  function isHash(value) {
    return matches(HASH, value);
  }

  function isU64(value) {
    return matches(U64, value) && BigInt(value) < 1n << 64n;
  }

  function isCount(value, maximum) {
    return Number.isSafeInteger(value) && value >= 0 && value <= maximum;
  }

  function isAge(value) {
    return isCount(value, 10_000_000_000);
  }

  function validInstant(value) {
    return typeof value === "string" && Number.isFinite(Date.parse(value));
  }

  function validNetwork(network) {
    if (!network || typeof network !== "object" || network.estimated !== true ||
        network.method !== METHOD || typeof network.available !== "boolean" ||
        !validInstant(network.observed_at) || !isAge(network.age_seconds) ||
        !isU64(network.height) || !isHash(network.tip)) {
      return false;
    }
    if (!network.available) return REASONS.has(network.reason);
    return isU64(network.window_from_height) && isU64(network.elapsed_seconds) &&
      BigInt(network.elapsed_seconds) >= 1n &&
      isCount(network.sample_blocks, 1_000_000) && network.sample_blocks >= 2 &&
      BigInt(network.height) - BigInt(network.window_from_height) === BigInt(network.sample_blocks) &&
      matches(BIG, network.difficulty) && network.difficulty !== "0" &&
      matches(INTERVAL, network.average_block_interval_seconds) &&
      matches(BIG, network.estimated_hashrate) &&
      matches(HASHRATE, network.estimated_hashrate_human) &&
      network.estimated_hashrate_unit === "hashes/second";
  }

  function validMempool(mempool) {
    if (!mempool || typeof mempool !== "object" || mempool.source !== "mempool" ||
        mempool.status !== "unconfirmed" || mempool.scope !== "local-mempool-view" ||
        !validInstant(mempool.observed_at) || !isAge(mempool.age_seconds) ||
        !isHash(mempool.node_tip) || !isU64(mempool.node_height) ||
        !isCount(mempool.count, 1_000_000) || typeof mempool.truncated !== "boolean" ||
        !Array.isArray(mempool.transactions) ||
        mempool.transactions.length !== Math.min(MAX_MEMPOOL, mempool.count) ||
        mempool.transactions.length > mempool.count) {
      return false;
    }
    const seen = new Set();
    for (const entry of mempool.transactions) {
      if (!entry || typeof entry !== "object" ||
          Object.keys(entry).sort().join(",") !== "id,size_bytes,status" ||
          entry.status !== "pending" || !isHash(entry.id) ||
          !isCount(entry.size_bytes, MAX_ROWS) || entry.size_bytes < 1 || seen.has(entry.id)) {
        return false;
      }
      seen.add(entry.id);
    }
    return mempool.truncated === (mempool.count > mempool.transactions.length);
  }

  function validHistoryBlock(block, indexedHeight) {
    return !!block && typeof block === "object" && isU64(block.height) &&
      isHash(block.id) && (isHash(block.parent) || (block.height === "0" && block.parent === null)) &&
      (block.timestamp === null || isU64(block.timestamp)) &&
      isCount(block.transaction_count, MAX_ROWS) && block.transaction_count >= 1 &&
      BigInt(block.height) <= BigInt(indexedHeight);
  }

  function validHistory(blocks, indexedHeight, maximum) {
    if (!Array.isArray(blocks) || blocks.length > maximum ||
        !blocks.every(block => validHistoryBlock(block, indexedHeight))) {
      return false;
    }
    return blocks.every((block, index) =>
      index === 0 || BigInt(block.height) < BigInt(blocks[index - 1].height));
  }

  function validSummary(data) {
    return !!data && typeof data === "object" && validInstant(data.generated_at) &&
      isU64(data.indexed_height) && isHash(data.indexed_tip) &&
      validHistory(data.blocks, data.indexed_height, 12) &&
      (data.next_before === null || (isU64(data.next_before) && data.blocks.length > 0 &&
        BigInt(data.next_before) === BigInt(data.blocks[data.blocks.length - 1].height))) &&
      (data.network === null || validNetwork(data.network)) &&
      (data.mempool === null || validMempool(data.mempool));
  }

  function validBlockPage(data) {
    return !!data && typeof data === "object" &&
      isU64(data.indexed_height) && isHash(data.indexed_tip) &&
      validHistory(data.blocks, data.indexed_height, MAX_HISTORY) &&
      (data.next_before === null || (isU64(data.next_before) && data.blocks.length > 0 &&
        BigInt(data.next_before) === BigInt(data.blocks[data.blocks.length - 1].height))) &&
      (data.previous_after === null || (isU64(data.previous_after) && data.blocks.length > 0 &&
        BigInt(data.previous_after) === BigInt(data.blocks[0].height)));
  }

  function validAddressRow(row) {
    if (!row || typeof row !== "object" || Array.isArray(row) ||
        Object.keys(row).sort().join(",") !==
          "address,balance,received,received_count,sent,sent_count,tx_count" ||
        !matches(ADDRESS, row.address) ||
        !matches(BIG, row.balance) || !matches(BIG, row.received) ||
        !matches(BIG, row.sent) ||
        !isCount(row.tx_count, MAX_COUNT) || !isCount(row.received_count, MAX_COUNT) ||
        !isCount(row.sent_count, MAX_COUNT) ||
        row.received_count > row.tx_count || row.sent_count > row.tx_count) {
      return false;
    }
    return BigInt(row.balance) === BigInt(row.received) - BigInt(row.sent) &&
      BigInt(row.balance) >= 0n;
  }

  function validAddressPage(data) {
    if (!data || typeof data !== "object" || !isU64(data.indexed_height) ||
        !isHash(data.indexed_tip) || !isCount(data.limit, MAX_ADDRESSES) ||
        data.limit < 1 || data.count_scope !== COUNT_SCOPE ||
        !Array.isArray(data.addresses) || data.addresses.length > data.limit ||
        !data.addresses.every(validAddressRow)) {
      return false;
    }
    const rows = data.addresses;
    for (let i = 1; i < rows.length; i += 1) {
      if (rows[i - 1].address >= rows[i].address) return false;
    }
    if (data.next_after === null) return true;
    const last = rows[rows.length - 1];
    return rows.length === data.limit && rows.length > 0 &&
      data.next_after === last.address;
  }

  function groupDigits(text) {
    return text.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  }

  function ageLabel(seconds) {
    if (seconds < 5) return "just now";
    if (seconds < 60) return seconds + "s ago";
    if (seconds < 3_600) return Math.floor(seconds / 60) + "m ago";
    if (seconds < 86_400) return Math.floor(seconds / 3_600) + "h ago";
    return Math.floor(seconds / 86_400) + "d ago";
  }

  function box(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function definitionList(parent, rows) {
    const list = box("dl", undefined, "live-fields");
    for (const [name, value, note] of rows) {
      const description = box("dd");
      description.append(box("code", value));
      if (note) description.append(box("span", note, "note"));
      list.append(box("dt", name), description);
    }
    parent.append(list);
  }

  function renderNetwork(container, network) {
    container.replaceChildren();
    container.append(box("p", "Estimated from validated block headers and cumulative chainwork. These are approximations, not precise measurements.", "estimate-note"));
    if (!network.available) {
      container.append(box("p", "Not enough validated history for an estimate. At least two completed block intervals are required."));
      container.append(box("p", "Observed " + ageLabel(network.age_seconds) + " · indexed estimate height #" + groupDigits(network.height), "note"));
      return;
    }
    definitionList(container, [
      ["Estimated hashrate", network.estimated_hashrate_human, "estimated"],
      ["Current difficulty", groupDigits(network.difficulty), "expected hashes per block, estimated"],
      ["Average block interval", network.average_block_interval_seconds + " s", "estimated"],
      ["Estimate window", "#" + groupDigits(network.window_from_height) + " to #" + groupDigits(network.height), network.sample_blocks + " block intervals"],
    ]);
    const stale = network.age_seconds >= STALE_SECONDS;
    container.append(box("p", (stale ? "Stale estimate. " : "") + "Node observed " + ageLabel(network.age_seconds) + ".", "note"));
  }

  function renderMempool(container, mempool) {
    container.replaceChildren();
    const heading = box("p", groupDigits(String(mempool.count)) + (mempool.count === 1 ? " unconfirmed transaction" : " unconfirmed transactions"), "mempool-count");
    const badge = box("span", "Unconfirmed", "badge");
    heading.append(badge);
    container.append(heading);
    if (mempool.transactions.length) {
      const details = box("details", undefined, "mempool-details");
      details.append(box("summary", "View up to " + mempool.transactions.length + " transactions"));
      const list = box("ul", undefined, "lookup-list mempool-list");
      for (const entry of mempool.transactions) {
        const item = box("li");
        item.append(box("code", entry.id), box("span", groupDigits(String(entry.size_bytes)) + " bytes", "note"));
        list.append(item);
      }
      details.append(list);
      if (mempool.truncated) {
        details.append(box("p", "Showing the first " + mempool.transactions.length + " of " + groupDigits(String(mempool.count)) + " pending transactions.", "note"));
      }
      container.append(details);
    } else {
      container.append(box("p", "No unconfirmed transactions observed in this node's mempool."));
    }
    container.append(box("p", "Pending transactions are not in a block and are not part of the confirmed index.", "note"));
    const stale = mempool.age_seconds >= STALE_SECONDS;
    container.append(box("p", (stale ? "Stale view. " : "") + "Node tip #" +
      groupDigits(mempool.node_height) + " · mempool observed " + ageLabel(mempool.age_seconds) + ".", "note"));
  }

  function historyItem(block) {
    const item = box("li", undefined, "history-row");
    const button = box("button", undefined, "lookup-link");
    button.type = "button";
    button.dataset.term = block.height;
    button.append(box("strong", "#" + groupDigits(block.height)));
    if (block.timestamp !== null && BigInt(block.timestamp) <= 8_640_000_000_000n) {
      const when = new Date(Number(block.timestamp) * 1000);
      button.append(box("time", when.toISOString().replace(".000Z", "Z")));
    }
    button.append(box("span", groupDigits(String(block.transaction_count)) + (block.transaction_count === 1 ? " transaction" : " transactions")));
    item.append(button);
    return item;
  }

  function renderHistory(container, blocks) {
    container.replaceChildren(...blocks.map(historyItem));
    return blocks.length;
  }

  function atomAmount(atoms) {
    const value = BigInt(atoms);
    const whole = value / 100_000_000n;
    const fraction = (value % 100_000_000n).toString().padStart(8, "0").replace(/0+$/, "");
    return groupDigits(whole.toString()) + (fraction ? "." + fraction : "") + " MONAR";
  }

  function transactionCount(value) {
    return groupDigits(String(value)) + (value === 1 ? " transaction" : " transactions");
  }

  function addressItem(row) {
    const item = box("li", undefined, "address-row");
    const link = box("button", undefined, "lookup-link");
    link.type = "button";
    link.dataset.term = row.address;
    link.append(box("code", row.address));
    const detail = box("div", undefined, "address-detail");
    detail.append(
      box("strong", "Balance " + atomAmount(row.balance), "address-balance"),
      box("span", "Received " + atomAmount(row.received)),
      box("span", "Sent " + atomAmount(row.sent)),
      box("span", groupDigits(String(row.tx_count)) +
        (row.tx_count === 1 ? " confirmed transaction" : " confirmed transactions")),
      box("span", "Received in " + transactionCount(row.received_count) +
        " · Sent from " + transactionCount(row.sent_count)),
    );
    item.append(link, detail);
    return item;
  }

  function renderAddresses(container, rows) {
    container.replaceChildren(...rows.map(addressItem));
    return rows.length;
  }

  global.MonarioLive = {
    validNetwork, validMempool, validSummary, validBlockPage, validHistoryBlock,
    validAddressRow, validAddressPage,
    renderNetwork, renderMempool, renderHistory, renderAddresses, historyItem,
    atomAmount, groupDigits, ageLabel, isHash, isU64,
  };
})(typeof window !== "undefined" ? window : globalThis);
